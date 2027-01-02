package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func rsaJWK(kid, alg string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"kid": kid,
		"alg": alg,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid, alg, crv string, pub *ecdsa.PublicKey) map[string]any {
	coordLen := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := make([]byte, coordLen)
	yBytes := make([]byte, coordLen)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	return map[string]any{
		"kty": "EC",
		"use": "sig",
		"kid": kid,
		"alg": alg,
		"crv": crv,
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCExchangeVerifyRS256ES256AndRotation(t *testing.T) {
	t.Parallel()

	rsaKey1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key 1: %v", err)
	}
	rsaKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key 2: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	var rotated atomic.Bool
	var nextIDToken atomic.Value
	var gotVerifier atomic.Value

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"userinfo_endpoint":      srv.URL + "/userinfo",
			"jwks_uri":               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		keys := []map[string]any{
			ecJWK("ec-1", "ES256", "P-256", &ecKey.PublicKey),
		}
		if rotated.Load() {
			keys = append(keys, rsaJWK("rsa-2", "RS256", &rsaKey2.PublicKey))
		} else {
			keys = append(keys, rsaJWK("rsa-1", "RS256", &rsaKey1.PublicKey))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotVerifier.Store(r.FormValue("code_verifier"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"id_token":     nextIDToken.Load().(string),
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":            "user-1",
			"name":           "Alice Admin",
			"email":          "alice@example.com",
			"email_verified": true,
			"groups":         []string{"network-admins"},
		})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	client := NewClient(srv.Client(), nowFn)

	provider := ResolvedProvider{
		Provider: Provider{
			ID:           "p1",
			Slug:         "corp",
			ProviderType: ProviderOIDC,
			Name:         "Corp SSO",
			Enabled:      true,
			IssuerURL:    srv.URL,
			ClientID:     "openbadger-client",
			GroupsClaim:  "groups",
		},
		ClientSecret: "super-secret",
	}

	// Test discovery
	res, err := client.TestProvider(context.Background(), provider)
	if err != nil || !res.OK || res.JWKSKeyCount != 2 {
		t.Fatalf("TestProvider() = %+v, err=%v", res, err)
	}

	// Build auth URL with PKCE
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	authURL, err := client.BuildAuthURL(context.Background(), provider, "http://localhost:8080/auth/sso/corp/callback", "st1", "nc1", challenge)
	if err != nil {
		t.Fatalf("BuildAuthURL: %v", err)
	}
	if !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "nonce=nc1") {
		t.Fatalf("authURL missing PKCE/nonce: %s", authURL)
	}

	// 1. RS256 valid token + UserInfo enrichment (missing email/name/groups in id_token)
	nextIDToken.Store(signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
		"iss":   srv.URL,
		"sub":   "user-1",
		"aud":   "openbadger-client",
		"exp":   now.Add(10 * time.Minute).Unix(),
		"nonce": "nc1",
	}))
	user, err := client.ExchangeAndVerify(context.Background(), provider, "code-1", "http://localhost:8080/auth/sso/corp/callback", "nc1", verifier)
	if err != nil {
		t.Fatalf("RS256 ExchangeAndVerify error: %v", err)
	}
	if gotVerifier.Load().(string) != verifier {
		t.Fatalf("code_verifier not sent to token endpoint")
	}
	if user.Email != "alice@example.com" || user.DisplayName != "Alice Admin" || len(user.Groups) != 1 || user.Groups[0] != "network-admins" {
		t.Fatalf("unexpected enriched user: %+v", user)
	}

	// 2. ES256 valid token with Keycloak realm_access.roles
	nextIDToken.Store(signES256JWT(t, ecKey, "ec-1", map[string]any{
		"iss":            srv.URL,
		"sub":            "user-2",
		"aud":            []string{"openbadger-client", "other-aud"},
		"azp":            "openbadger-client",
		"exp":            now.Add(10 * time.Minute).Unix(),
		"nonce":          "nc2",
		"email":          "bob@example.com",
		"email_verified": true,
		"name":           "Bob Ops",
		"realm_access":   map[string]any{"roles": []string{"openbadger-viewer"}},
	}))
	user2, err := client.ExchangeAndVerify(context.Background(), provider, "code-2", "http://localhost:8080/auth/sso/corp/callback", "nc2", verifier)
	if err != nil {
		t.Fatalf("ES256 ExchangeAndVerify error: %v", err)
	}
	if user2.Email != "bob@example.com" || len(user2.Groups) != 1 || user2.Groups[0] != "openbadger-viewer" {
		t.Fatalf("unexpected ES256 user: %+v", user2)
	}

	// 3. Reject security violations
	badCases := []struct {
		name  string
		token string
		nonce string
	}{
		{
			name: "alg none",
			token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + ".",
			nonce: "nc1",
		},
		{
			name: "alg HS256",
			token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + ".c2ln",
			nonce: "nc1",
		},
		{
			name: "tampered signature",
			token: func() string {
				tok := signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
					"iss": srv.URL, "sub": "user-1", "aud": "openbadger-client",
					"exp": now.Add(10 * time.Minute).Unix(), "nonce": "nc1",
				})
				parts := strings.Split(tok, ".")
				return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString([]byte("tampered"))
			}(),
			nonce: "nc1",
		},
		{
			name: "expired",
			token: signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
				"iss": srv.URL, "sub": "user-1", "aud": "openbadger-client",
				"exp": now.Add(-5 * time.Minute).Unix(), "nonce": "nc1",
			}),
			nonce: "nc1",
		},
		{
			name: "wrong audience",
			token: signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
				"iss": srv.URL, "sub": "user-1", "aud": "wrong-client",
				"exp": now.Add(10 * time.Minute).Unix(), "nonce": "nc1",
			}),
			nonce: "nc1",
		},
		{
			name: "wrong issuer",
			token: signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
				"iss": "https://evil.example.com", "sub": "user-1", "aud": "openbadger-client",
				"exp": now.Add(10 * time.Minute).Unix(), "nonce": "nc1",
			}),
			nonce: "nc1",
		},
		{
			name: "wrong nonce",
			token: signRS256JWT(t, rsaKey1, "rsa-1", map[string]any{
				"iss": srv.URL, "sub": "user-1", "aud": "openbadger-client",
				"exp": now.Add(10 * time.Minute).Unix(), "nonce": "wrong",
			}),
			nonce: "nc1",
		},
	}

	for _, tc := range badCases {
		nextIDToken.Store(tc.token)
		if _, err := client.ExchangeAndVerify(context.Background(), provider, "code-bad", "http://localhost:8080/auth/sso/corp/callback", tc.nonce, verifier); err == nil {
			t.Errorf("expected error for %s, got nil", tc.name)
		}
	}

	// 4. Key rotation (advance clock past forced refresh rate limit)
	rotated.Store(true)
	now = now.Add(15 * time.Second)
	nextIDToken.Store(signRS256JWT(t, rsaKey2, "rsa-2", map[string]any{
		"iss": srv.URL, "sub": "user-rot", "aud": "openbadger-client",
		"exp": now.Add(10 * time.Minute).Unix(), "nonce": "nc-rot", "email": "rot@example.com",
	}))
	userRot, err := client.ExchangeAndVerify(context.Background(), provider, "code-rot", "http://localhost:8080/auth/sso/corp/callback", "nc-rot", verifier)
	if err != nil {
		t.Fatalf("key rotation ExchangeAndVerify error: %v", err)
	}
	if userRot.Email != "rot@example.com" {
		t.Fatalf("unexpected rotated user: %+v", userRot)
	}
}

func TestEntraMultiTenantIssuerValidationAndRoles(t *testing.T) {
	t.Parallel()

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/common/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL + "/{tenantid}/v2.0",
			"authorization_endpoint": srv.URL + "/common/oauth2/v2.0/authorize",
			"token_endpoint":         srv.URL + "/common/oauth2/v2.0/token",
			"jwks_uri":               srv.URL + "/common/discovery/v2.0/keys",
		})
	})
	mux.HandleFunc("/common/discovery/v2.0/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{rsaJWK("entra-k1", "RS256", &rsaKey.PublicKey)}})
	})
	mux.HandleFunc("/common/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		tok := signRS256JWT(t, rsaKey, "entra-k1", map[string]any{
			"iss":                srv.URL + "/11111111-2222-3333-4444-555555555555/v2.0",
			"tid":                "11111111-2222-3333-4444-555555555555",
			"oid":                "oid-123",
			"aud":                "entra-client-id",
			"exp":                now.Add(10 * time.Minute).Unix(),
			"nonce":              "entra-nonce",
			"preferred_username": "jane@contoso.com",
			"name":               "Jane Entra",
			"groups":             []string{"grp-net"},
			"roles":              []string{"OpenBadger.Admin"},
		})
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": tok})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	client := NewClient(srv.Client(), nil)
	provider := ResolvedProvider{
		Provider: Provider{
			ID:             "entra-1",
			Slug:           "entra",
			ProviderType:   ProviderEntra,
			Name:           "Microsoft Entra ID",
			Enabled:        true,
			IssuerURL:      srv.URL + "/common/v2.0",
			TenantID:       "common",
			ClientID:       "entra-client-id",
			AllowedDomains: []string{"contoso.com"},
			AdminGroups:    []string{"OpenBadger.Admin"},
		},
		ClientSecret: "secret",
	}

	user, err := client.ExchangeAndVerify(context.Background(), provider, "code", "http://localhost/cb", "entra-nonce", "ver")
	if err != nil {
		t.Fatalf("Entra multi-tenant ExchangeAndVerify error: %v", err)
	}
	if user.Username != "jane@contoso.com" || user.Subject != "oid-123" || len(user.Groups) != 2 {
		t.Fatalf("unexpected Entra user: %+v", user)
	}
}

func TestGitHubOAuthExchange(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gho_test_token"})
	})
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "login": "octocat", "name": "The Octocat"})
	})
	mux.HandleFunc("/api/user/emails", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "secondary@example.com", "primary": false, "verified": true},
			{"email": "octocat@github.example", "primary": true, "verified": true},
		})
	})
	mux.HandleFunc("/api/user/orgs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"login": "acme-ops"}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := NewClient(srv.Client(), nil)
	provider := ResolvedProvider{
		Provider: Provider{
			ID:            "gh-1",
			Slug:          "github",
			ProviderType:  ProviderGitHub,
			Name:          "GitHub",
			Enabled:       true,
			ClientID:      "gh-client",
			AllowedGroups: []string{"acme-ops"},
		},
		ClientSecret:     "gh-secret",
		GitHubBaseURL:    srv.URL,
		GitHubAPIBaseURL: srv.URL + "/api",
	}

	user, err := client.ExchangeAndVerify(context.Background(), provider, "code", "http://localhost/cb", "", "")
	if err != nil {
		t.Fatalf("GitHub ExchangeAndVerify error: %v", err)
	}
	if user.Email != "octocat@github.example" || user.EmailVerified == nil || !*user.EmailVerified {
		t.Fatalf("unexpected GitHub email: %+v", user)
	}
	if len(user.Groups) != 1 || user.Groups[0] != "acme-ops" {
		t.Fatalf("unexpected GitHub orgs: %+v", user.Groups)
	}
}

func TestAuthorizeAndResolveRoleMatrix(t *testing.T) {
	t.Parallel()
	tr := true
	fa := false

	// Public issuer guardrail validation
	if err := ValidateCreateRequest(CreateProviderRequest{
		ProviderType: ProviderGoogle, Name: "Google", ClientID: "cid",
	}); err == nil {
		t.Fatal("expected Google without allowlist to fail validation")
	}
	if err := ValidateCreateRequest(CreateProviderRequest{
		ProviderType: ProviderEntra, Name: "Entra Common", TenantID: "common", ClientID: "cid",
	}); err == nil {
		t.Fatal("expected Entra common without allowlist to fail validation")
	}

	// Google unverified email rejected
	_, err := AuthorizeAndResolveRole(
		Provider{Name: "Google", ProviderType: ProviderGoogle, AllowedDomains: []string{"acme.com"}},
		UserIdentity{Email: "user@acme.com", EmailVerified: &fa},
	)
	if err == nil {
		t.Fatal("expected unverified Google email to be denied")
	}

	// Allowed domain + admin group -> admin
	role, err := AuthorizeAndResolveRole(
		Provider{Name: "Entra", ProviderType: ProviderEntra, AllowedDomains: []string{"acme.com"}, AdminGroups: []string{"OB-Admins"}, DefaultRole: RoleViewer},
		UserIdentity{Email: "alice@acme.com", EmailVerified: &tr, Groups: []string{"ob-admins"}},
	)
	if err != nil || role != RoleAdmin {
		t.Fatalf("got role=%q err=%v, want admin", role, err)
	}

	// Allowed domain, not in admin group -> viewer
	role, err = AuthorizeAndResolveRole(
		Provider{Name: "Entra", ProviderType: ProviderEntra, AllowedDomains: []string{"acme.com"}, AdminGroups: []string{"OB-Admins"}, DefaultRole: RoleAdmin},
		UserIdentity{Email: "bob@acme.com", EmailVerified: &tr, Groups: []string{"employees"}},
	)
	if err != nil || role != RoleViewer {
		t.Fatalf("got role=%q err=%v, want viewer", role, err)
	}

	// Wrong domain rejected
	if _, err := AuthorizeAndResolveRole(
		Provider{Name: "Entra", ProviderType: ProviderEntra, AllowedDomains: []string{"acme.com"}},
		UserIdentity{Email: "mallory@evil.com", EmailVerified: &tr},
	); err == nil {
		t.Fatal("expected wrong domain to be denied")
	}

	// Explicit email overrides domain allowlist check
	role, err = AuthorizeAndResolveRole(
		Provider{Name: "Google", ProviderType: ProviderGoogle, AllowedDomains: []string{"acme.com"}, AllowedEmails: []string{"contractor@other.org"}, DefaultRole: RoleViewer},
		UserIdentity{Email: "contractor@other.org", EmailVerified: &tr},
	)
	if err != nil || role != RoleViewer {
		t.Fatalf("expected contractor email to be allowed as viewer, got role=%q err=%v", role, err)
	}
}
