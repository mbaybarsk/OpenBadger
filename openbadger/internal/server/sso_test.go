package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/config"
)

func testSignRS256(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	pld, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestSSOLifecycleRBACAndBreakGlassLocalLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var currentNonce atomic.Value
	var currentEmail atomic.Value
	var currentGroups atomic.Value
	currentEmail.Store("viewer@example.com")
	currentGroups.Store([]string{"employees"})

	var idp *httptest.Server
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idp.URL,
			"authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint":         idp.URL + "/token",
			"jwks_uri":               idp.URL + "/jwks",
		})
	})
	idpMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "kid": "k1", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			}},
		})
	})
	idpMux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tok := testSignRS256(t, rsaKey, "k1", map[string]any{
			"iss":            idp.URL,
			"sub":            "sub-123",
			"aud":            "ob-client",
			"exp":            time.Now().UTC().Add(10 * time.Minute).Unix(),
			"nonce":          currentNonce.Load().(string),
			"email":          currentEmail.Load().(string),
			"email_verified": true,
			"name":           "SSO User",
			"groups":         currentGroups.Load().([]string),
		})
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": tok})
	})
	idp = httptest.NewServer(idpMux)
	defer idp.Close()

	repo := newTestSQLiteRepo(t)
	authSvc := newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil)
	ssoClient := sso.NewClient(idp.Client(), nil)
	ssoSvc := newSSOService(repo, config.SSOConfig{}, authSvc, "http://openbadger.local", true, ssoClient)

	h := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         authSvc,
		SSOService:               ssoSvc,
		APITokenService:          newAPITokenService(repo),
		BackupService:            newBackupService(repo, ":memory:"),
	})

	// 1. Break-glass: DisableLocalLogin=true, but zero SSO providers exist -> local login still allowed
	adminCookies := loginTestAdmin(t, h)

	// 2. Create SSO provider via Settings form
	form := url.Values{
		"provider_type":   {"entra"},
		"name":            {"Corp Entra ID"},
		"slug":            {"entra"},
		"issuer_url":      {idp.URL},
		"client_id":       {"ob-client"},
		"client_secret":   {"ob-secret"},
		"allowed_domains": {"example.com"},
		"admin_groups":    {"OB-Admins"},
		"default_role":    {"viewer"},
		"enabled_present": {"1"},
		"enabled":         {"1"},
	}
	createReq := httptest.NewRequest(http.MethodPost, "/settings/sso", strings.NewReader(form.Encode()))
	createReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range adminCookies {
		createReq.AddCookie(c)
	}
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusSeeOther || !strings.Contains(createRec.Header().Get("Location"), "notice=") {
		t.Fatalf("POST /settings/sso = %d loc=%q", createRec.Code, createRec.Header().Get("Location"))
	}

	providers, err := repo.ListAuthProviders(ctx)
	if err != nil || len(providers) != 1 {
		t.Fatalf("providers = %+v, err=%v", providers, err)
	}

	// 3. Test discovery endpoint (JSON)
	testReq := httptest.NewRequest(http.MethodPost, "/settings/sso/test", strings.NewReader(`{"id":"`+providers[0].ID+`"}`))
	testReq.Header.Set("Content-Type", "application/json")
	testReq.Header.Set("Accept", "application/json")
	for _, c := range adminCookies {
		testReq.AddCookie(c)
	}
	testRec := httptest.NewRecorder()
	h.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK || !strings.Contains(testRec.Body.String(), `"ok":true`) {
		t.Fatalf("POST /settings/sso/test = %d body=%s", testRec.Code, testRec.Body.String())
	}

	// 4. Now that SSO is active and DisableLocalLogin=true, login page hides local form & POST /login returns 403
	loginGet := httptest.NewRecorder()
	h.ServeHTTP(loginGet, httptest.NewRequest(http.MethodGet, "/login", nil))
	if loginGet.Code != http.StatusOK || !strings.Contains(loginGet.Body.String(), "Continue with Corp Entra ID") || strings.Contains(loginGet.Body.String(), `name="password"`) {
		t.Fatalf("GET /login unexpected output (code=%d)", loginGet.Code)
	}
	badLocal := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"secret"}}.Encode()))
	badLocal.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badLocalRec := httptest.NewRecorder()
	h.ServeHTTP(badLocalRec, badLocal)
	if badLocalRec.Code != http.StatusForbidden {
		t.Fatalf("POST /login while SSO active & local disabled = %d, want 403", badLocalRec.Code)
	}

	// 5. Full SSO login as viewer (not in OB-Admins)
	startRec := httptest.NewRecorder()
	h.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/auth/sso/entra/login?next=/assets", nil))
	if startRec.Code != http.StatusFound {
		t.Fatalf("GET /auth/sso/entra/login = %d, want 302", startRec.Code)
	}
	authURL, _ := url.Parse(startRec.Header().Get("Location"))
	state := authURL.Query().Get("state")
	currentNonce.Store(authURL.Query().Get("nonce"))
	flowCookies := startRec.Result().Cookies()

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/sso/entra/callback?code=c1&state="+url.QueryEscape(state), nil)
	for _, c := range flowCookies {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/assets" {
		t.Fatalf("GET callback = %d loc=%q, want 303 /assets", cbRec.Code, cbRec.Header().Get("Location"))
	}
	viewerCookies := cbRec.Result().Cookies()

	// 6. RBAC: Viewer can read /assets and /api/v1/assets, blocked on /settings, /discover, /api/v1/admin/backup
	for _, allowed := range []string{"/", "/assets", "/api/v1/assets"} {
		req := httptest.NewRequest(http.MethodGet, allowed, nil)
		for _, c := range viewerCookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("viewer GET %s = %d, want 200", allowed, rec.Code)
		}
	}

	backupReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/backup", nil)
	for _, c := range viewerCookies {
		backupReq.AddCookie(c)
	}
	backupRec := httptest.NewRecorder()
	h.ServeHTTP(backupRec, backupReq)
	if backupRec.Code != http.StatusForbidden {
		t.Errorf("viewer GET /api/v1/admin/backup = %d, want 403", backupRec.Code)
	}

	settingsReq := httptest.NewRequest(http.MethodGet, "/settings", nil)
	for _, c := range viewerCookies {
		settingsReq.AddCookie(c)
	}
	settingsRec := httptest.NewRecorder()
	h.ServeHTTP(settingsRec, settingsReq)
	if settingsRec.Code != http.StatusSeeOther || !strings.Contains(settingsRec.Header().Get("Location"), "error=") {
		t.Errorf("viewer GET /settings = %d loc=%q, want 303 with error flash", settingsRec.Code, settingsRec.Header().Get("Location"))
	}

	// 7. Disable SSO provider -> break-glass restores local login
	toggleReq := httptest.NewRequest(http.MethodPost, "/settings/sso/toggle", strings.NewReader(url.Values{"id": {providers[0].ID}, "enabled": {"0"}}.Encode()))
	toggleReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range adminCookies {
		toggleReq.AddCookie(c)
	}
	toggleRec := httptest.NewRecorder()
	h.ServeHTTP(toggleRec, toggleReq)
	if toggleRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/sso/toggle = %d, want 303", toggleRec.Code)
	}
	loginAfterDisable := httptest.NewRecorder()
	h.ServeHTTP(loginAfterDisable, httptest.NewRequest(http.MethodGet, "/login", nil))
	if !strings.Contains(loginAfterDisable.Body.String(), `name="password"`) {
		t.Fatal("expected break-glass local login form when all SSO providers are disabled")
	}
}

func TestLegacySessionCookieBackwardCompat(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	auth := newAdminAuthService("admin", "secret", "session-secret", time.Hour, func() time.Time { return now })

	exp := now.Add(30 * time.Minute).Unix()
	encodedUser := base64.RawURLEncoding.EncodeToString([]byte("admin"))
	legacyPayload := encodedUser + "." + strconv.FormatInt(exp, 10)
	legacyVal := legacyPayload + "." + base64.RawURLEncoding.EncodeToString(auth.sign(legacyPayload))

	id, err := auth.verifySessionIdentity(legacyVal)
	if err != nil {
		t.Fatalf("verifySessionIdentity(legacy) error: %v", err)
	}
	if id.Username != "admin" || id.Role != sso.RoleAdmin || id.Provider != "local" {
		t.Fatalf("unexpected legacy identity: %+v", id)
	}
}
