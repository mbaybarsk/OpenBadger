package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout    = 10 * time.Second
	discoveryCacheTTL     = time.Hour
	jwksCacheTTL          = time.Hour
	jwksForceRefreshLimit = 10 * time.Second
	jwtLeewaySeconds      = 60
	maxResponseBodyBytes  = 2 << 20
)

type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type cachedDiscovery struct {
	doc       DiscoveryDocument
	expiresAt time.Time
}

type cachedJWKS struct {
	keys        []jwkKey
	expiresAt   time.Time
	lastRefresh time.Time
}

type Client struct {
	httpClient *http.Client
	now        func() time.Time

	mu             sync.RWMutex
	discoveryCache map[string]cachedDiscovery
	jwksCache      map[string]cachedJWKS
}

func NewClient(httpClient *http.Client, now func() time.Time) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	if now == nil {
		now = time.Now
	}
	return &Client{
		httpClient:     httpClient,
		now:            now,
		discoveryCache: make(map[string]cachedDiscovery),
		jwksCache:      make(map[string]cachedJWKS),
	}
}

func GenerateRandomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func GeneratePKCE() (verifier string, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func (c *Client) Discover(ctx context.Context, issuerURL string) (DiscoveryDocument, error) {
	return c.discover(ctx, issuerURL, false)
}

func (c *Client) discover(ctx context.Context, issuerURL string, forceRefresh bool) (DiscoveryDocument, error) {
	base := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if base == "" {
		return DiscoveryDocument{}, fmt.Errorf("issuer URL is required")
	}

	if !forceRefresh {
		c.mu.RLock()
		cached, ok := c.discoveryCache[base]
		c.mu.RUnlock()
		if ok && cached.expiresAt.After(c.now().UTC()) {
			return cached.doc, nil
		}
	}

	wellKnownURL := base + "/.well-known/openid-configuration"
	body, err := c.doGET(ctx, wellKnownURL, nil)
	if err != nil {
		return DiscoveryDocument{}, fmt.Errorf("fetch oidc discovery document: %w", err)
	}

	var doc DiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return DiscoveryDocument{}, fmt.Errorf("decode oidc discovery document: %w", err)
	}
	doc.Issuer = strings.TrimSpace(doc.Issuer)
	doc.AuthorizationEndpoint = strings.TrimSpace(doc.AuthorizationEndpoint)
	doc.TokenEndpoint = strings.TrimSpace(doc.TokenEndpoint)
	doc.UserInfoEndpoint = strings.TrimSpace(doc.UserInfoEndpoint)
	doc.JWKSURI = strings.TrimSpace(doc.JWKSURI)
	doc.EndSessionEndpoint = strings.TrimSpace(doc.EndSessionEndpoint)

	if doc.Issuer == "" || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return DiscoveryDocument{}, fmt.Errorf("oidc discovery document is missing required endpoints")
	}

	c.mu.Lock()
	c.discoveryCache[base] = cachedDiscovery{
		doc:       doc,
		expiresAt: c.now().UTC().Add(discoveryCacheTTL),
	}
	c.mu.Unlock()

	return doc, nil
}

func (c *Client) getJWKS(ctx context.Context, jwksURI string, forceRefresh bool) ([]jwkKey, error) {
	now := c.now().UTC()
	c.mu.RLock()
	cached, ok := c.jwksCache[jwksURI]
	c.mu.RUnlock()

	if ok {
		if !forceRefresh && cached.expiresAt.After(now) {
			return cached.keys, nil
		}
		if forceRefresh && now.Sub(cached.lastRefresh) < jwksForceRefreshLimit {
			return cached.keys, nil
		}
	}

	body, err := c.doGET(ctx, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.jwksCache[jwksURI] = cachedJWKS{
		keys:        keys,
		expiresAt:   now.Add(jwksCacheTTL),
		lastRefresh: now,
	}
	c.mu.Unlock()

	return keys, nil
}

func (c *Client) TestProvider(ctx context.Context, p ResolvedProvider) (DiscoveryTestResult, error) {
	pt := NormalizeProviderType(p.ProviderType)
	if pt == "" {
		return DiscoveryTestResult{}, fmt.Errorf("provider type %q is invalid", p.ProviderType)
	}

	if pt == ProviderGitHub {
		apiBase := githubAPIBaseURL(p)
		_, err := c.doGET(ctx, apiBase, map[string]string{
			"Accept":     "application/vnd.github+json",
			"User-Agent": "OpenBadger",
		})
		if err != nil {
			return DiscoveryTestResult{
				OK:           false,
				ProviderType: pt,
				Issuer:       githubBaseURL(p),
				Message:      fmt.Sprintf("Could not reach GitHub API (%s): %v", apiBase, err),
			}, err
		}
		return DiscoveryTestResult{
			OK:                    true,
			ProviderType:          pt,
			Issuer:                githubBaseURL(p),
			AuthorizationEndpoint: githubBaseURL(p) + "/login/oauth/authorize",
			TokenEndpoint:         githubBaseURL(p) + "/login/oauth/access_token",
			UserInfoEndpoint:      apiBase + "/user",
			Message:               "GitHub OAuth endpoints are reachable and configuration is valid.",
		}, nil
	}

	issuer := EffectiveIssuerURL(pt, p.IssuerURL, p.TenantID)
	doc, err := c.discover(ctx, issuer, true)
	if err != nil {
		return DiscoveryTestResult{OK: false, ProviderType: pt, Issuer: issuer, Message: err.Error()}, err
	}
	keys, err := c.getJWKS(ctx, doc.JWKSURI, true)
	if err != nil {
		return DiscoveryTestResult{
			OK:                    false,
			ProviderType:          pt,
			Issuer:                doc.Issuer,
			AuthorizationEndpoint: doc.AuthorizationEndpoint,
			TokenEndpoint:         doc.TokenEndpoint,
			UserInfoEndpoint:      doc.UserInfoEndpoint,
			Message:               err.Error(),
		}, err
	}
	return DiscoveryTestResult{
		OK:                    true,
		ProviderType:          pt,
		Issuer:                doc.Issuer,
		AuthorizationEndpoint: doc.AuthorizationEndpoint,
		TokenEndpoint:         doc.TokenEndpoint,
		UserInfoEndpoint:      doc.UserInfoEndpoint,
		JWKSKeyCount:          len(keys),
		SupportsEndSession:    doc.EndSessionEndpoint != "",
		Message:               fmt.Sprintf("Discovery succeeded (%d signing key(s) loaded).", len(keys)),
	}, nil
}

func (c *Client) BuildAuthURL(ctx context.Context, p ResolvedProvider, redirectURI, state, nonce, codeChallenge string) (string, error) {
	pt := NormalizeProviderType(p.ProviderType)
	scopes := NormalizeScopes(pt, p.Scopes)

	if pt == ProviderGitHub {
		authURL, err := url.Parse(githubBaseURL(p) + "/login/oauth/authorize")
		if err != nil {
			return "", err
		}
		q := authURL.Query()
		q.Set("client_id", p.ClientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("scope", strings.Join(scopes, " "))
		q.Set("state", state)
		authURL.RawQuery = q.Encode()
		return authURL.String(), nil
	}

	issuer := EffectiveIssuerURL(pt, p.IssuerURL, p.TenantID)
	doc, err := c.Discover(ctx, issuer)
	if err != nil {
		return "", err
	}

	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse authorization endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if pt == ProviderGoogle {
		domains := NormalizeStringList(p.AllowedDomains)
		if len(domains) == 1 {
			q.Set("hd", strings.TrimPrefix(strings.ToLower(domains[0]), "@"))
		}
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

func (c *Client) ExchangeAndVerify(ctx context.Context, p ResolvedProvider, code, redirectURI, expectedNonce, codeVerifier string) (UserIdentity, error) {
	pt := NormalizeProviderType(p.ProviderType)
	if pt == ProviderGitHub {
		return c.exchangeGitHub(ctx, p, code, redirectURI)
	}
	return c.exchangeOIDC(ctx, p, pt, code, redirectURI, expectedNonce, codeVerifier)
}

func (c *Client) exchangeOIDC(ctx context.Context, p ResolvedProvider, pt, code, redirectURI, expectedNonce, codeVerifier string) (UserIdentity, error) {
	issuer := EffectiveIssuerURL(pt, p.IssuerURL, p.TenantID)
	doc, err := c.Discover(ctx, issuer)
	if err != nil {
		return UserIdentity{}, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", p.ClientID)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	if p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}

	tokenBody, err := c.doPOSTForm(ctx, doc.TokenEndpoint, form, map[string]string{
		"Accept": "application/json",
	})
	if err != nil {
		return UserIdentity{}, fmt.Errorf("token exchange failed: %w", err)
	}

	var tokenResp struct {
		AccessToken      string `json:"access_token"`
		IDToken          string `json:"id_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(tokenBody, &tokenResp); err != nil {
		return UserIdentity{}, fmt.Errorf("decode token response: %w", err)
	}
	if tokenResp.Error != "" {
		desc := tokenResp.ErrorDescription
		if desc == "" {
			desc = tokenResp.Error
		}
		return UserIdentity{}, fmt.Errorf("token endpoint error: %s", desc)
	}
	if strings.TrimSpace(tokenResp.IDToken) == "" {
		return UserIdentity{}, fmt.Errorf("token response is missing id_token")
	}

	claims, err := c.verifyIDToken(ctx, tokenResp.IDToken, doc, p, expectedNonce)
	if err != nil {
		return UserIdentity{}, err
	}

	identity := identityFromClaims(claims, p, pt)

	needGroups := (len(p.AllowedGroups) > 0 || len(p.AdminGroups) > 0) && len(identity.Groups) == 0
	if doc.UserInfoEndpoint != "" && tokenResp.AccessToken != "" && (identity.Email == "" || identity.DisplayName == "" || needGroups) {
		if uiBody, err := c.doGET(ctx, doc.UserInfoEndpoint, map[string]string{
			"Authorization": "Bearer " + tokenResp.AccessToken,
			"Accept":        "application/json",
		}); err == nil {
			var uiClaims map[string]any
			if json.Unmarshal(uiBody, &uiClaims) == nil {
				uiIdentity := identityFromClaims(uiClaims, p, pt)
				if identity.Subject == "" {
					identity.Subject = uiIdentity.Subject
				}
				if identity.Email == "" {
					identity.Email = uiIdentity.Email
				}
				if identity.EmailVerified == nil && uiIdentity.EmailVerified != nil {
					identity.EmailVerified = uiIdentity.EmailVerified
				}
				if identity.DisplayName == "" {
					identity.DisplayName = uiIdentity.DisplayName
				}
				if identity.Username == "" {
					identity.Username = uiIdentity.Username
				}
				identity.Groups = mergeUniqueStrings(identity.Groups, uiIdentity.Groups)
			}
		}
	}

	if identity.Username == "" {
		identity.Username = firstNonEmpty(identity.Email, identity.Subject)
	}
	if identity.DisplayName == "" {
		identity.DisplayName = identity.Username
	}
	if identity.Subject == "" {
		return UserIdentity{}, fmt.Errorf("id_token is missing subject claim")
	}

	return identity, nil
}

func (c *Client) verifyIDToken(ctx context.Context, rawJWT string, doc DiscoveryDocument, p ResolvedProvider, expectedNonce string) (map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid jwt structure")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode jwt header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("parse jwt header: %w", err)
	}
	if !isAllowedJWSAlg(header.Alg) {
		return nil, fmt.Errorf("unsupported or disallowed jwt algorithm %q", header.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode jwt payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode jwt signature: %w", err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])

	keys, err := c.getJWKS(ctx, doc.JWKSURI, false)
	if err != nil {
		return nil, err
	}
	key, found := findSigningKey(keys, header.Kid, header.Alg)
	if !found {
		keys, err = c.getJWKS(ctx, doc.JWKSURI, true)
		if err != nil {
			return nil, err
		}
		key, found = findSigningKey(keys, header.Kid, header.Alg)
	}
	if !found {
		return nil, fmt.Errorf("no matching signing key found in jwks for kid %q", header.Kid)
	}

	if err := verifyJWSSignature(header.Alg, signingInput, sigBytes, key.pub); err != nil {
		return nil, err
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parse jwt claims: %w", err)
	}

	// Validate issuer (including Entra ID multi-tenant {tenantid} template).
	tokenIss := strings.TrimRight(stringClaim(claims, "iss"), "/")
	expectedIss := strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	if strings.Contains(expectedIss, "{tenantid}") {
		tid := strings.TrimSpace(stringClaim(claims, "tid"))
		if tid == "" {
			return nil, fmt.Errorf("id_token missing tid claim required for multi-tenant issuer validation")
		}
		expectedIss = strings.ReplaceAll(expectedIss, "{tenantid}", tid)
	}
	if tokenIss == "" || tokenIss != expectedIss {
		return nil, fmt.Errorf("jwt issuer mismatch: got %q, want %q", tokenIss, expectedIss)
	}

	// Validate audience (string or array) and authorized party (azp).
	audList := stringSliceClaim(claims, "aud")
	if !containsString(audList, p.ClientID) {
		return nil, fmt.Errorf("jwt audience does not include client ID")
	}
	if azp := strings.TrimSpace(stringClaim(claims, "azp")); azp != "" && azp != p.ClientID {
		return nil, fmt.Errorf("jwt azp claim mismatch")
	}
	if len(audList) > 1 && strings.TrimSpace(stringClaim(claims, "azp")) == "" {
		return nil, fmt.Errorf("jwt with multiple audiences is missing azp claim")
	}

	// Validate exp and nbf with 60s leeway.
	nowUnix := c.now().UTC().Unix()
	expUnix, hasExp := int64Claim(claims, "exp")
	if !hasExp || expUnix+jwtLeewaySeconds < nowUnix {
		return nil, fmt.Errorf("jwt token is expired")
	}
	if nbfUnix, hasNbf := int64Claim(claims, "nbf"); hasNbf && nbfUnix-jwtLeewaySeconds > nowUnix {
		return nil, fmt.Errorf("jwt token is not yet valid")
	}

	// Constant-time nonce verification.
	if expectedNonce != "" {
		tokenNonce := stringClaim(claims, "nonce")
		if subtle.ConstantTimeCompare([]byte(tokenNonce), []byte(expectedNonce)) != 1 {
			return nil, fmt.Errorf("jwt nonce mismatch")
		}
	}

	return claims, nil
}

func findSigningKey(keys []jwkKey, kid, alg string) (jwkKey, bool) {
	if kid != "" {
		for _, k := range keys {
			if k.kid == kid && keyMatchesAlg(k, alg) {
				return k, true
			}
		}
		return jwkKey{}, false
	}

	var matched jwkKey
	count := 0
	for _, k := range keys {
		if keyMatchesAlg(k, alg) {
			matched = k
			count++
		}
	}
	if count == 1 {
		return matched, true
	}
	return jwkKey{}, false
}

func identityFromClaims(claims map[string]any, p ResolvedProvider, pt string) UserIdentity {
	subject := firstNonEmpty(stringClaim(claims, "sub"), stringClaim(claims, "oid"))
	email := strings.TrimSpace(stringClaim(claims, "email"))
	preferredUsername := strings.TrimSpace(stringClaim(claims, "preferred_username"))
	upn := strings.TrimSpace(stringClaim(claims, "upn"))
	name := strings.TrimSpace(stringClaim(claims, "name"))

	var emailVerified *bool
	if raw, ok := claims["email_verified"]; ok {
		if b, ok := raw.(bool); ok {
			emailVerified = &b
		}
	}

	groupsClaim := strings.TrimSpace(p.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = DefaultGroupsClaim
	}
	groups := extractClaimSlice(claims, groupsClaim)
	// Also capture Entra app roles and Keycloak realm_access.roles.
	groups = mergeUniqueStrings(groups, stringSliceClaim(claims, "roles"))
	if realmAccess, ok := claims["realm_access"].(map[string]any); ok {
		groups = mergeUniqueStrings(groups, stringSliceClaim(realmAccess, "roles"))
	}

	username := firstNonEmpty(email, preferredUsername, upn)
	displayName := name

	return UserIdentity{
		Subject:       subject,
		Username:      username,
		DisplayName:   displayName,
		Email:         email,
		EmailVerified: emailVerified,
		Groups:        groups,
		ProviderID:    p.ID,
		ProviderSlug:  p.Slug,
		ProviderType:  pt,
		ProviderName:  p.Name,
	}
}

func (c *Client) exchangeGitHub(ctx context.Context, p ResolvedProvider, code, redirectURI string) (UserIdentity, error) {
	baseURL := githubBaseURL(p)
	apiBase := githubAPIBaseURL(p)

	form := url.Values{}
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", p.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

	tokenBody, err := c.doPOSTForm(ctx, baseURL+"/login/oauth/access_token", form, map[string]string{
		"Accept":     "application/json",
		"User-Agent": "OpenBadger",
	})
	if err != nil {
		return UserIdentity{}, fmt.Errorf("github token exchange failed: %w", err)
	}

	var tokenResp struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(tokenBody, &tokenResp); err != nil {
		return UserIdentity{}, fmt.Errorf("decode github token response: %w", err)
	}
	if tokenResp.Error != "" {
		return UserIdentity{}, fmt.Errorf("github oauth error: %s", firstNonEmpty(tokenResp.ErrorDescription, tokenResp.Error))
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return UserIdentity{}, fmt.Errorf("github token response is missing access_token")
	}

	headers := map[string]string{
		"Authorization": "Bearer " + tokenResp.AccessToken,
		"Accept":        "application/vnd.github+json",
		"User-Agent":    "OpenBadger",
	}

	userBody, err := c.doGET(ctx, apiBase+"/user", headers)
	if err != nil {
		return UserIdentity{}, fmt.Errorf("fetch github user profile: %w", err)
	}
	var ghUser struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(userBody, &ghUser); err != nil {
		return UserIdentity{}, fmt.Errorf("decode github user profile: %w", err)
	}

	email := strings.TrimSpace(ghUser.Email)
	var emailVerified *bool
	if emailsBody, err := c.doGET(ctx, apiBase+"/user/emails", headers); err == nil {
		var emails []struct {
			Email    string `json:"email"`
			Primary  bool   `json:"primary"`
			Verified bool   `json:"verified"`
		}
		if json.Unmarshal(emailsBody, &emails) == nil {
			var fallbackVerified string
			for _, e := range emails {
				if e.Primary && e.Verified && strings.TrimSpace(e.Email) != "" {
					email = strings.TrimSpace(e.Email)
					t := true
					emailVerified = &t
					break
				}
				if e.Verified && fallbackVerified == "" && strings.TrimSpace(e.Email) != "" {
					fallbackVerified = strings.TrimSpace(e.Email)
				}
			}
			if emailVerified == nil && fallbackVerified != "" {
				email = fallbackVerified
				t := true
				emailVerified = &t
			}
		}
	}

	var groups []string
	if len(p.AllowedGroups) > 0 || len(p.AdminGroups) > 0 {
		if orgsBody, err := c.doGET(ctx, apiBase+"/user/orgs", headers); err == nil {
			var orgs []struct {
				Login string `json:"login"`
			}
			if json.Unmarshal(orgsBody, &orgs) == nil {
				for _, org := range orgs {
					if login := strings.TrimSpace(org.Login); login != "" {
						groups = append(groups, login)
					}
				}
			}
		}
	}

	username := firstNonEmpty(email, ghUser.Login)
	displayName := firstNonEmpty(strings.TrimSpace(ghUser.Name), ghUser.Login, email)
	subject := ""
	if ghUser.ID != 0 {
		subject = fmt.Sprintf("%d", ghUser.ID)
	} else {
		subject = ghUser.Login
	}

	return UserIdentity{
		Subject:       subject,
		Username:      username,
		DisplayName:   displayName,
		Email:         email,
		EmailVerified: emailVerified,
		Groups:        groups,
		ProviderID:    p.ID,
		ProviderSlug:  p.Slug,
		ProviderType:  ProviderGitHub,
		ProviderName:  p.Name,
	}, nil
}

func githubBaseURL(p ResolvedProvider) string {
	if s := strings.TrimRight(strings.TrimSpace(p.GitHubBaseURL), "/"); s != "" {
		return s
	}
	return "https://github.com"
}

func githubAPIBaseURL(p ResolvedProvider) string {
	if s := strings.TrimRight(strings.TrimSpace(p.GitHubAPIBaseURL), "/"); s != "" {
		return s
	}
	return "https://api.github.com"
}

func (c *Client) doGET(ctx context.Context, rawURL string, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d from %s", resp.StatusCode, rawURL)
	}
	return body, nil
}

func (c *Client) doPOSTForm(ctx context.Context, rawURL string, form url.Values, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d from %s", resp.StatusCode, rawURL)
	}
	return body, nil
}

func stringClaim(claims map[string]any, key string) string {
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func int64Claim(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		parsed, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func stringSliceClaim(claims map[string]any, key string) []string {
	v, ok := claims[key]
	if !ok || v == nil {
		return nil
	}
	switch typed := v.(type) {
	case string:
		if trimmed := strings.TrimSpace(typed); trimmed != "" {
			return []string{trimmed}
		}
		return nil
	case []string:
		return NormalizeStringList(typed)
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func extractClaimSlice(claims map[string]any, path string) []string {
	if direct := stringSliceClaim(claims, path); len(direct) > 0 {
		return direct
	}
	if !strings.Contains(path, ".") {
		return nil
	}
	parts := strings.Split(path, ".")
	var current any = claims
	for i, part := range parts {
		m, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		if i == len(parts)-1 {
			return stringSliceClaim(m, part)
		}
		current = m[part]
	}
	return nil
}

func mergeUniqueStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	combined := make([]string, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return NormalizeStringList(combined)
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
