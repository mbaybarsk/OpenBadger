package server

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

const (
	ssoFlowCookieName = "openbadger_sso_flow"
	ssoFlowCookieTTL  = 10 * time.Minute
)

type authProviderStore interface {
	CreateAuthProvider(ctx context.Context, req sso.CreateProviderRequest) (sso.Provider, error)
	ListAuthProviders(ctx context.Context) ([]sso.Provider, error)
	ListEnabledAuthProviders(ctx context.Context) ([]sso.Provider, error)
	GetAuthProviderByID(ctx context.Context, id string) (sso.ResolvedProvider, error)
	GetAuthProviderBySlug(ctx context.Context, slug string) (sso.ResolvedProvider, error)
	SetAuthProviderEnabled(ctx context.Context, id string, enabled bool) error
	DeleteAuthProvider(ctx context.Context, id string) error
}

type ssoFlowState struct {
	Slug         string `json:"slug"`
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	Next         string `json:"next"`
	Exp          int64  `json:"exp"`
}

type ssoService struct {
	store             authProviderStore
	envProvider       *sso.ResolvedProvider
	client            *sso.Client
	auth              *adminAuthService
	publicURL         string
	trustProxyHeaders bool
	disableLocalLogin bool
	now               func() time.Time
}

func newSSOService(store authProviderStore, ssoCfg config.SSOConfig, auth *adminAuthService, publicURL string, disableLocalLogin bool, client *sso.Client) *ssoService {
	if client == nil {
		client = sso.NewClient(nil, nil)
	}
	svc := &ssoService{
		store:             store,
		client:            client,
		auth:              auth,
		publicURL:         strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		disableLocalLogin: disableLocalLogin,
		now:               time.Now,
	}
	if ssoCfg.Enabled {
		if resolved, err := ssoCfg.ToResolvedProvider(); err == nil {
			svc.envProvider = &resolved
		}
	}
	return svc
}

func (s *ssoService) WithTrustProxyHeaders(trust bool) *ssoService {
	if s == nil {
		return nil
	}
	s.trustProxyHeaders = trust
	return s
}

func (s *ssoService) ListProviders(ctx context.Context) ([]sso.Provider, error) {
	if s == nil {
		return nil, nil
	}
	out := make([]sso.Provider, 0)
	seenSlugs := make(map[string]struct{})

	if s.envProvider != nil {
		out = append(out, s.envProvider.Provider)
		seenSlugs[strings.ToLower(s.envProvider.Slug)] = struct{}{}
	}
	if s.store != nil {
		dbProviders, err := s.store.ListAuthProviders(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range dbProviders {
			if _, dup := seenSlugs[strings.ToLower(p.Slug)]; dup {
				continue
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *ssoService) ListEnabledProviders(ctx context.Context) ([]sso.Provider, error) {
	if s == nil {
		return nil, nil
	}
	out := make([]sso.Provider, 0)
	seenSlugs := make(map[string]struct{})

	if s.envProvider != nil && s.envProvider.Enabled {
		out = append(out, s.envProvider.Provider)
		seenSlugs[strings.ToLower(s.envProvider.Slug)] = struct{}{}
	}
	if s.store != nil {
		dbProviders, err := s.store.ListEnabledAuthProviders(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range dbProviders {
			if _, dup := seenSlugs[strings.ToLower(p.Slug)]; dup {
				continue
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *ssoService) ResolveProviderBySlug(ctx context.Context, slug string) (sso.ResolvedProvider, error) {
	if s == nil {
		return sso.ResolvedProvider{}, sqlite.ErrAuthProviderNotFound
	}
	normalized := strings.ToLower(strings.TrimSpace(slug))
	if s.envProvider != nil && strings.EqualFold(s.envProvider.Slug, normalized) {
		return *s.envProvider, nil
	}
	if s.store == nil {
		return sso.ResolvedProvider{}, sqlite.ErrAuthProviderNotFound
	}
	return s.store.GetAuthProviderBySlug(ctx, normalized)
}

func (s *ssoService) ResolveProviderByID(ctx context.Context, id string) (sso.ResolvedProvider, error) {
	if s == nil {
		return sso.ResolvedProvider{}, sqlite.ErrAuthProviderNotFound
	}
	trimmed := strings.TrimSpace(id)
	if s.envProvider != nil && s.envProvider.ID == trimmed {
		return *s.envProvider, nil
	}
	if s.store == nil {
		return sso.ResolvedProvider{}, sqlite.ErrAuthProviderNotFound
	}
	return s.store.GetAuthProviderByID(ctx, trimmed)
}

func (s *ssoService) CreateProvider(ctx context.Context, req sso.CreateProviderRequest) (sso.Provider, error) {
	if s == nil || s.store == nil {
		return sso.Provider{}, errServiceUnavailable("sso")
	}
	if s.envProvider != nil && strings.TrimSpace(req.Slug) != "" {
		slug := sso.NormalizeSlug(req.Slug, req.ProviderType)
		if strings.EqualFold(slug, s.envProvider.Slug) {
			return sso.Provider{}, fmt.Errorf("slug %q is already reserved by the environment-configured SSO provider", slug)
		}
	}
	return s.store.CreateAuthProvider(ctx, req)
}

func (s *ssoService) SetEnabled(ctx context.Context, id string, enabled bool) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("sso")
	}
	if s.envProvider != nil && s.envProvider.ID == strings.TrimSpace(id) {
		return fmt.Errorf("environment-configured SSO providers cannot be toggled in the UI; update OPENBADGER_SSO_ENABLED instead")
	}
	return s.store.SetAuthProviderEnabled(ctx, id, enabled)
}

func (s *ssoService) DeleteProvider(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("sso")
	}
	if s.envProvider != nil && s.envProvider.ID == strings.TrimSpace(id) {
		return fmt.Errorf("environment-configured SSO providers cannot be deleted in the UI; update OPENBADGER_SSO_ENABLED instead")
	}
	return s.store.DeleteAuthProvider(ctx, id)
}

func (s *ssoService) TestProvider(ctx context.Context, id string) (sso.DiscoveryTestResult, error) {
	resolved, err := s.ResolveProviderByID(ctx, id)
	if err != nil {
		return sso.DiscoveryTestResult{}, err
	}
	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.client.TestProvider(testCtx, resolved)
}

func (s *ssoService) LocalLoginAllowed(ctx context.Context) bool {
	if s == nil || !s.disableLocalLogin {
		return true
	}
	enabled, err := s.ListEnabledProviders(ctx)
	if err != nil || len(enabled) == 0 {
		// Break-glass safety: never lock administrators out if no SSO provider is active.
		return true
	}
	return false
}

func (s *ssoService) BaseURL(r *http.Request) string {
	if s != nil && s.publicURL != "" {
		return s.publicURL
	}
	trustProxy := s != nil && s.trustProxyHeaders
	scheme := "http"
	if requestIsSecureWithProxy(r, trustProxy) {
		scheme = "https"
	}
	host := ""
	if r != nil {
		if trustProxy {
			if fwdHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
				if idx := strings.Index(fwdHost, ","); idx >= 0 {
					fwdHost = strings.TrimSpace(fwdHost[:idx])
				}
				host = fwdHost
			}
		}
		if host == "" {
			host = strings.TrimSpace(r.Host)
		}
	}
	if host == "" {
		host = "localhost:8080"
	}
	return scheme + "://" + host
}

func (s *ssoService) CallbackURL(r *http.Request, slug string) string {
	return s.BaseURL(r) + "/auth/sso/" + url.PathEscape(slug) + "/callback"
}

func (s *ssoService) HandleSSO(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.auth == nil || !s.auth.enabled() {
		http.Error(w, "SSO authentication unavailable", http.StatusServiceUnavailable)
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/auth/sso/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	slug, action := parts[0], parts[1]
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	switch action {
	case "login":
		s.handleLogin(w, r, slug)
	case "callback":
		s.handleCallback(w, r, slug)
	default:
		http.NotFound(w, r)
	}
}

func (s *ssoService) handleLogin(w http.ResponseWriter, r *http.Request, slug string) {
	provider, err := s.ResolveProviderBySlug(r.Context(), slug)
	if err != nil || !provider.Enabled {
		redirectLoginError(w, r, "Selected SSO provider is not available.")
		return
	}

	state, err := sso.GenerateRandomToken()
	if err != nil {
		redirectLoginError(w, r, "Could not start SSO sign-in flow.")
		return
	}
	nonce, err := sso.GenerateRandomToken()
	if err != nil {
		redirectLoginError(w, r, "Could not start SSO sign-in flow.")
		return
	}
	codeVerifier, codeChallenge, err := sso.GeneratePKCE()
	if err != nil {
		redirectLoginError(w, r, "Could not start SSO sign-in flow.")
		return
	}

	next := sanitizeNextPath(r.URL.Query().Get("next"), "/")
	flow := ssoFlowState{
		Slug:         provider.Slug,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		Next:         next,
		Exp:          s.now().UTC().Add(ssoFlowCookieTTL).Unix(),
	}

	if err := s.writeFlowCookie(w, r, flow); err != nil {
		redirectLoginError(w, r, "Could not store SSO session state.")
		return
	}

	callbackURL := s.CallbackURL(r, provider.Slug)
	authURL, err := s.client.BuildAuthURL(r.Context(), provider, callbackURL, state, nonce, codeChallenge)
	if err != nil {
		s.clearFlowCookie(w, r)
		redirectLoginError(w, r, fmt.Sprintf("Could not initialize %s sign-in: %v", provider.Name, err))
		return
	}

	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *ssoService) handleCallback(w http.ResponseWriter, r *http.Request, slug string) {
	flow, flowErr := s.readFlowCookie(r)
	s.clearFlowCookie(w, r)

	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		if desc == "" {
			desc = idpErr
		}
		redirectLoginError(w, r, fmt.Sprintf("SSO sign-in was declined: %s", desc))
		return
	}

	if flowErr != nil {
		redirectLoginError(w, r, "SSO sign-in session expired or is invalid. Please try again.")
		return
	}
	if !strings.EqualFold(flow.Slug, slug) {
		redirectLoginError(w, r, "SSO callback provider mismatch. Please try again.")
		return
	}
	if time.Unix(flow.Exp, 0).UTC().Before(s.now().UTC()) {
		redirectLoginError(w, r, "SSO sign-in attempt timed out. Please try again.")
		return
	}

	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if subtle.ConstantTimeCompare([]byte(state), []byte(flow.State)) != 1 {
		redirectLoginError(w, r, "Invalid SSO state parameter. Please try again.")
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		redirectLoginError(w, r, "Identity provider did not return an authorization code.")
		return
	}

	provider, err := s.ResolveProviderBySlug(r.Context(), slug)
	if err != nil || !provider.Enabled {
		redirectLoginError(w, r, "Selected SSO provider is no longer available.")
		return
	}

	callbackURL := s.CallbackURL(r, provider.Slug)
	user, err := s.client.ExchangeAndVerify(r.Context(), provider, code, callbackURL, flow.Nonce, flow.CodeVerifier)
	if err != nil {
		redirectLoginError(w, r, fmt.Sprintf("SSO verification failed: %v", err))
		return
	}

	role, err := sso.AuthorizeAndResolveRole(provider.Provider, user)
	if err != nil {
		if errors.Is(err, sso.ErrAccessDenied) {
			redirectLoginError(w, r, err.Error())
			return
		}
		redirectLoginError(w, r, "Account is not authorized to sign in.")
		return
	}

	identity := SessionIdentity{
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Email:       user.Email,
		Provider:    provider.Name,
		ProviderID:  provider.ID,
		Role:        role,
	}
	if err := s.auth.BeginIdentitySession(w, r, identity); err != nil {
		redirectLoginError(w, r, "Could not create user session.")
		return
	}

	http.Redirect(w, r, sanitizeNextPath(flow.Next, "/"), http.StatusSeeOther)
}

func (s *ssoService) writeFlowCookie(w http.ResponseWriter, r *http.Request, flow ssoFlowState) error {
	raw, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(s.auth.sign("sso." + payload))
	http.SetCookie(w, &http.Cookie{
		Name:     ssoFlowCookieName,
		Value:    payload + "." + sig,
		Path:     "/auth/sso/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, s.trustProxyHeaders),
		MaxAge:   int(ssoFlowCookieTTL.Seconds()),
		Expires:  time.Unix(flow.Exp, 0).UTC(),
	})
	return nil
}

func (s *ssoService) readFlowCookie(r *http.Request) (ssoFlowState, error) {
	cookie, err := r.Cookie(ssoFlowCookieName)
	if err != nil {
		return ssoFlowState{}, err
	}
	parts := strings.Split(strings.TrimSpace(cookie.Value), ".")
	if len(parts) != 2 {
		return ssoFlowState{}, fmt.Errorf("invalid flow cookie")
	}
	expected := s.auth.sign("sso." + parts[0])
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(provided, expected) {
		return ssoFlowState{}, fmt.Errorf("invalid flow cookie signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ssoFlowState{}, err
	}
	var flow ssoFlowState
	if err := json.Unmarshal(raw, &flow); err != nil {
		return ssoFlowState{}, err
	}
	return flow, nil
}

func (s *ssoService) clearFlowCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     ssoFlowCookieName,
		Value:    "",
		Path:     "/auth/sso/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, s.trustProxyHeaders),
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
	})
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, message string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(message), http.StatusSeeOther)
}
