package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
)

const (
	adminSessionCookieName = "openbadger_admin_session"
	sessionVersionV2       = "v2"
)

var (
	errInvalidAdminCredentials = errors.New("invalid admin credentials")
	errInvalidAdminSession     = errors.New("invalid admin session")
)

type adminContextKey string

const (
	adminUsernameContextKey adminContextKey = "admin_username"
	adminIdentityContextKey adminContextKey = "admin_identity"
)

type SessionIdentity struct {
	Username    string `json:"u"`
	DisplayName string `json:"d,omitempty"`
	Email       string `json:"e,omitempty"`
	Provider    string `json:"p,omitempty"`
	ProviderID  string `json:"pid,omitempty"`
	Role        string `json:"r,omitempty"`
	ExpiresUnix int64  `json:"exp"`
}

type adminAuthService struct {
	username          string
	password          string
	secret            []byte
	ttl               time.Duration
	trustProxyHeaders bool
	now               func() time.Time
}

func newAdminAuthService(username string, password string, secret string, ttl time.Duration, now func() time.Time) *adminAuthService {
	if now == nil {
		now = time.Now
	}

	if ttl <= 0 {
		ttl = 12 * time.Hour
	}

	return &adminAuthService{
		username: strings.TrimSpace(username),
		password: password,
		secret:   []byte(strings.TrimSpace(secret)),
		ttl:      ttl,
		now:      now,
	}
}

func (s *adminAuthService) WithTrustProxyHeaders(trust bool) *adminAuthService {
	if s == nil {
		return nil
	}
	s.trustProxyHeaders = trust
	return s
}

func (s *adminAuthService) enabled() bool {
	return s != nil && s.username != "" && s.password != "" && len(s.secret) > 0
}

func (s *adminAuthService) Authenticate(username string, password string) error {
	if !s.enabled() {
		return errServiceUnavailable("admin auth")
	}

	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(s.username)) != 1 || subtle.ConstantTimeCompare([]byte(password), []byte(s.password)) != 1 {
		return errInvalidAdminCredentials
	}

	return nil
}

func (s *adminAuthService) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.enabled() {
			http.Error(w, "admin auth unavailable", http.StatusServiceUnavailable)
			return
		}

		identity, err := s.authenticatedIdentity(r)
		if err != nil {
			s.clearSession(w, r)
			redirectToLogin(w, r)
			return
		}

		next.ServeHTTP(w, r.WithContext(withSessionIdentity(r.Context(), identity)))
	})
}

func (s *adminAuthService) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.enabled() {
			http.Error(w, "admin auth unavailable", http.StatusServiceUnavailable)
			return
		}

		identity, err := s.authenticatedIdentity(r)
		if err != nil {
			s.clearSession(w, r)
			redirectToLogin(w, r)
			return
		}

		if sso.NormalizeRole(identity.Role) != sso.RoleAdmin {
			if wantsJSON(r) || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/debug/") {
				writeJSONError(w, http.StatusForbidden, "administrator privileges are required for this action")
				return
			}
			redirectWithFlash(w, r, "/", "", "Administrator privileges are required for this action.")
			return
		}

		next.ServeHTTP(w, r.WithContext(withSessionIdentity(r.Context(), identity)))
	})
}

func withSessionIdentity(ctx context.Context, identity SessionIdentity) context.Context {
	ctx = context.WithValue(ctx, adminUsernameContextKey, identity.Username)
	ctx = context.WithValue(ctx, adminIdentityContextKey, identity)
	return ctx
}

func (s *adminAuthService) authenticatedIdentity(r *http.Request) (SessionIdentity, error) {
	if !s.enabled() {
		return SessionIdentity{}, errServiceUnavailable("admin auth")
	}

	cookie, err := r.Cookie(adminSessionCookieName)
	if err != nil {
		return SessionIdentity{}, errInvalidAdminSession
	}

	return s.verifySessionIdentity(cookie.Value)
}

func (s *adminAuthService) authenticatedUsername(r *http.Request) (string, error) {
	identity, err := s.authenticatedIdentity(r)
	if err != nil {
		return "", err
	}
	return identity.Username, nil
}

func (s *adminAuthService) BeginSession(w http.ResponseWriter, r *http.Request, username string) error {
	trimmed := strings.TrimSpace(username)
	return s.BeginIdentitySession(w, r, SessionIdentity{
		Username:    trimmed,
		DisplayName: trimmed,
		Provider:    "local",
		Role:        sso.RoleAdmin,
	})
}

func (s *adminAuthService) BeginIdentitySession(w http.ResponseWriter, r *http.Request, identity SessionIdentity) error {
	value, expiresAt, err := s.issueIdentitySessionValue(identity)
	if err != nil {
		return err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, s.trustProxyHeaders),
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
	})

	return nil
}

func (s *adminAuthService) clearSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, s.trustProxyHeaders),
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
	})
}

func (s *adminAuthService) issueSessionValue(username string) (string, time.Time, error) {
	trimmed := strings.TrimSpace(username)
	return s.issueIdentitySessionValue(SessionIdentity{
		Username:    trimmed,
		DisplayName: trimmed,
		Provider:    "local",
		Role:        sso.RoleAdmin,
	})
}

func (s *adminAuthService) issueIdentitySessionValue(identity SessionIdentity) (string, time.Time, error) {
	if !s.enabled() {
		return "", time.Time{}, errServiceUnavailable("admin auth")
	}

	identity.Username = strings.TrimSpace(identity.Username)
	if identity.Username == "" {
		return "", time.Time{}, errInvalidAdminSession
	}
	if identity.DisplayName == "" {
		identity.DisplayName = identity.Username
	}
	if identity.Provider == "" {
		identity.Provider = "local"
	}
	identity.Role = sso.NormalizeRole(identity.Role)

	expiresAt := s.now().UTC().Add(s.ttl)
	identity.ExpiresUnix = expiresAt.Unix()

	rawJSON, err := json.Marshal(identity)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal session identity: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(rawJSON)
	payload := sessionVersionV2 + "." + encodedPayload
	signature := base64.RawURLEncoding.EncodeToString(s.sign(payload))
	return payload + "." + signature, expiresAt, nil
}

func (s *adminAuthService) verifySessionValue(value string) (string, error) {
	identity, err := s.verifySessionIdentity(value)
	if err != nil {
		return "", err
	}
	return identity.Username, nil
}

func (s *adminAuthService) verifySessionIdentity(value string) (SessionIdentity, error) {
	if !s.enabled() {
		return SessionIdentity{}, errServiceUnavailable("admin auth")
	}

	parts := strings.Split(strings.TrimSpace(value), ".")
	if len(parts) != 3 {
		return SessionIdentity{}, errInvalidAdminSession
	}

	payload := parts[0] + "." + parts[1]
	expected := s.sign(payload)
	provided, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return SessionIdentity{}, errInvalidAdminSession
	}

	if !hmac.Equal(provided, expected) {
		return SessionIdentity{}, errInvalidAdminSession
	}

	if parts[0] == sessionVersionV2 {
		rawJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return SessionIdentity{}, errInvalidAdminSession
		}
		var identity SessionIdentity
		if err := json.Unmarshal(rawJSON, &identity); err != nil {
			return SessionIdentity{}, errInvalidAdminSession
		}
		expiresAt := time.Unix(identity.ExpiresUnix, 0).UTC()
		if !expiresAt.After(s.now().UTC()) {
			return SessionIdentity{}, errInvalidAdminSession
		}
		identity.Username = strings.TrimSpace(identity.Username)
		if identity.Username == "" {
			return SessionIdentity{}, errInvalidAdminSession
		}
		if strings.TrimSpace(identity.DisplayName) == "" {
			identity.DisplayName = identity.Username
		}
		if strings.TrimSpace(identity.Provider) == "" {
			identity.Provider = "local"
		}
		identity.Role = sso.NormalizeRole(identity.Role)
		return identity, nil
	}

	// Backward-compatible legacy format: <base64url(username)>.<expiresUnix>.<sig>
	expiresUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return SessionIdentity{}, errInvalidAdminSession
	}

	expiresAt := time.Unix(expiresUnix, 0).UTC()
	if !expiresAt.After(s.now().UTC()) {
		return SessionIdentity{}, errInvalidAdminSession
	}

	usernameBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return SessionIdentity{}, errInvalidAdminSession
	}

	username := strings.TrimSpace(string(usernameBytes))
	if username == "" {
		return SessionIdentity{}, errInvalidAdminSession
	}

	return SessionIdentity{
		Username:    username,
		DisplayName: username,
		Provider:    "local",
		Role:        sso.RoleAdmin,
		ExpiresUnix: expiresUnix,
	}, nil
}

func (s *adminAuthService) sign(payload string) []byte {
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func adminUsernameFromContext(ctx context.Context) string {
	username, _ := ctx.Value(adminUsernameContextKey).(string)
	return username
}

func adminIdentityFromContext(ctx context.Context) SessionIdentity {
	if identity, ok := ctx.Value(adminIdentityContextKey).(SessionIdentity); ok && identity.Username != "" {
		return identity
	}
	username := adminUsernameFromContext(ctx)
	if username == "" {
		return SessionIdentity{}
	}
	return SessionIdentity{
		Username:    username,
		DisplayName: username,
		Provider:    "local",
		Role:        sso.RoleAdmin,
	}
}

func redirectToLogin(w http.ResponseWriter, r *http.Request) {
	location := "/login"
	if next := sanitizeNextPath(r.URL.RequestURI(), ""); next != "" && next != "/login" {
		location += "?next=" + url.QueryEscape(next)
	}

	http.Redirect(w, r, location, http.StatusSeeOther)
}

func sanitizeNextPath(value string, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}

	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() {
		return fallback
	}

	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return fallback
	}

	if strings.HasPrefix(value, "/login") || strings.HasPrefix(value, "/logout") || strings.HasPrefix(value, "/auth/sso") {
		return fallback
	}

	return value
}

func requestIsSecure(r *http.Request) bool {
	return requestIsSecureWithProxy(r, false)
}

func requestIsSecureWithProxy(r *http.Request, trustProxyHeaders bool) bool {
	if r != nil && r.TLS != nil {
		return true
	}
	if !trustProxyHeaders || r == nil {
		return false
	}

	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func adminAuthError(err error) string {
	if errors.Is(err, errInvalidAdminCredentials) {
		return "Invalid username or password"
	}

	return fmt.Sprintf("%v", err)
}
