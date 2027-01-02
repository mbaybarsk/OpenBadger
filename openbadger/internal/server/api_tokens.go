package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

const (
	apiTokenPrefixLabel = "ob_live_"
	apiScopeRead        = "read"
	apiScopeMetrics     = "metrics"
	apiScopeAdmin       = "admin"
)

var (
	errInvalidAPIToken   = errors.New("invalid api token")
	errInsufficientScope = errors.New("insufficient api token scope")
)

type apiTokenStore interface {
	CreateAPIToken(ctx context.Context, params sqlite.CreateAPITokenParams) (sqlite.APIToken, error)
	ListAPITokens(ctx context.Context) ([]sqlite.APIToken, error)
	LookupAPITokenByHash(ctx context.Context, tokenHash string) (sqlite.APIToken, error)
	TouchAPITokenLastUsed(ctx context.Context, id string, usedAt time.Time) error
	RevokeAPIToken(ctx context.Context, id string) error
	DeleteAPIToken(ctx context.Context, id string) error
}

type apiTokenService struct {
	store apiTokenStore
	now   func() time.Time
}

func newAPITokenService(store apiTokenStore) *apiTokenService {
	return &apiTokenService{
		store: store,
		now:   time.Now,
	}
}

func (s *apiTokenService) Generate(ctx context.Context, name string, scopes []string, expiresDays int, createdBy string) (string, sqlite.APIToken, error) {
	if s == nil || s.store == nil {
		return "", sqlite.APIToken{}, errServiceUnavailable("api token")
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return "", sqlite.APIToken{}, fmt.Errorf("token name is required")
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", sqlite.APIToken{}, fmt.Errorf("generate api token: %w", err)
	}

	rawToken := apiTokenPrefixLabel + base64.RawURLEncoding.EncodeToString(rawBytes)
	tokenHash := hashAPIToken(rawToken)
	tokenPrefix := rawToken
	if len(tokenPrefix) > 14 {
		tokenPrefix = tokenPrefix[:14] + "..."
	}

	var expiresAt *time.Time
	if expiresDays > 0 {
		t := s.now().UTC().Add(time.Duration(expiresDays) * 24 * time.Hour)
		expiresAt = &t
	}

	normalizedScopes := normalizeScopes(scopes)

	record, err := s.store.CreateAPIToken(ctx, sqlite.CreateAPITokenParams{
		Name:        name,
		TokenPrefix: tokenPrefix,
		TokenHash:   tokenHash,
		Scopes:      normalizedScopes,
		CreatedBy:   strings.TrimSpace(createdBy),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		return "", sqlite.APIToken{}, err
	}

	return rawToken, record, nil
}

func (s *apiTokenService) Verify(ctx context.Context, rawToken string, requiredScope string) (sqlite.APIToken, error) {
	if s == nil || s.store == nil {
		return sqlite.APIToken{}, errServiceUnavailable("api token")
	}

	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" {
		return sqlite.APIToken{}, errInvalidAPIToken
	}

	record, err := s.store.LookupAPITokenByHash(ctx, hashAPIToken(trimmed))
	if err != nil {
		if errors.Is(err, sqlite.ErrAPITokenNotFound) {
			return sqlite.APIToken{}, errInvalidAPIToken
		}
		return sqlite.APIToken{}, err
	}

	now := s.now().UTC()
	if record.ExpiresAt != nil && !record.ExpiresAt.After(now) {
		return sqlite.APIToken{}, errInvalidAPIToken
	}

	if requiredScope != "" && !tokenHasScope(record.Scopes, requiredScope) {
		return sqlite.APIToken{}, errInsufficientScope
	}

	if record.LastUsedAt == nil || now.Sub(*record.LastUsedAt) >= time.Minute {
		_ = s.store.TouchAPITokenLastUsed(ctx, record.ID, now)
	}

	return record, nil
}

func (s *apiTokenService) List(ctx context.Context) ([]sqlite.APIToken, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("api token")
	}
	return s.store.ListAPITokens(ctx)
}

func (s *apiTokenService) Revoke(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("api token")
	}
	return s.store.RevokeAPIToken(ctx, id)
}

func (s *apiTokenService) Delete(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("api token")
	}
	return s.store.DeleteAPIToken(ctx, id)
}

func hashAPIToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

func normalizeScopes(scopes []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case apiScopeRead, apiScopeMetrics, apiScopeAdmin:
			key := strings.ToLower(strings.TrimSpace(s))
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, key)
			}
		}
	}
	if len(out) == 0 {
		return []string{apiScopeRead}
	}
	return out
}

func tokenHasScope(scopes []string, required string) bool {
	required = strings.ToLower(strings.TrimSpace(required))
	for _, s := range scopes {
		scope := strings.ToLower(strings.TrimSpace(s))
		if scope == apiScopeAdmin {
			return true
		}
		if scope == required {
			return true
		}
		if required == apiScopeMetrics && scope == apiScopeRead {
			return true
		}
	}
	return false
}

func extractBearerToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return apiKey
	}
	return ""
}

func requireAPIAuth(adminAuth *adminAuthService, tokenSvc *apiTokenService, requiredScope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Check valid session cookie first (admin = full scope, viewer = read + metrics).
		if adminAuth != nil && adminAuth.enabled() {
			if identity, err := adminAuth.authenticatedIdentity(r); err == nil {
				isAdmin := sso.NormalizeRole(identity.Role) == sso.RoleAdmin
				if strings.EqualFold(strings.TrimSpace(requiredScope), apiScopeAdmin) && !isAdmin {
					writeJSONError(w, http.StatusForbidden, "administrator privileges are required for this endpoint")
					return
				}
				ctx := withSessionIdentity(r.Context(), identity)
				ctx = context.WithValue(ctx, apiAdminAccessContextKey, isAdmin)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// 2. Check Bearer token / X-API-Key header.
		token := extractBearerToken(r)
		if token != "" && tokenSvc != nil {
			record, err := tokenSvc.Verify(r.Context(), token, requiredScope)
			if err == nil {
				ctx := context.WithValue(r.Context(), adminUsernameContextKey, "token:"+record.Name)
				ctx = context.WithValue(ctx, apiAdminAccessContextKey, tokenHasScope(record.Scopes, apiScopeAdmin))
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if errors.Is(err, errInsufficientScope) {
				writeJSONError(w, http.StatusForbidden, "insufficient token scope")
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="openbadger"`)
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		if (adminAuth == nil || !adminAuth.enabled()) && tokenSvc == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "authentication service unavailable")
			return
		}

		w.Header().Set("WWW-Authenticate", `Bearer realm="openbadger"`)
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
	})
}

const apiAdminAccessContextKey adminContextKey = "api_admin_access"

func apiHasAdminAccess(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	allowed, _ := ctx.Value(apiAdminAccessContextKey).(bool)
	return allowed
}
