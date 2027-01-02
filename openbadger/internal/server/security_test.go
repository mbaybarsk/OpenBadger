package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func TestSecurityHeadersAndHSTS(t *testing.T) {
	t.Parallel()

	handler := newHandler(HandlerOptions{TrustProxyHeaders: false})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Forwarded-Proto", "https") // ignored when TrustProxyHeaders is false
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q, want %q", header, got, want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("Content-Security-Policy = %q, want frame-ancestors 'none'", csp)
	}
	if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Fatalf("Strict-Transport-Security = %q, want empty when TrustProxyHeaders=false over HTTP", hsts)
	}

	trustedHandler := newHandler(HandlerOptions{TrustProxyHeaders: true})
	req2 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req2.Header.Set("X-Forwarded-Proto", "https")
	rec2 := httptest.NewRecorder()
	trustedHandler.ServeHTTP(rec2, req2)
	if hsts := rec2.Header().Get("Strict-Transport-Security"); hsts == "" {
		t.Fatal("expected Strict-Transport-Security header when TrustProxyHeaders=true and X-Forwarded-Proto=https")
	}
}

func TestCrossOriginProtectionRejectsCrossSitePost(t *testing.T) {
	t.Parallel()

	authSvc := newAdminAuthService("admin", "supersecret", "session-secret-1234567890", time.Hour, nil)
	handler := newHandler(HandlerOptions{
		AdminAuthService: authSvc,
		PublicURL:        "https://openbadger.example.com",
	})

	// Cross-site POST from untrusted origin must be rejected with 403.
	form := url.Values{"username": {"admin"}, "password": {"supersecret"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Host = "openbadger.local:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://attacker.example.net")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status = %d, want 403", rec.Code)
	}

	// Trusted PublicURL origin must be allowed through CSRF check.
	reqTrusted := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	reqTrusted.Host = "openbadger.local:8080"
	reqTrusted.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqTrusted.Header.Set("Origin", "https://openbadger.example.com")
	reqTrusted.Header.Set("Sec-Fetch-Site", "same-origin")
	recTrusted := httptest.NewRecorder()
	handler.ServeHTTP(recTrusted, reqTrusted)

	if recTrusted.Code != http.StatusSeeOther {
		t.Fatalf("trusted origin POST status = %d, want 303", recTrusted.Code)
	}
}

func TestLoginRateLimiterEnforcesLimitAndResetsOnSuccess(t *testing.T) {
	t.Parallel()

	authSvc := newAdminAuthService("admin", "correct-password", "session-secret-1234567890", time.Hour, nil)
	handler := newHandler(HandlerOptions{AdminAuthService: authSvc})

	for i := 0; i < defaultAuthRateLimitMax; i++ {
		form := url.Values{"username": {"admin"}, "password": {"wrong-password"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.RemoteAddr = "198.51.100.10:54321"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}

	// Next attempt from same IP must be rate-limited with 429 and Retry-After.
	form := url.Values{"username": {"admin"}, "password": {"correct-password"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.RemoteAddr = "198.51.100.10:54322"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}

func TestReadyzChecksReadinessFunc(t *testing.T) {
	t.Parallel()

	healthy := newHandler(HandlerOptions{
		ReadinessCheck: func(context.Context) error { return nil },
	})
	rec := httptest.NewRecorder()
	healthy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthy /readyz status = %d, want 200", rec.Code)
	}

	unhealthy := newHandler(HandlerOptions{
		ReadinessCheck: func(context.Context) error { return errors.New("db locked") },
	})
	rec2 := httptest.NewRecorder()
	unhealthy.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy /readyz status = %d, want 503", rec2.Code)
	}
}

func TestSSOBaseURLRespectsTrustProxyHeaders(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "http://internal.local:8080/login", nil)
	req.Host = "internal.local:8080"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "spoofed.example.com")

	untrusted := newSSOService(nil, config.SSOConfig{}, nil, "", false, nil)
	if got := untrusted.BaseURL(req); got != "http://internal.local:8080" {
		t.Fatalf("untrusted BaseURL = %q, want http://internal.local:8080", got)
	}

	trusted := newSSOService(nil, config.SSOConfig{}, nil, "", false, nil).WithTrustProxyHeaders(true)
	if got := trusted.BaseURL(req); got != "https://spoofed.example.com" {
		t.Fatalf("trusted BaseURL = %q, want https://spoofed.example.com", got)
	}
}

func TestAssetsPaginationOffsetAndHighLimit(t *testing.T) {
	t.Parallel()

	var captured sqlite.ListAssetsParams
	store := &capturingAssetStore{onList: func(p sqlite.ListAssetsParams) { captured = p }}
	svc := newAssetService(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/assets?limit=1500&offset=25", nil)
	rec := httptest.NewRecorder()
	assetsHandler(svc).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if captured.Limit != 1500 || captured.Offset != 25 {
		t.Fatalf("captured params = %+v, want Limit=1500 Offset=25", captured)
	}

	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/assets?offset=-1", nil)
	badRec := httptest.NewRecorder()
	assetsHandler(svc).ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("negative offset status = %d, want 400", badRec.Code)
	}
}

type capturingAssetStore struct {
	onList func(sqlite.ListAssetsParams)
}

func (c *capturingAssetStore) ListAssets(_ context.Context, params sqlite.ListAssetsParams) ([]sqlite.AssetListItem, error) {
	if c.onList != nil {
		c.onList(params)
	}
	return []sqlite.AssetListItem{}, nil
}

func (c *capturingAssetStore) GetAssetDetail(_ context.Context, _ string) (sqlite.AssetDetail, error) {
	return sqlite.AssetDetail{}, sqlite.ErrAssetNotFound
}
