package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultAuthRateLimitMax    = 10
	defaultAuthRateLimitWindow = 5 * time.Minute
	maxRateLimiterEntries      = 4096

	contentSecurityPolicyValue = "default-src 'self'; " +
		"script-src 'self' 'unsafe-inline'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data:; " +
		"font-src 'self' data:; " +
		"connect-src 'self'; " +
		"object-src 'none'; " +
		"base-uri 'self'; " +
		"frame-ancestors 'none'; " +
		"form-action 'self'"
)

func withSecurityHeaders(next http.Handler, trustProxyHeaders bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", contentSecurityPolicyValue)
		if requestIsSecureWithProxy(r, trustProxyHeaders) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func withCrossOriginProtection(next http.Handler, publicURL string) http.Handler {
	cop := http.NewCrossOriginProtection()
	if origin := extractOrigin(publicURL); origin != "" {
		_ = cop.AddTrustedOrigin(origin)
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantsJSON(r) || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/debug/") || r.URL.Path == "/mcp" {
			writeJSONError(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
	}))
	return cop.Handler(next)
}

func extractOrigin(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

type rateLimitBucket struct {
	attempts []time.Time
}

// authRateLimiter tracks failed authentication attempts in a sliding time window
// per key (client IP and/or username) to mitigate password and TOTP brute force.
type authRateLimiter struct {
	mu                sync.Mutex
	maxAttempts       int
	window            time.Duration
	trustProxyHeaders bool
	now               func() time.Time
	buckets           map[string]*rateLimitBucket
}

func newAuthRateLimiter(maxAttempts int, window time.Duration, trustProxyHeaders bool, now func() time.Time) *authRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = defaultAuthRateLimitMax
	}
	if window <= 0 {
		window = defaultAuthRateLimitWindow
	}
	if now == nil {
		now = time.Now
	}
	return &authRateLimiter{
		maxAttempts:       maxAttempts,
		window:            window,
		trustProxyHeaders: trustProxyHeaders,
		now:               now,
		buckets:           make(map[string]*rateLimitBucket),
	}
}

func (l *authRateLimiter) clientKey(r *http.Request, scope string) string {
	ip := clientIPAddress(r, l != nil && l.trustProxyHeaders)
	if ip == "" {
		ip = "unknown"
	}
	return scope + ":" + ip
}

func (l *authRateLimiter) Allow(key string) (bool, time.Duration) {
	if l == nil || strings.TrimSpace(key) == "" {
		return true, 0
	}

	now := l.now().UTC()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	bucket, ok := l.buckets[key]
	if !ok {
		return true, 0
	}

	kept := bucket.attempts[:0]
	for _, ts := range bucket.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	bucket.attempts = kept
	if len(kept) == 0 {
		delete(l.buckets, key)
		return true, 0
	}

	if len(kept) >= l.maxAttempts {
		retryAfter := kept[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}

	return true, 0
}

func (l *authRateLimiter) RecordFailure(key string) {
	if l == nil || strings.TrimSpace(key) == "" {
		return
	}

	now := l.now().UTC()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) >= maxRateLimiterEntries {
		for k, b := range l.buckets {
			kept := b.attempts[:0]
			for _, ts := range b.attempts {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(l.buckets, k)
			} else {
				b.attempts = kept
			}
		}
	}

	bucket, ok := l.buckets[key]
	if !ok {
		bucket = &rateLimitBucket{}
		l.buckets[key] = bucket
	}
	kept := bucket.attempts[:0]
	for _, ts := range bucket.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	bucket.attempts = append(kept, now)
}

func (l *authRateLimiter) Reset(key string) {
	if l == nil || strings.TrimSpace(key) == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

func clientIPAddress(r *http.Request, trustProxyHeaders bool) string {
	if r == nil {
		return ""
	}
	if trustProxyHeaders {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if idx := strings.Index(xff, ","); idx >= 0 {
				xff = strings.TrimSpace(xff[:idx])
			}
			if xff != "" {
				return xff
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func retryAfterSeconds(d time.Duration) string {
	secs := int(d.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	return fmt.Sprintf("%d", secs)
}
