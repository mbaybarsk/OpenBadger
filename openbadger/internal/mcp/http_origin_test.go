package mcp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPHandlerOriginValidation(t *testing.T) {
	t.Parallel()

	srv := NewServer(ServerInfo{Name: "openbadger", Version: "test"}, "")
	handler := srv.HTTPHandler("https://openbadger.example.com")

	initPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)

	tests := []struct {
		name       string
		host       string
		origin     string
		wantStatus int
	}{
		{
			name:       "no origin header allowed for native CLI clients",
			host:       "127.0.0.1:8080",
			origin:     "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "same host origin allowed",
			host:       "127.0.0.1:8080",
			origin:     "http://127.0.0.1:8080",
			wantStatus: http.StatusOK,
		},
		{
			name:       "loopback equivalence allowed for local server",
			host:       "127.0.0.1:8080",
			origin:     "http://localhost:8080",
			wantStatus: http.StatusOK,
		},
		{
			name:       "configured public URL trusted origin allowed",
			host:       "openbadger-internal:8080",
			origin:     "https://openbadger.example.com",
			wantStatus: http.StatusOK,
		},
		{
			name:       "cross-origin evil domain rejected (DNS rebinding protection)",
			host:       "127.0.0.1:8080",
			origin:     "https://evil.example.net",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "invalid origin scheme rejected",
			host:       "127.0.0.1:8080",
			origin:     "null",
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(initPayload))
			req.Host = tc.host
			req.Header.Set("Content-Type", "application/json")
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}
