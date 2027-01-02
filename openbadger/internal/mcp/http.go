package mcp

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

const (
	// HeaderSessionID is the MCP Streamable HTTP session header.
	HeaderSessionID = "Mcp-Session-Id"
	// HeaderProtocolVersion is the MCP Streamable HTTP protocol version header.
	HeaderProtocolVersion = "MCP-Protocol-Version"

	maxHTTPRequestBytes = 4 << 20 // 4 MiB
)

// HTTPHandler returns an http.Handler implementing the MCP Streamable HTTP transport.
// Optional trustedOrigins (e.g. from OPENBADGER_SERVER_PUBLIC_URL) are allowed in
// addition to same-host / loopback browser origins to protect against DNS rebinding.
func (s *Server) HTTPHandler(trustedOrigins ...string) http.Handler {
	allowed := make([]string, 0, len(trustedOrigins))
	for _, raw := range trustedOrigins {
		if norm := normalizeOrigin(raw); norm != "" {
			allowed = append(allowed, norm)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedOrigin(r, allowed) {
			out, _ := marshalResponse(errorResponse(nil, ErrCodeInvalidRequest, "origin not allowed"))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(out)
			return
		}

		switch r.Method {
		case http.MethodPost:
			s.handleHTTPPost(w, r)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func normalizeOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

func isAllowedOrigin(r *http.Request, trustedOrigins []string) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}

	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	normalized := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
	for _, allowed := range trustedOrigins {
		if normalized == allowed {
			return true
		}
	}

	reqHost := strings.ToLower(strings.TrimSpace(r.Host))
	originHost := strings.ToLower(strings.TrimSpace(parsed.Host))
	if reqHost != "" && originHost == reqHost {
		return true
	}

	return isLoopbackHost(parsed.Hostname()) && isLoopbackHost(hostnameOnly(reqHost))
}

func hostnameOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func (s *Server) handleHTTPPost(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPRequestBytes+1))
	if err != nil {
		out, _ := marshalResponse(errorResponse(nil, ErrCodeParseError, fmt.Sprintf("read body: %v", err)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(out)
		return
	}
	if len(body) > maxHTTPRequestBytes {
		out, _ := marshalResponse(errorResponse(nil, ErrCodeInvalidRequest, "request body too large"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write(out)
		return
	}

	respBytes, hasResp, isInit, negotiatedVersion, err := s.handleMessageDetailed(r.Context(), body)
	if err != nil {
		out, _ := marshalResponse(errorResponse(nil, ErrCodeInternalError, err.Error()))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(out)
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	if isInit && sessionID == "" {
		sessionID = uuid.NewString()
	}
	if sessionID != "" {
		w.Header().Set(HeaderSessionID, sessionID)
	}

	protocolVersion := negotiatedVersion
	if protocolVersion == "" {
		protocolVersion = strings.TrimSpace(r.Header.Get(HeaderProtocolVersion))
	}
	if protocolVersion != "" {
		w.Header().Set(HeaderProtocolVersion, protocolVersion)
	}

	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}
