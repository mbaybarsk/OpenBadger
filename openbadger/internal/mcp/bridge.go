package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// BridgeConfig configures the stdio-to-Streamable-HTTP MCP proxy.
type BridgeConfig struct {
	BaseURL     string
	Token       string
	InsecureTLS bool
	HTTPClient  *http.Client
}

// NormalizeMCPURL validates raw as an http(s) URL and appends /mcp when the
// path is empty or "/".
func NormalizeMCPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("mcp url is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid mcp url %q: %w", trimmed, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("invalid mcp url scheme %q (must be http or https)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("invalid mcp url %q: host is required", trimmed)
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/mcp"
	}
	return parsed.String(), nil
}

// ServeStdioBridge proxies newline-delimited JSON-RPC 2.0 MCP traffic from r/w
// to a remote OpenBadger Streamable HTTP /mcp endpoint.
func ServeStdioBridge(ctx context.Context, r io.Reader, w io.Writer, cfg BridgeConfig) error {
	endpoint, err := NormalizeMCPURL(cfg.BaseURL)
	if err != nil {
		return err
	}

	client := cfg.HTTPClient
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.InsecureTLS {
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user-requested flag
		}
		client = &http.Client{
			Timeout:   60 * time.Second,
			Transport: transport,
		}
	}

	token := strings.TrimSpace(cfg.Token)
	var sessionID string
	var protocolVersion string
	var writeMu sync.Mutex

	writeLine := func(data []byte) error {
		var compact bytes.Buffer
		if err := compactJSON(&compact, data); err != nil {
			compact.Write(bytes.TrimSpace(data))
		}
		compact.WriteByte('\n')

		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := w.Write(compact.Bytes())
		return err
	}

	defer func() {
		if sessionID == "" {
			return
		}
		delCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(delCtx, http.MethodDelete, endpoint, nil)
		if err != nil {
			return
		}
		req.Header.Set(HeaderSessionID, sessionID)
		if protocolVersion != "" {
			req.Header.Set(HeaderProtocolVersion, protocolVersion)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()

	reader := bufio.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			reqID, hasID := extractRequestID(trimmed)

			httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(trimmed))
			if err != nil {
				if hasID {
					out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, fmt.Sprintf("build mcp request: %v", err)))
					if wErr := writeLine(out); wErr != nil {
						return wErr
					}
				}
				continue
			}

			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("Accept", "application/json, text/event-stream")
			if token != "" {
				httpReq.Header.Set("Authorization", "Bearer "+token)
			}
			if sessionID != "" {
				httpReq.Header.Set(HeaderSessionID, sessionID)
			}
			if protocolVersion != "" {
				httpReq.Header.Set(HeaderProtocolVersion, protocolVersion)
			}

			httpResp, err := client.Do(httpReq)
			if err != nil {
				if hasID {
					out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, fmt.Sprintf("openbadger mcp request failed (%s): %v", endpoint, err)))
					if wErr := writeLine(out); wErr != nil {
						return wErr
					}
				}
			} else {
				if sid := strings.TrimSpace(httpResp.Header.Get(HeaderSessionID)); sid != "" {
					sessionID = sid
				}
				if pv := strings.TrimSpace(httpResp.Header.Get(HeaderProtocolVersion)); pv != "" {
					protocolVersion = pv
				}

				respBody, bodyErr := io.ReadAll(io.LimitReader(httpResp.Body, maxHTTPRequestBytes*4))
				_ = httpResp.Body.Close()

				switch {
				case httpResp.StatusCode == http.StatusAccepted || httpResp.StatusCode == http.StatusNoContent:
					// Notification accepted; emit nothing on stdout.
				case httpResp.StatusCode >= 200 && httpResp.StatusCode < 300:
					if bodyErr != nil {
						if hasID {
							out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, fmt.Sprintf("read mcp response: %v", bodyErr)))
							if wErr := writeLine(out); wErr != nil {
								return wErr
							}
						}
					} else if len(bytes.TrimSpace(respBody)) > 0 {
						if wErr := writeLine(respBody); wErr != nil {
							return wErr
						}
					}
				case httpResp.StatusCode == http.StatusUnauthorized:
					if hasID {
						out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, "authentication failed (HTTP 401): set a valid Bearer token via --token or OPENBADGER_MCP_TOKEN"))
						if wErr := writeLine(out); wErr != nil {
							return wErr
						}
					}
				case httpResp.StatusCode == http.StatusForbidden:
					if hasID {
						out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, "access denied (HTTP 403): token lacks required scope (use a read or admin API token)"))
						if wErr := writeLine(out); wErr != nil {
							return wErr
						}
					}
				default:
					if hasID {
						msg := strings.TrimSpace(string(respBody))
						if len(msg) > 256 {
							msg = msg[:256]
						}
						if msg == "" {
							msg = http.StatusText(httpResp.StatusCode)
						}
						out, _ := marshalResponse(errorResponse(reqID, ErrCodeServerError, fmt.Sprintf("openbadger mcp returned HTTP %d: %s", httpResp.StatusCode, msg)))
						if wErr := writeLine(out); wErr != nil {
							return wErr
						}
					}
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if ctx.Err() != nil {
				return nil
			}
			return readErr
		}
	}
}

func extractRequestID(raw []byte) (json.RawMessage, bool) {
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false
	}
	if isEmptyID(probe.ID) {
		return nil, false
	}
	return bytes.TrimSpace(probe.ID), true
}

func compactJSON(dst *bytes.Buffer, src []byte) error {
	return json.Compact(dst, bytes.TrimSpace(src))
}
