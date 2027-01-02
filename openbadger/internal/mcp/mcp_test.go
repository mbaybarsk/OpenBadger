package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer() *Server {
	s := NewServer(ServerInfo{Name: "test-server", Version: "1.0.0"}, "Test instructions.")

	s.RegisterTool(ToolDef{
		Tool: Tool{
			Name:        "echo",
			Description: "Echoes text back",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"text": map[string]any{"type": "string"},
				},
			},
			Annotations: &ToolAnnotations{
				ReadOnlyHint: BoolPtr(true),
			},
		},
		RequiresAdmin: false,
		Handler: func(ctx context.Context, args json.RawMessage) (CallToolResult, error) {
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(args, &p)
			return TextResult(p.Text), nil
		},
	})

	s.RegisterTool(ToolDef{
		Tool: Tool{
			Name:        "admin_action",
			Description: "Admin-only tool",
			InputSchema: map[string]any{"type": "object"},
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (CallToolResult, error) {
			return TextResult("admin-ok"), nil
		},
	})

	s.RegisterResource(ResourceDef{
		Resource: Resource{
			URI:      "test://static",
			Name:     "Static",
			MIMEType: "application/json",
		},
		Handler: func(ctx context.Context, uri string) (ResourceContents, error) {
			return ResourceContents{URI: uri, MIMEType: "application/json", Text: `{"ok":true}`}, nil
		},
	})

	s.RegisterResourceTemplate(ResourceTemplateDef{
		Template: ResourceTemplate{
			URITemplate: "test://items/{id}",
			Name:        "Item",
			MIMEType:    "application/json",
		},
		Match: func(uri string) (map[string]string, bool) {
			if strings.HasPrefix(uri, "test://items/") {
				id := strings.TrimPrefix(uri, "test://items/")
				if id != "" {
					return map[string]string{"id": id}, true
				}
			}
			return nil, false
		},
		Handler: func(ctx context.Context, uri string, vars map[string]string) (ResourceContents, error) {
			return ResourceContents{URI: uri, MIMEType: "application/json", Text: `{"id":"` + vars["id"] + `"}`}, nil
		},
	})

	s.RegisterPrompt(PromptDef{
		Prompt: Prompt{
			Name:        "greet",
			Description: "Greets a user",
			Arguments:   []PromptArgument{{Name: "name", Required: true}},
		},
		Handler: func(ctx context.Context, args map[string]string) (GetPromptResult, error) {
			return GetPromptResult{
				Description: "Greeting",
				Messages: []PromptMessage{{
					Role:    "user",
					Content: ContentBlock{Type: "text", Text: "Hello, " + args["name"]},
				}},
			}, nil
		},
	})

	return s
}

func TestProtocolNegotiation(t *testing.T) {
	t.Parallel()
	s := newTestServer()

	cases := []struct {
		requested string
		want      string
	}{
		{"2024-11-05", "2024-11-05"},
		{"2025-03-26", "2025-03-26"},
		{"2025-06-18", "2025-06-18"},
		{"2099-01-01", ProtocolVersionLatest},
		{"", ProtocolVersionLatest},
	}

	for _, tc := range cases {
		req := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + tc.requested + `"}}`
		raw, hasResp, err := s.HandleMessage(context.Background(), []byte(req))
		if err != nil || !hasResp {
			t.Fatalf("requested=%q: err=%v hasResp=%v", tc.requested, err, hasResp)
		}
		var resp struct {
			Result InitializeResult `json:"result"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Result.ProtocolVersion != tc.want {
			t.Errorf("requested=%q: got %q, want %q", tc.requested, resp.Result.ProtocolVersion, tc.want)
		}
		if resp.Result.Capabilities.Tools == nil || resp.Result.Capabilities.Resources == nil || resp.Result.Capabilities.Prompts == nil {
			t.Errorf("expected tools, resources, and prompts capabilities")
		}
	}
}

func TestNotificationsPingAndBatch(t *testing.T) {
	t.Parallel()
	s := newTestServer()

	// Notification produces no response.
	raw, hasResp, err := s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil || hasResp || raw != nil {
		t.Fatalf("notification: raw=%s hasResp=%v err=%v", raw, hasResp, err)
	}

	// Ping returns empty object.
	raw, hasResp, err = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":"abc","method":"ping"}`))
	if err != nil || !hasResp {
		t.Fatalf("ping: hasResp=%v err=%v", hasResp, err)
	}
	if !strings.Contains(string(raw), `"id":"abc"`) || !strings.Contains(string(raw), `"result":{}`) {
		t.Fatalf("unexpected ping response: %s", raw)
	}

	// Batch containing notification + request returns single-element array.
	batch := `[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":42,"method":"ping"}]`
	raw, hasResp, err = s.HandleMessage(context.Background(), []byte(batch))
	if err != nil || !hasResp {
		t.Fatalf("batch: hasResp=%v err=%v", hasResp, err)
	}
	var out []Response
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal batch: %v (%s)", err, raw)
	}
	if len(out) != 1 || string(out[0].ID) != "42" {
		t.Fatalf("unexpected batch result: %s", raw)
	}
}

func TestScopeFilteringAndEnforcement(t *testing.T) {
	t.Parallel()
	s := newTestServer()

	readCtx := WithAdminAccess(context.Background(), false)
	raw, _, _ := s.HandleMessage(readCtx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if strings.Contains(string(raw), "admin_action") {
		t.Fatalf("read context should not list admin_action: %s", raw)
	}
	if !strings.Contains(string(raw), "echo") {
		t.Fatalf("read context should list echo: %s", raw)
	}

	// Calling admin_action with read context returns isError: true.
	raw, _, _ = s.HandleMessage(readCtx, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"admin_action"}}`))
	var callResp struct {
		Result CallToolResult `json:"result"`
	}
	if err := json.Unmarshal(raw, &callResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !callResp.Result.IsError || !strings.Contains(callResp.Result.Content[0].Text, "admin scope") {
		t.Fatalf("expected insufficient scope error, got: %+v", callResp.Result)
	}

	// Admin context sees and executes admin_action.
	adminCtx := WithAdminAccess(context.Background(), true)
	raw, _, _ = s.HandleMessage(adminCtx, []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	if !strings.Contains(string(raw), "admin_action") {
		t.Fatalf("admin context should list admin_action: %s", raw)
	}
	raw, _, _ = s.HandleMessage(adminCtx, []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"admin_action"}}`))
	callResp = struct {
		Result CallToolResult `json:"result"`
	}{}
	if err := json.Unmarshal(raw, &callResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if callResp.Result.IsError || callResp.Result.Content[0].Text != "admin-ok" {
		t.Fatalf("unexpected admin call result: %+v", callResp.Result)
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	t.Parallel()
	s := newTestServer()
	ctx := context.Background()

	raw, _, _ := s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`))
	if !strings.Contains(string(raw), "test://static") {
		t.Fatalf("missing static resource: %s", raw)
	}

	raw, _, _ = s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}`))
	if !strings.Contains(string(raw), "test://items/{id}") {
		t.Fatalf("missing resource template: %s", raw)
	}

	raw, _, _ = s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"test://static"}}`))
	if !strings.Contains(string(raw), `{\"ok\":true}`) {
		t.Fatalf("unexpected static resource read: %s", raw)
	}

	raw, _, _ = s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"test://items/xyz"}}`))
	if !strings.Contains(string(raw), `\"id\":\"xyz\"`) {
		t.Fatalf("unexpected template resource read: %s", raw)
	}

	raw, _, _ = s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":5,"method":"prompts/list"}`))
	if !strings.Contains(string(raw), "greet") {
		t.Fatalf("missing prompt: %s", raw)
	}

	raw, _, _ = s.HandleMessage(ctx, []byte(`{"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"greet","arguments":{"name":"Alice"}}}`))
	if !strings.Contains(string(raw), "Hello, Alice") {
		t.Fatalf("unexpected prompt get: %s", raw)
	}
}

func TestHTTPHandler(t *testing.T) {
	t.Parallel()
	s := newTestServer()
	h := s.HTTPHandler()

	// GET returns 405 with Allow: POST, DELETE.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}
	if rec.Header().Get("Allow") != "POST, DELETE" {
		t.Fatalf("Allow = %q, want POST, DELETE", rec.Header().Get("Allow"))
	}

	// POST initialize returns 200 and generates Mcp-Session-Id.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST init status = %d, want 200", rec.Code)
	}
	sid := rec.Header().Get(HeaderSessionID)
	if sid == "" {
		t.Fatalf("expected Mcp-Session-Id header")
	}
	if rec.Header().Get(HeaderProtocolVersion) != "2025-06-18" {
		t.Fatalf("MCP-Protocol-Version = %q, want 2025-06-18", rec.Header().Get(HeaderProtocolVersion))
	}

	// Notification returns 202 Accepted and preserves session id.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	req.Header.Set(HeaderSessionID, sid)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST notification status = %d, want 202", rec.Code)
	}
	if rec.Header().Get(HeaderSessionID) != sid {
		t.Fatalf("session id not echoed")
	}

	// DELETE returns 204.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/mcp", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", rec.Code)
	}
}

func TestServeStdioLargePayload(t *testing.T) {
	t.Parallel()
	s := newTestServer()

	large := strings.Repeat("A", 120*1024)
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + large + `"}}}` + "\n"
	var out bytes.Buffer
	if err := s.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio error: %v", err)
	}
	line := strings.TrimSpace(out.String())
	if !strings.Contains(line, large) {
		t.Fatalf("response did not contain full 120KB payload (len=%d)", len(line))
	}
}

func TestServeStdioBridgeAndErrors(t *testing.T) {
	t.Parallel()
	s := newTestServer()
	var sawAuthHeader string
	var sawSessionHeader string
	var sawDelete bool

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		sawAuthHeader = r.Header.Get("Authorization")
		if r.Method == http.MethodDelete {
			sawDelete = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if sid := r.Header.Get(HeaderSessionID); sid != "" {
			sawSessionHeader = sid
		}
		s.HTTPHandler().ServeHTTP(w, r)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`,
		"",
	}, "\n")

	var out bytes.Buffer
	err := ServeStdioBridge(context.Background(), strings.NewReader(input), &out, BridgeConfig{
		BaseURL: ts.URL,
		Token:   "secret-tok",
	})
	if err != nil {
		t.Fatalf("ServeStdioBridge error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"text":"hi"`) {
		t.Fatalf("unexpected echo output: %s", lines[1])
	}
	if sawAuthHeader != "Bearer secret-tok" || sawSessionHeader == "" || !sawDelete {
		t.Fatalf("bridge headers/cleanup missing: auth=%q sid=%q deleted=%v", sawAuthHeader, sawSessionHeader, sawDelete)
	}

	// Verify 401 translates cleanly into a JSON-RPC error with matching id.
	var unauthOut bytes.Buffer
	err = ServeStdioBridge(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}`+"\n"), &unauthOut, BridgeConfig{
		BaseURL: ts.URL + "/mcp",
		Token:   "wrong-tok",
	})
	if err != nil {
		t.Fatalf("ServeStdioBridge 401 error: %v", err)
	}
	if !strings.Contains(unauthOut.String(), `"id":99`) || !strings.Contains(unauthOut.String(), "OPENBADGER_MCP_TOKEN") {
		t.Fatalf("expected actionable 401 json-rpc error, got: %s", unauthOut.String())
	}
}

func TestNormalizeMCPURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/mcp", true},
		{"http://127.0.0.1:8080/", "http://127.0.0.1:8080/mcp", true},
		{"https://badger.local/mcp", "https://badger.local/mcp", true},
		{"https://badger.local/prefix/mcp", "https://badger.local/prefix/mcp", true},
		{"ftp://badger.local", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeMCPURL(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("NormalizeMCPURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("NormalizeMCPURL(%q) expected error, got %q", tc.in, got)
		}
	}
}
