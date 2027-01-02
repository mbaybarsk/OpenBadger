package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/mcp"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func mcpPost(t *testing.T, handler http.Handler, body string, authHeader string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func callMCPTool(t *testing.T, handler http.Handler, authHeader string, name string, args map[string]any) (mcp.CallToolResult, string) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatalf("marshal tool call: %v", err)
	}
	rec := mcpPost(t, handler, string(payload), authHeader, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool %s HTTP status = %d, body = %s", name, rec.Code, rec.Body.String())
	}
	var resp struct {
		Result mcp.CallToolResult `json:"result"`
		Error  *mcp.RPCError      `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal tool %s response: %v (%s)", name, err, rec.Body.String())
	}
	if resp.Error != nil {
		t.Fatalf("tool %s RPC error: %v", name, resp.Error)
	}
	text := ""
	if len(resp.Result.Content) > 0 {
		text = resp.Result.Content[0].Text
	}
	return resp.Result, text
}

func TestMCPAuthAndScopeGating(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()

	metricsTok, _, err := fx.tokenSvc.Generate(ctx, "metrics-only", []string{apiScopeMetrics}, 0, "admin")
	if err != nil {
		t.Fatalf("generate metrics token: %v", err)
	}
	readTok, _, err := fx.tokenSvc.Generate(ctx, "reader", []string{apiScopeRead}, 0, "admin")
	if err != nil {
		t.Fatalf("generate read token: %v", err)
	}
	adminTok, _, err := fx.tokenSvc.Generate(ctx, "admin-tok", []string{apiScopeAdmin}, 0, "admin")
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

	// Unauthenticated -> 401 with Bearer challenge.
	rec := mcpPost(t, fx.handler, initBody, "", nil)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("unauth POST /mcp = %d, www-auth=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// metrics-only token -> 403.
	rec = mcpPost(t, fx.handler, initBody, "Bearer "+metricsTok, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("metrics token POST /mcp = %d, want 403", rec.Code)
	}

	// read token -> 200, admin tools hidden and blocked.
	rec = mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "Bearer "+readTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read token tools/list = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"start_scan"`) || strings.Contains(rec.Body.String(), `"update_asset_metadata"`) {
		t.Fatalf("read token should not see admin tools: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"list_assets"`) || !strings.Contains(rec.Body.String(), `"get_network_summary"`) {
		t.Fatalf("read token missing read-only tools: %s", rec.Body.String())
	}
	res, text := callMCPTool(t, fx.handler, "Bearer "+readTok, "start_scan", map[string]any{"target": "192.168.1.0/24", "capability": "icmp"})
	if !res.IsError || !strings.Contains(text, "admin scope") {
		t.Fatalf("read token start_scan should fail with scope error: isError=%v text=%q", res.IsError, text)
	}

	// admin token -> 200, sees admin tools.
	rec = mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, "Bearer "+adminTok, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"start_scan"`) {
		t.Fatalf("admin token tools/list missing start_scan: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// admin session cookie -> 200, sees admin tools.
	rec = mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, "", fx.cookies)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"start_scan"`) {
		t.Fatalf("admin cookie tools/list missing start_scan: code=%d", rec.Code)
	}
}

func TestMCPToolsResourcesPromptsAndSecretRedaction(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()
	now := time.Now().UTC()

	adminTok, _, err := fx.tokenSvc.Generate(ctx, "full-admin", []string{apiScopeAdmin}, 0, "admin")
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	auth := "Bearer " + adminTok

	// Seed asset with identifier and address.
	asset, err := fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID:      sqlite.DefaultSiteID,
		Provisional: false,
		Facts: correlation.AssetFacts{
			Vendor:     "Cisco",
			Model:      "Catalyst 9300",
			DeviceType: "network",
			OSName:     "IOS XE",
		},
		FirstSeen: now.Add(-2 * time.Hour),
		LastSeen:  now,
	})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if err := fx.repo.UpsertAssetIdentifiers(ctx, correlation.UpsertAssetIdentifiersParams{
		AssetID:   asset.ID,
		SiteID:    sqlite.DefaultSiteID,
		FirstSeen: now,
		LastSeen:  now,
		Identifiers: []correlation.Identifier{{
			Kind:  correlation.IdentifierKindHostname,
			Value: "core-sw-01",
		}},
	}); err != nil {
		t.Fatalf("UpsertAssetIdentifiers: %v", err)
	}
	if err := fx.repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID:   asset.ID,
		SiteID:    sqlite.DefaultSiteID,
		FirstSeen: now,
		LastSeen:  now,
		Addresses: []correlation.Address{
			{Type: correlation.AddressTypeIP, Value: "192.168.10.1"},
			{Type: correlation.AddressTypeMAC, Value: "00:1b:d5:11:22:33"},
		},
	}); err != nil {
		t.Fatalf("UpsertAssetAddresses: %v", err)
	}

	// Seed alert event.
	evt, err := fx.repo.CreateAssetEvent(ctx, sqlite.AssetEvent{
		SiteID:    sqlite.DefaultSiteID,
		AssetID:   asset.ID,
		EventType: correlation.EventTypeNewDevice,
		Severity:  correlation.EventSeverityWarning,
		Title:     "New switch detected",
		Summary:   "core-sw-01 joined 192.168.10.1",
		CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateAssetEvent: %v", err)
	}

	// Seed SNMP and SSH credentials with distinct secrets.
	snmpSecret := "ULTRA_SECRET_SNMP_COMMUNITY_98765"
	sshSecret := "ULTRA_SECRET_SSH_PASSWORD_54321"
	snmpCred, err := fx.repo.CreateCredentialProfile(ctx, credentials.CreateRequest{
		SiteID:   sqlite.DefaultSiteID,
		Name:     "corp-snmp",
		Protocol: credentials.ProtocolSNMP,
		SNMP:     &credentials.SNMPProfile{Version: credentials.SNMPVersion2c, Community: snmpSecret},
	})
	if err != nil {
		t.Fatalf("CreateCredentialProfile SNMP: %v", err)
	}
	if _, err := fx.repo.CreateCredentialProfile(ctx, credentials.CreateRequest{
		SiteID:   sqlite.DefaultSiteID,
		Name:     "linux-ssh",
		Protocol: credentials.ProtocolSSH,
		SSH:      &credentials.SSHProfile{Username: "observer", Password: sshSecret},
	}); err != nil {
		t.Fatalf("CreateCredentialProfile SSH: %v", err)
	}

	// 1. Read-only tools.
	res, text := callMCPTool(t, fx.handler, auth, "get_network_summary", nil)
	if res.IsError || !strings.Contains(text, `"assets_total": 1`) {
		t.Fatalf("get_network_summary failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "list_assets", map[string]any{"query": "catalyst"})
	if res.IsError || !strings.Contains(text, asset.ID) {
		t.Fatalf("list_assets failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "get_asset", map[string]any{"ip": "192.168.10.1"})
	if res.IsError || !strings.Contains(text, "core-sw-01") {
		t.Fatalf("get_asset by IP failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "get_compliance_report", map[string]any{"stale_days": 30})
	if res.IsError || !strings.Contains(text, `"completeness_grade"`) {
		t.Fatalf("get_compliance_report failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "get_topology", nil)
	if res.IsError || !strings.Contains(text, "core-sw-01") {
		t.Fatalf("get_topology failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "get_ipam", map[string]any{"cidr": "192.168.10.0/24", "include_free_cells": false})
	if res.IsError || !strings.Contains(text, `"active_count": 1`) || strings.Contains(text, `"status": "free"`) {
		t.Fatalf("get_ipam failed: isError=%v text=%s", res.IsError, text)
	}

	res, text = callMCPTool(t, fx.handler, auth, "lookup_oui", map[string]any{"mac": "00:1b:d5:11:22:33"})
	if res.IsError || !strings.Contains(text, `"mac"`) {
		t.Fatalf("lookup_oui failed: isError=%v text=%s", res.IsError, text)
	}

	for _, format := range []string{"ansible", "csv", "netbox_csv"} {
		res, text = callMCPTool(t, fx.handler, auth, "export_inventory", map[string]any{"format": format})
		if res.IsError || !strings.Contains(text, "core-sw-01") {
			t.Fatalf("export_inventory(%s) failed: isError=%v text=%s", format, res.IsError, text)
		}
	}

	// 2. Admin tools: start_scan (ICMP + credentialed SNMP), verify secret redaction.
	res, text = callMCPTool(t, fx.handler, auth, "start_scan", map[string]any{
		"target":                "192.168.10.0/24",
		"capability":            "snmp",
		"credential_profile_id": snmpCred.ID,
	})
	if res.IsError || strings.Contains(text, snmpSecret) {
		t.Fatalf("start_scan snmp failed or leaked secret: isError=%v text=%s", res.IsError, text)
	}
	var scanResp struct {
		Job mcpJobSummary `json:"job"`
	}
	if err := json.Unmarshal([]byte(text), &scanResp); err != nil {
		t.Fatalf("unmarshal start_scan response: %v", err)
	}
	if scanResp.Job.ID == "" || !strings.Contains(scanResp.Job.Targets, "192.168.10.0/24") {
		t.Fatalf("unexpected start_scan job summary: %+v", scanResp.Job)
	}

	// Secret redaction check across list_credential_profiles, list_jobs, get_job.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"list_credential_profiles", nil},
		{"list_jobs", nil},
		{"get_job", map[string]any{"job_id": scanResp.Job.ID}},
	} {
		res, text = callMCPTool(t, fx.handler, auth, tc.tool, tc.args)
		if res.IsError {
			t.Fatalf("%s failed: %s", tc.tool, text)
		}
		if strings.Contains(text, snmpSecret) || strings.Contains(text, sshSecret) {
			t.Fatalf("SECRET LEAKED in %s output: %s", tc.tool, text)
		}
	}

	// Partial metadata update preserves existing fields.
	res, _ = callMCPTool(t, fx.handler, auth, "update_asset_metadata", map[string]any{
		"asset_id":         asset.ID,
		"lifecycle_status": "authorized",
		"owner":            "NetOps",
		"location":         "Rack A1",
	})
	if res.IsError {
		t.Fatalf("update_asset_metadata initial failed")
	}
	res, text = callMCPTool(t, fx.handler, auth, "update_asset_metadata", map[string]any{
		"asset_id": asset.ID,
		"notes":    "Core distribution switch",
	})
	if res.IsError || !strings.Contains(text, `"owner": "NetOps"`) || !strings.Contains(text, `"location": "Rack A1"`) || !strings.Contains(text, `"notes": "Core distribution switch"`) {
		t.Fatalf("partial update_asset_metadata did not preserve fields: isError=%v text=%s", res.IsError, text)
	}

	// Tag, archive/unarchive, acknowledge event, create site/range.
	res, text = callMCPTool(t, fx.handler, auth, "update_asset_tag", map[string]any{"asset_id": asset.ID, "tag": "core", "mode": "add"})
	if res.IsError || !strings.Contains(text, `"core"`) {
		t.Fatalf("update_asset_tag failed: %s", text)
	}
	res, _ = callMCPTool(t, fx.handler, auth, "archive_asset", map[string]any{"asset_id": asset.ID, "archived": true})
	if res.IsError {
		t.Fatalf("archive_asset(true) failed")
	}
	res, _ = callMCPTool(t, fx.handler, auth, "archive_asset", map[string]any{"asset_id": asset.ID, "archived": false})
	if res.IsError {
		t.Fatalf("archive_asset(false) failed")
	}
	res, _ = callMCPTool(t, fx.handler, auth, "acknowledge_events", map[string]any{"event_id": evt.ID})
	if res.IsError {
		t.Fatalf("acknowledge_events failed")
	}
	res, text = callMCPTool(t, fx.handler, auth, "list_events", map[string]any{"unacknowledged_only": true})
	if res.IsError || !strings.Contains(text, `"count": 0`) {
		t.Fatalf("expected 0 unacknowledged events, got: %s", text)
	}
	res, text = callMCPTool(t, fx.handler, auth, "create_site", map[string]any{"name": "Branch Office"})
	if res.IsError || !strings.Contains(text, `"branch-office"`) {
		t.Fatalf("create_site failed: %s", text)
	}
	res, text = callMCPTool(t, fx.handler, auth, "create_target_range", map[string]any{"name": "Office LAN", "cidr": "192.168.10.0/24"})
	if res.IsError || !strings.Contains(text, `"Office LAN"`) {
		t.Fatalf("create_target_range failed: %s", text)
	}

	// 3. Resources (static + template) and Prompts.
	for _, uri := range []string{
		"openbadger://summary",
		"openbadger://assets",
		"openbadger://compliance",
		"openbadger://topology",
		"openbadger://events",
		"openbadger://sites",
		"openbadger://jobs",
		"openbadger://exports/ansible",
		"openbadger://assets/" + asset.ID,
		"openbadger://jobs/" + scanResp.Job.ID,
		"openbadger://ipam/192.168.10.0%2F24",
	} {
		rec := mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"`+uri+`"}}`, auth, nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("resources/read %s failed: code=%d body=%s", uri, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), snmpSecret) || strings.Contains(rec.Body.String(), sshSecret) {
			t.Fatalf("SECRET LEAKED in resource %s", uri)
		}
	}

	rec := mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":11,"method":"prompts/list"}`, auth, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "compliance_audit") {
		t.Fatalf("prompts/list failed: %s", rec.Body.String())
	}
	rec = mcpPost(t, fx.handler, `{"jsonrpc":"2.0","id":12,"method":"prompts/get","params":{"name":"investigate_asset","arguments":{"query":"192.168.10.1"}}}`, auth, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "192.168.10.1") {
		t.Fatalf("prompts/get failed: %s", rec.Body.String())
	}
}

func TestMCPStdioBridgeAndDirectSQLite(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()
	tok, _, err := fx.tokenSvc.Generate(ctx, "bridge", []string{apiScopeRead}, 0, "admin")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}

	ts := httptest.NewServer(fx.handler)
	defer ts.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_network_summary","arguments":{}}}`,
		"",
	}, "\n")

	var out bytes.Buffer
	if err := mcp.ServeStdioBridge(ctx, strings.NewReader(input), &out, mcp.BridgeConfig{BaseURL: ts.URL, Token: tok}); err != nil {
		t.Fatalf("ServeStdioBridge error: %v", err)
	}
	if !strings.Contains(out.String(), `\"assets_total\": 0`) {
		t.Fatalf("unexpected bridge output: %s", out.String())
	}

	// Direct local SQLite stdio mode (read-only).
	dbPath := filepath.Join(t.TempDir(), "direct.db")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var roOut bytes.Buffer
	roInput := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	if err := RunMCPStdio(ctx, config.DatabaseConfig{Path: dbPath}, "", true, strings.NewReader(roInput), &roOut, logger); err != nil {
		t.Fatalf("RunMCPStdio(read-only) error: %v", err)
	}
	if strings.Contains(roOut.String(), `"start_scan"`) {
		t.Fatalf("read-only stdio should hide admin tools: %s", roOut.String())
	}

	// Direct local SQLite stdio mode (read-write).
	var rwOut bytes.Buffer
	rwInput := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_site","arguments":{"name":"Lab"}}}` + "\n"
	if err := RunMCPStdio(ctx, config.DatabaseConfig{Path: dbPath}, "", false, strings.NewReader(rwInput), &rwOut, logger); err != nil {
		t.Fatalf("RunMCPStdio(read-write) error: %v", err)
	}
	if !strings.Contains(rwOut.String(), `\"lab\"`) {
		t.Fatalf("read-write stdio create_site failed: %s", rwOut.String())
	}
}
