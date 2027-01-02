package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type tier4Fixture struct {
	repo      *sqlite.Repository
	handler   http.Handler
	tokenSvc  *apiTokenService
	topoSvc   *topologyService
	backupSvc *backupService
	cookies   []*http.Cookie
}

func newTier4Fixture(t *testing.T, enableDebug bool) tier4Fixture {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tier4.db")
	db, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := sqlite.ApplyMigrations(ctx, db, nil); err != nil {
		t.Fatalf("ApplyMigrations() error = %v", err)
	}

	secretBox, err := credentials.NewSecretBox("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewSecretBox() error = %v", err)
	}

	repo := sqlite.NewRepositoryWithOptions(db, sqlite.RepositoryOptions{SecretBox: secretBox})
	assetSvc := newAssetService(repo)
	alertSvc := newAlertService(repo, nil)
	tokenSvc := newAPITokenService(repo)
	topoSvc := newTopologyService(assetSvc, repo)
	backupSvc := newBackupService(repo, dbPath)

	h := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo).WithEventRecorder(alertSvc),
		AssetService:             assetSvc,
		AlertService:             alertSvc,
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
		APITokenService:          tokenSvc,
		TopologyService:          topoSvc,
		BackupService:            backupSvc,
		MetricsStore:             repo,
		EnableDebugEndpoints:     enableDebug,
	})

	return tier4Fixture{
		repo:      repo,
		handler:   h,
		tokenSvc:  tokenSvc,
		topoSvc:   topoSvc,
		backupSvc: backupSvc,
		cookies:   loginTestAdmin(t, h),
	}
}

func TestTier4SecurityAuthTokensAndDebugGating(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()

	// 1. All /api/v1/* and /metrics endpoints reject unauthenticated calls with 401
	protected := []string{
		"/api/v1/assets",
		"/api/v1/assets.csv",
		"/api/v1/events",
		"/api/v1/reports/compliance",
		"/api/v1/ipam",
		"/api/v1/topology",
		"/api/v1/exports/ansible",
		"/api/v1/exports/netbox.csv",
		"/api/v1/admin/backup",
		"/metrics",
	}
	for _, path := range protected {
		rec := httptest.NewRecorder()
		fx.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("unauth GET %s = %d, want 401", path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("unauth GET %s missing WWW-Authenticate: Bearer", path)
		}
	}

	// 2. /debug/* returns 404 when EnableDebugEndpoints is false (even authenticated)
	for _, dbg := range []string{"/debug/jobs", "/debug/vars"} {
		req := httptest.NewRequest(http.MethodGet, dbg, nil)
		for _, c := range fx.cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		fx.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("disabled debug GET %s = %d, want 404", dbg, rec.Code)
		}
	}

	// 3. Bearer token lifecycle: read-only token works on /api/v1/* and /metrics, fails on /api/v1/admin/backup
	readRaw, readRec, err := fx.tokenSvc.Generate(ctx, "CI Read", []string{apiScopeRead}, 30, "admin")
	if err != nil {
		t.Fatalf("Generate read token: %v", err)
	}
	if !strings.HasPrefix(readRaw, "ob_live_") {
		t.Fatalf("expected ob_live_ prefix, got %q", readRaw)
	}

	for _, okPath := range []string{"/api/v1/assets", "/metrics", "/api/v1/exports/ansible"} {
		req := httptest.NewRequest(http.MethodGet, okPath, nil)
		req.Header.Set("Authorization", "Bearer "+readRaw)
		rec := httptest.NewRecorder()
		fx.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("read token GET %s = %d, want 200", okPath, rec.Code)
		}
	}

	adminReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/backup", nil)
	adminReq.Header.Set("Authorization", "Bearer "+readRaw)
	adminRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusForbidden {
		t.Errorf("read token GET /api/v1/admin/backup = %d, want 403", adminRec.Code)
	}

	// 4. Revoke token -> 401
	if err := fx.tokenSvc.Revoke(ctx, readRec.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+readRaw)
	revokedRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Errorf("revoked token GET /api/v1/assets = %d, want 401", revokedRec.Code)
	}

	// 5. When debug is enabled, unauth -> 401, read token -> 403, admin token -> 200
	fxDbg := newTier4Fixture(t, true)
	dbgReadRaw, _, err := fxDbg.tokenSvc.Generate(ctx, "Read", []string{apiScopeRead}, 0, "admin")
	if err != nil {
		t.Fatalf("Generate dbgRead: %v", err)
	}
	dbgAdminRaw, _, err := fxDbg.tokenSvc.Generate(ctx, "Admin", []string{apiScopeAdmin}, 0, "admin")
	if err != nil {
		t.Fatalf("Generate dbgAdmin: %v", err)
	}

	unauthDbg := httptest.NewRecorder()
	fxDbg.handler.ServeHTTP(unauthDbg, httptest.NewRequest(http.MethodGet, "/debug/jobs", nil))
	if unauthDbg.Code != http.StatusUnauthorized {
		t.Errorf("unauth GET /debug/jobs = %d, want 401", unauthDbg.Code)
	}

	readDbgReq := httptest.NewRequest(http.MethodGet, "/debug/jobs", nil)
	readDbgReq.Header.Set("Authorization", "Bearer "+dbgReadRaw)
	readDbgRec := httptest.NewRecorder()
	fxDbg.handler.ServeHTTP(readDbgRec, readDbgReq)
	if readDbgRec.Code != http.StatusForbidden {
		t.Errorf("read token GET /debug/jobs = %d, want 403", readDbgRec.Code)
	}

	admDbgReq := httptest.NewRequest(http.MethodGet, "/debug/vars", nil)
	admDbgReq.Header.Set("Authorization", "Bearer "+dbgAdminRaw)
	admDbgRec := httptest.NewRecorder()
	fxDbg.handler.ServeHTTP(admDbgRec, admDbgReq)
	if admDbgRec.Code != http.StatusOK {
		t.Errorf("admin token GET /debug/vars = %d, want 200", admDbgRec.Code)
	}
}

func TestTier4MetricsExportsAndBackup(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed 1 active verified server + 1 stale provisional printer + 1 failed job
	a1, err := fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Dell", Model: "R740", OSName: "Ubuntu", OSVersion: "24.04", DeviceType: "server"},
		FirstSeen: now.Add(-10 * 24 * time.Hour), LastSeen: now,
	})
	if err != nil {
		t.Fatalf("CreateAsset a1: %v", err)
	}
	_ = fx.repo.UpsertAssetIdentifiers(ctx, correlation.UpsertAssetIdentifiersParams{
		AssetID: a1.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Identifiers: []correlation.Identifier{{Kind: correlation.IdentifierKindHostname, Value: "web-01"}},
	})
	_ = fx.repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: a1.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Addresses: []correlation.Address{
			{Type: correlation.AddressTypeIP, Value: "10.10.1.10"},
			{Type: correlation.AddressTypeMAC, Value: "aa:bb:cc:00:00:10"},
		},
	})
	_, _ = fx.repo.UpdateAssetMetadata(ctx, sqlite.UpdateAssetMetadataParams{
		AssetID: a1.ID, LifecycleStatus: correlation.LifecycleStatusManaged,
		Tags: []string{"prod", "critical"}, Owner: "SRE",
	})

	_, _ = fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: true,
		Facts:     correlation.AssetFacts{Vendor: "HP", DeviceType: "printer"},
		FirstSeen: now.Add(-60 * 24 * time.Hour), LastSeen: now.Add(-45 * 24 * time.Hour),
	})
	_, _ = fx.repo.CreateJob(ctx, sqlite.CreateJobParams{
		SiteID: "default", Kind: "discovery", Capability: "icmp", Status: jobtypes.StatusFailed, ErrorSummary: "boom",
	})

	// 1. Prometheus /metrics
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	for _, c := range fx.cookies {
		mReq.AddCookie(c)
	}
	mRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", mRec.Code)
	}
	mBody := mRec.Body.String()
	for _, want := range []string{
		"openbadger_assets_total 2",
		"openbadger_assets_provisional_total 1",
		"openbadger_assets_verified_total 1",
		"openbadger_assets_stale_total 1",
		`openbadger_jobs_total{status="failed"} 1`,
	} {
		if !strings.Contains(mBody, want) {
			t.Errorf("/metrics missing %q:\n%s", want, mBody)
		}
	}

	// 2. Ansible dynamic inventory
	ansReq := httptest.NewRequest(http.MethodGet, "/api/v1/exports/ansible", nil)
	for _, c := range fx.cookies {
		ansReq.AddCookie(c)
	}
	ansRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(ansRec, ansReq)
	if ansRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/exports/ansible = %d, want 200", ansRec.Code)
	}
	var ans map[string]any
	if err := json.Unmarshal(ansRec.Body.Bytes(), &ans); err != nil {
		t.Fatalf("decode ansible json: %v", err)
	}
	meta := ans["_meta"].(map[string]any)
	hostvars := meta["hostvars"].(map[string]any)
	web01, ok := hostvars["web-01"].(map[string]any)
	if !ok || web01["ansible_host"] != "10.10.1.10" {
		t.Fatalf("unexpected ansible hostvars for web-01: %#v", hostvars)
	}
	for _, group := range []string{"type_server", "tag_prod", "tag_critical", "site_default"} {
		if _, exists := ans[group]; !exists {
			t.Errorf("ansible inventory missing group %q", group)
		}
	}

	// 3. NetBox CSV export
	nbReq := httptest.NewRequest(http.MethodGet, "/api/v1/exports/netbox.csv", nil)
	for _, c := range fx.cookies {
		nbReq.AddCookie(c)
	}
	nbRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(nbRec, nbReq)
	if nbRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/exports/netbox.csv = %d, want 200", nbRec.Code)
	}
	rows, err := csv.NewReader(strings.NewReader(nbRec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse netbox csv: %v", err)
	}
	if len(rows) != 3 || rows[0][0] != "name" || rows[0][7] != "primary_ip4" {
		t.Fatalf("unexpected netbox csv rows: %+v", rows)
	}

	// 4. SQLite Backup download
	bkReq := httptest.NewRequest(http.MethodGet, "/settings/backup/download", nil)
	for _, c := range fx.cookies {
		bkReq.AddCookie(c)
	}
	bkRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(bkRec, bkReq)
	if bkRec.Code != http.StatusOK {
		t.Fatalf("GET /settings/backup/download = %d, want 200", bkRec.Code)
	}
	bkBytes := bkRec.Body.Bytes()
	magic := []byte("SQLite format 3\x00")
	if !bytes.HasPrefix(bkBytes, magic) {
		t.Fatalf("backup missing SQLite magic header, got %x", bkBytes[:min(16, len(bkBytes))])
	}
	restorePath := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restorePath, bkBytes, 0o600); err != nil {
		t.Fatalf("write restored.db: %v", err)
	}
	restoredDB, err := sqlite.Open(ctx, restorePath)
	if err != nil {
		t.Fatalf("open restored.db: %v", err)
	}
	defer restoredDB.Close()
	var count int
	if err := restoredDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM assets`).Scan(&count); err != nil {
		t.Fatalf("query restored assets: %v", err)
	}
	if count != 2 {
		t.Fatalf("restored assets count = %d, want 2", count)
	}
}

func TestTier4IPAMAndTopologySwitchPorts(t *testing.T) {
	fx := newTier4Fixture(t, false)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed target range with an excluded IP
	tr, err := fx.repo.CreateTargetRange(ctx, sqlite.CreateTargetRangeParams{
		Name: "HQ LAN", CIDR: "192.168.50.0/24", Exclusions: []string{"192.168.50.200"},
	})
	if err != nil {
		t.Fatalf("CreateTargetRange: %v", err)
	}

	// Switch asset (.1)
	sw, _ := fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Cisco", Model: "C9300", DeviceType: "network"},
		FirstSeen: now, LastSeen: now,
	})
	_ = fx.repo.UpsertAssetIdentifiers(ctx, correlation.UpsertAssetIdentifiersParams{
		AssetID: sw.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Identifiers: []correlation.Identifier{{Kind: correlation.IdentifierKindHostname, Value: "core-sw-01"}},
	})
	_ = fx.repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: sw.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Addresses: []correlation.Address{{Type: correlation.AddressTypeIP, Value: "192.168.50.1"}},
	})

	// Active workstation (.10)
	ws, _ := fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Apple", DeviceType: "workstation"},
		FirstSeen: now, LastSeen: now,
	})
	_ = fx.repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: ws.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Addresses: []correlation.Address{
			{Type: correlation.AddressTypeIP, Value: "192.168.50.10"},
			{Type: correlation.AddressTypeMAC, Value: "aa:bb:cc:11:22:33"},
		},
	})

	// Offline server (.20)
	stale := now.Add(-72 * time.Hour)
	srv, _ := fx.repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Dell", DeviceType: "server"},
		FirstSeen: stale, LastSeen: stale,
	})
	_ = fx.repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: srv.ID, SiteID: "default", FirstSeen: stale, LastSeen: stale,
		Addresses: []correlation.Address{{Type: correlation.AddressTypeIP, Value: "192.168.50.20"}},
	})

	// Seed SNMP observations: interface Gi1/0/12, FDB entry binding workstation MAC to Gi1/0/12 VLAN 10, LLDP neighbor
	saveObs := func(id, obsType, scope string, payload observations.Observation) {
		raw, _ := json.Marshal(payload)
		if _, err := fx.repo.CreateObservation(ctx, sqlite.CreateObservationParams{
			ID: id, SiteID: "default", Type: obsType, Scope: scope, ObservedAt: now, Payload: raw,
		}); err != nil {
			t.Fatalf("CreateObservation %s: %v", id, err)
		}
	}
	saveObs("o-if-12", "snmp.interface", "asset", observations.Observation{
		SchemaVersion: observations.SchemaVersion, ObservationID: "o-if-12", Type: "snmp.interface", Scope: "asset", SiteID: "default", ObservedAt: now,
		Target:    &observations.Target{IP: "192.168.50.1"},
		Addresses: &observations.Addresses{InterfaceIndex: 12, InterfaceName: "Gi1/0/12"},
		Facts:     map[string]any{"name": "Gi1/0/12"},
	})
	saveObs("o-fdb-ws", "snmp.fdb_entry", "relationship", observations.Observation{
		SchemaVersion: observations.SchemaVersion, ObservationID: "o-fdb-ws", Type: "snmp.fdb_entry", Scope: "relationship", SiteID: "default", ObservedAt: now,
		Target: &observations.Target{IP: "192.168.50.1"},
		Facts:  map[string]any{"observed_mac": "aa:bb:cc:11:22:33", "interface_index": 12, "vlan_id": 10},
	})
	saveObs("o-lldp-1", "snmp.lldp_neighbor", "relationship", observations.Observation{
		SchemaVersion: observations.SchemaVersion, ObservationID: "o-lldp-1", Type: "snmp.lldp_neighbor", Scope: "relationship", SiteID: "default", ObservedAt: now,
		Target: &observations.Target{IP: "192.168.50.1"},
		Facts:  map[string]any{"protocol": "lldp", "local_interface_index": 24, "local_port": "Te1/1/1", "remote_sys_name": "edge-sw-02", "remote_port_id": "Te1/1/1"},
	})

	// 1. Test /api/v1/ipam
	ipamReq := httptest.NewRequest(http.MethodGet, "/api/v1/ipam?range_id="+tr.ID+"&online_hours=24", nil)
	for _, c := range fx.cookies {
		ipamReq.AddCookie(c)
	}
	ipamRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(ipamRec, ipamReq)
	if ipamRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ipam = %d, want 200", ipamRec.Code)
	}
	var ipamResp IPAMResponse
	if err := json.Unmarshal(ipamRec.Body.Bytes(), &ipamResp); err != nil {
		t.Fatalf("decode ipam: %v", err)
	}
	if ipamResp.ActiveCount != 2 || ipamResp.OfflineCount != 1 || ipamResp.ReservedCount != 3 || ipamResp.FreeCount != 250 {
		t.Fatalf("unexpected IPAM counts: active=%d offline=%d reserved=%d free=%d",
			ipamResp.ActiveCount, ipamResp.OfflineCount, ipamResp.ReservedCount, ipamResp.FreeCount)
	}

	// 2. Test /api/v1/topology
	topoReq := httptest.NewRequest(http.MethodGet, "/api/v1/topology", nil)
	for _, c := range fx.cookies {
		topoReq.AddCookie(c)
	}
	topoRec := httptest.NewRecorder()
	fx.handler.ServeHTTP(topoRec, topoReq)
	if topoRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology = %d, want 200", topoRec.Code)
	}
	var graph TopologyGraph
	if err := json.Unmarshal(topoRec.Body.Bytes(), &graph); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if graph.Stats.LLDPCount != 1 || graph.Stats.FDBCount != 1 {
		t.Fatalf("unexpected topology stats: %+v", graph.Stats)
	}
	foundPort := false
	for _, sp := range graph.SwitchPorts {
		if sp.PortName == "Gi1/0/12" && sp.VLAN == 10 && sp.DeviceAssetID == ws.ID {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("expected Gi1/0/12 VLAN 10 binding for ws %s, got %+v", ws.ID, graph.SwitchPorts)
	}

	// 3. Render Tier-4 HTML pages + asset detail with switch port card
	for _, path := range []string{"/ipam?cidr=192.168.50.0/24", "/topology", "/settings?tab=security", "/assets/" + ws.ID} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, c := range fx.cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		fx.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
		if path == "/assets/"+ws.ID && !strings.Contains(rec.Body.String(), "Gi1/0/12") {
			t.Errorf("asset detail page missing Switch-Port Connectivity Gi1/0/12")
		}
	}
}
