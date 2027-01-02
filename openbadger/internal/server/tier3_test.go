package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/alerts"
	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func openTier3TestRepo(t *testing.T) *sqlite.Repository {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tier3.db")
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

	return sqlite.NewRepositoryWithOptions(db, sqlite.RepositoryOptions{SecretBox: secretBox})
}

func TestTier3GovernanceMetadataBulkAndMerge(t *testing.T) {
	ctx := context.Background()
	repo := openTier3TestRepo(t)
	now := time.Now().UTC()

	a1, err := repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Dell", OSName: "Ubuntu"},
		FirstSeen: now.Add(-48 * time.Hour), LastSeen: now,
	})
	if err != nil {
		t.Fatalf("CreateAsset a1: %v", err)
	}
	a2, err := repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: true,
		Facts:     correlation.AssetFacts{Model: "PowerEdge R740"},
		FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateAsset a2: %v", err)
	}

	_ = repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: a1.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Addresses: []correlation.Address{{Type: correlation.AddressTypeIP, Value: "192.168.10.10"}},
	})
	_ = repo.UpsertAssetAddresses(ctx, correlation.UpsertAssetAddressesParams{
		AssetID: a2.ID, SiteID: "default", FirstSeen: now, LastSeen: now,
		Addresses: []correlation.Address{{Type: correlation.AddressTypeMAC, Value: "aa:bb:cc:dd:ee:01"}},
	})

	// Update metadata on a1 (tag-driven criticality: "critical" tag sets Criticality=critical)
	updated, err := repo.UpdateAssetMetadata(ctx, sqlite.UpdateAssetMetadataParams{
		AssetID:         a1.ID,
		LifecycleStatus: correlation.LifecycleStatusManaged,
		Owner:           "Alice Admin",
		Department:      "Infrastructure",
		Location:        "HQ Rack 1",
		Tags:            []string{"critical", "prod", "soc2", "prod"},
		Notes:           "Primary database server",
	})
	if err != nil {
		t.Fatalf("UpdateAssetMetadata: %v", err)
	}
	if updated.Owner != "Alice Admin" || updated.Criticality != correlation.CriticalityCritical || len(updated.Tags) != 3 {
		t.Fatalf("unexpected updated asset metadata: %+v", updated)
	}

	// Bulk tag + approve a2
	count, err := repo.BulkUpdateAssets(ctx, sqlite.BulkUpdateAssetsParams{
		AssetIDs:        []string{a2.ID},
		LifecycleStatus: correlation.LifecycleStatusAuthorized,
		AddTag:          "verified-lab",
	})
	if err != nil || count != 1 {
		t.Fatalf("BulkUpdateAssets count=%d err=%v", count, err)
	}

	// Merge a2 into a1
	merged, err := repo.MergeAssets(ctx, a1.ID, a2.ID)
	if err != nil {
		t.Fatalf("MergeAssets: %v", err)
	}
	if merged.Model != "PowerEdge R740" {
		t.Errorf("merged model = %q, want PowerEdge R740 backfilled from source", merged.Model)
	}
	if len(merged.Tags) != 4 {
		t.Errorf("merged tags = %v, want 4 combined tags", merged.Tags)
	}

	detail, err := repo.GetAssetDetail(ctx, a1.ID)
	if err != nil {
		t.Fatalf("GetAssetDetail: %v", err)
	}
	if len(detail.Addresses) != 2 {
		t.Errorf("merged addresses = %+v, want IP + MAC", detail.Addresses)
	}
	if len(detail.Events) == 0 || detail.Events[0].EventType != correlation.EventTypeAssetMerged {
		t.Errorf("expected asset_merged event on detail, got %+v", detail.Events)
	}

	// Archive and unarchive
	if err := repo.ArchiveAsset(ctx, a1.ID); err != nil {
		t.Fatalf("ArchiveAsset: %v", err)
	}
	activeList, err := repo.ListAssets(ctx, sqlite.ListAssetsParams{Limit: 100})
	if err != nil || len(activeList) != 0 {
		t.Fatalf("activeList after archive = %d, err = %v; want 0", len(activeList), err)
	}
	allList, err := repo.ListAssets(ctx, sqlite.ListAssetsParams{IncludeArchived: true, Limit: 100})
	if err != nil || len(allList) != 1 {
		t.Fatalf("allList with IncludeArchived = %d, err = %v; want 1", len(allList), err)
	}
	if err := repo.UnarchiveAsset(ctx, a1.ID); err != nil {
		t.Fatalf("UnarchiveAsset: %v", err)
	}
}

func TestTier3ChangeDetectionAndOfflineAlerts(t *testing.T) {
	ctx := context.Background()
	repo := openTier3TestRepo(t)
	alertSvc := newAlertService(repo, nil)
	obsSvc := newObservationService(repo).WithEventRecorder(alertSvc)

	now := time.Now().UTC()

	emitter := &observations.Emitter{Kind: "collector", ID: "local", Name: "test", Capability: "ssh"}
	ev := &observations.Evidence{Confidence: 0.9, SourceProtocol: "ssh"}

	// 1. Ingest new device -> triggers new_device event
	_, err := obsSvc.Ingest(ctx, []observations.Observation{{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-new-1",
		SiteID:        "default",
		Type:          "ssh.host",
		Scope:         "asset",
		ObservedAt:    now,
		Emitter:       emitter,
		Evidence:      ev,
		Facts:         map[string]any{"os_name": "Ubuntu"},
		Target:        &observations.Target{IP: "10.0.0.20", Hostname: "app-01"},
		Identifiers: &observations.Identifiers{
			Hostnames:              []string{"app-01"},
			MACAddresses:           []string{"00:11:22:33:44:55"},
			SSHHostKeyFingerprints: []string{"SHA256:oldkey111"},
		},
		Addresses: &observations.Addresses{IPAddresses: []string{"10.0.0.20"}},
	}})
	if err != nil {
		t.Fatalf("Ingest obs-new-1: %v", err)
	}

	// 2. Same IP appears with a DIFFERENT MAC -> triggers mac_ip_drift
	_, err = obsSvc.Ingest(ctx, []observations.Observation{{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-drift-2",
		SiteID:        "default",
		Type:          "arp.neighbor",
		Scope:         "sighting",
		ObservedAt:    now.Add(time.Minute),
		Emitter:       emitter,
		Evidence:      &observations.Evidence{Confidence: 0.7, SourceProtocol: "arp"},
		Facts:         map[string]any{"source": "arp"},
		Target:        &observations.Target{IP: "10.0.0.20"},
		Identifiers:   &observations.Identifiers{MACAddresses: []string{"00:11:22:33:44:99"}},
		Addresses:     &observations.Addresses{IPAddresses: []string{"10.0.0.20"}},
	}})
	if err != nil {
		t.Fatalf("Ingest obs-drift-2: %v", err)
	}

	// 3. Same IP presents a DIFFERENT SSH host key -> triggers ssh_host_key_changed
	_, err = obsSvc.Ingest(ctx, []observations.Observation{{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-ssh-3",
		SiteID:        "default",
		Type:          "ssh.host",
		Scope:         "asset",
		ObservedAt:    now.Add(2 * time.Minute),
		Emitter:       emitter,
		Evidence:      ev,
		Facts:         map[string]any{"os_name": "Ubuntu"},
		Target:        &observations.Target{IP: "10.0.0.20", Hostname: "app-01"},
		Identifiers: &observations.Identifiers{
			Hostnames:              []string{"app-01"},
			SSHHostKeyFingerprints: []string{"SHA256:newkey999"},
		},
		Addresses: &observations.Addresses{IPAddresses: []string{"10.0.0.20"}},
	}})
	if err != nil {
		t.Fatalf("Ingest obs-ssh-3: %v", err)
	}

	events, err := alertSvc.ListEvents(ctx, sqlite.ListAssetEventsParams{Limit: 50})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	found := map[string]bool{}
	for _, e := range events {
		found[e.EventType] = true
	}
	for _, want := range []string{
		correlation.EventTypeNewDevice,
		correlation.EventTypeMACIPDrift,
		correlation.EventTypeSSHHostKeyChanged,
	} {
		if !found[want] {
			t.Errorf("expected event %q, got events: %+v", want, events)
		}
	}

	// 4. Critical asset offline detection + deduplication
	staleTime := now.Add(-48 * time.Hour)
	critAsset, err := repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Cisco", Model: "Catalyst 9300"},
		FirstSeen: staleTime, LastSeen: staleTime,
	})
	if err != nil {
		t.Fatalf("CreateAsset critAsset: %v", err)
	}
	_, err = repo.UpdateAssetMetadata(ctx, sqlite.UpdateAssetMetadataParams{
		AssetID:         critAsset.ID,
		LifecycleStatus: correlation.LifecycleStatusManaged,
		Criticality:     correlation.CriticalityCritical,
		Owner:           "NetOps",
	})
	if err != nil {
		t.Fatalf("UpdateAssetMetadata critAsset: %v", err)
	}

	if err := alertSvc.CheckOfflineCriticalAssets(ctx, now, nil); err != nil {
		t.Fatalf("CheckOfflineCriticalAssets #1: %v", err)
	}
	// Run a second time immediately — should NOT duplicate the event
	if err := alertSvc.CheckOfflineCriticalAssets(ctx, now.Add(time.Minute), nil); err != nil {
		t.Fatalf("CheckOfflineCriticalAssets #2: %v", err)
	}

	offlineEvents, err := alertSvc.ListEvents(ctx, sqlite.ListAssetEventsParams{
		AssetID:   critAsset.ID,
		EventType: correlation.EventTypeCriticalAssetOffline,
	})
	if err != nil {
		t.Fatalf("ListEvents offline: %v", err)
	}
	if len(offlineEvents) != 1 {
		t.Fatalf("offline events count = %d, want 1", len(offlineEvents))
	}

	// 5. Notification channel CRUD + TestChannel delivery
	received := false
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	ch, err := alertSvc.CreateChannel(ctx, alerts.CreateChannelRequest{
		SiteID:      "default",
		Name:        "Test Webhook",
		ChannelType: alerts.ChannelTypeWebhook,
		Enabled:     true,
		Config:      alerts.ChannelConfig{WebhookURL: webhookSrv.URL},
	})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	if err := alertSvc.TestChannel(ctx, ch.ID); err != nil {
		t.Fatalf("TestChannel: %v", err)
	}
	if !received {
		t.Fatalf("expected webhook server to receive test notification")
	}
}

func TestTier3ComplianceReportAndWebPages(t *testing.T) {
	ctx := context.Background()
	repo := openTier3TestRepo(t)
	alertSvc := newAlertService(repo, nil)
	now := time.Now().UTC()

	// Create 1 healthy managed asset + 1 stale unreviewed asset
	a1, _ := repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: false,
		Facts:     correlation.AssetFacts{Vendor: "Apple", OSName: "macOS", DeviceType: "workstation"},
		FirstSeen: now.Add(-10 * 24 * time.Hour), LastSeen: now,
	})
	_, _ = repo.UpdateAssetMetadata(ctx, sqlite.UpdateAssetMetadataParams{
		AssetID: a1.ID, LifecycleStatus: correlation.LifecycleStatusAuthorized,
		Criticality: correlation.CriticalityMedium, Owner: "Bob",
	})
	_, _ = repo.CreateAsset(ctx, correlation.CreateAssetParams{
		SiteID: "default", Provisional: true,
		Facts:     correlation.AssetFacts{Vendor: "HP", DeviceType: "printer"},
		FirstSeen: now.Add(-60 * 24 * time.Hour), LastSeen: now.Add(-45 * 24 * time.Hour),
	})

	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo).WithEventRecorder(alertSvc),
		AssetService:             newAssetService(repo),
		AlertService:             alertSvc,
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret-pass", "session-secret", time.Hour, nil),
	})

	// Sign in and check JSON compliance API + rendered Tier-3 web pages
	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&password=secret-pass"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie after login")
	}

	// Test JSON compliance API
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/reports/compliance?stale_days=30", nil)
	for _, c := range cookies {
		apiReq.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, apiReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/reports/compliance = %d, want 200", rec.Code)
	}
	var report ComplianceReport
	if err := json.NewDecoder(rec.Body).Decode(&report); err != nil {
		t.Fatalf("decode compliance report: %v", err)
	}
	if report.ActiveAssets != 2 || report.VerifiedCount != 1 || report.UnreviewedCount != 1 || report.StaleCount != 1 {
		t.Fatalf("unexpected report metrics: %+v", report)
	}
	if report.CompletenessScore != 50 {
		t.Errorf("CompletenessScore = %d, want 50", report.CompletenessScore)
	}

	for _, path := range []string{"/assets", "/assets/" + a1.ID, "/events", "/reports", "/reports/snapshot.csv", "/settings"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		pageRec := httptest.NewRecorder()
		handler.ServeHTTP(pageRec, req)
		if pageRec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, pageRec.Code)
		}
	}
}
