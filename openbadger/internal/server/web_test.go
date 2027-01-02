package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func loginTestAdmin(t *testing.T, handler http.Handler) []*http.Cookie {
	t.Helper()
	form := url.Values{"username": {"admin"}, "password": {"secret"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login status = %d, want 303", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}
	return cookies
}

func newTestWebHandler(t *testing.T) (http.Handler, []*http.Cookie) {
	t.Helper()
	repo := newTestSQLiteRepo(t)
	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
	})
	return handler, loginTestAdmin(t, handler)
}

func TestWebUIDiscoverICMPAndSaveRange(t *testing.T) {
	t.Parallel()

	repo := newTestSQLiteRepo(t)
	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
	})
	cookies := loginTestAdmin(t, handler)

	form := url.Values{
		"cidr":       {"192.168.50.0/24"},
		"capability": {"icmp"},
		"exclusions": {"192.168.50.1, 192.168.50.254"},
		"save_range": {"1"},
		"range_name": {"Office LAN"},
		"redirect":   {"/jobs"},
	}
	req := httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /discover status = %d, want 303", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "notice=") {
		t.Fatalf("Location = %q, want flash notice", loc)
	}

	jobs, err := repo.ListJobs(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListJobs() error = %v", err)
	}
	if len(jobs) != 1 || jobs[0].Capability != "icmp" || jobs[0].Status != jobtypes.StatusQueued {
		t.Fatalf("jobs = %+v, want 1 queued icmp job", jobs)
	}
	payload, err := jobtypes.ParseICMPScanPayload(jobs[0].Payload)
	if err != nil {
		t.Fatalf("ParseICMPScanPayload() error = %v", err)
	}
	if len(payload.Targets) != 1 || payload.Targets[0].CIDR != "192.168.50.0/24" || len(payload.Targets[0].Exclusions) != 2 {
		t.Fatalf("payload = %+v, want 192.168.50.0/24 with 2 exclusions", payload)
	}

	ranges, err := repo.ListTargetRanges(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListTargetRanges() error = %v", err)
	}
	if len(ranges) != 1 || ranges[0].Name != "Office LAN" {
		t.Fatalf("ranges = %+v, want 1 saved range", ranges)
	}
}

func TestWebUISettingsSchedulesAndStaticAssets(t *testing.T) {
	t.Parallel()

	handler, cookies := newTestWebHandler(t)

	// Static CSS and JS served cleanly
	for _, assetPath := range []string{"/static/app.css", "/static/app.js"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, assetPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", assetPath, rec.Code)
		}
	}

	// Create schedule directly with new subnet & quick protocol
	form := url.Values{
		"name":            {"Hourly Office Ping"},
		"cron_expression": {"0 * * * *"},
		"target_range_id": {"__new__"},
		"cidr":            {"10.20.0.0/24"},
		"range_name":      {"Branch VLAN"},
		"scan_profile_id": {"__new__"},
		"capability":      {"icmp"},
	}
	req := httptest.NewRequest(http.MethodPost, "/schedules/create", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /schedules/create status = %d, want 303", rec.Code)
	}

	// Render all primary pages including Settings
	for _, page := range []string{"/", "/assets", "/jobs", "/schedules", "/settings"} {
		pageReq := httptest.NewRequest(http.MethodGet, page, nil)
		for _, c := range cookies {
			pageReq.AddCookie(c)
		}
		pageRec := httptest.NewRecorder()
		handler.ServeHTTP(pageRec, pageReq)
		if pageRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", page, pageRec.Code)
		}
	}

	// UI status polling endpoint
	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/ui/status", nil)
	for _, c := range cookies {
		statusReq.AddCookie(c)
	}
	statusRec := httptest.NewRecorder()
	handler.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ui/status status = %d, want 200", statusRec.Code)
	}
	var payload map[string]int
	if err := json.Unmarshal(statusRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal ui status: %v", err)
	}
	if _, ok := payload["active_jobs"]; !ok {
		t.Fatalf("ui status missing active_jobs: %v", payload)
	}
}

func TestWebUISitesCSVFactsAndCredentialTestValidation(t *testing.T) {
	t.Parallel()

	repo := newTestSQLiteRepo(t)
	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
	})
	cookies := loginTestAdmin(t, handler)

	// 1. Create a site via Settings form
	siteForm := url.Values{"name": {"Server VLAN"}, "description": {"Core servers"}}
	siteReq := httptest.NewRequest(http.MethodPost, "/settings/sites", strings.NewReader(siteForm.Encode()))
	siteReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		siteReq.AddCookie(c)
	}
	siteRec := httptest.NewRecorder()
	handler.ServeHTTP(siteRec, siteReq)
	if siteRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/sites status = %d, want 303", siteRec.Code)
	}
	sites, err := repo.ListSites(context.Background())
	if err != nil || len(sites) != 2 {
		t.Fatalf("ListSites() = %+v, err=%v, want 2 sites", sites, err)
	}

	// 2. Seed an asset with Vendor/Model/OS facts and verify CSV + Asset Detail rendering
	now := time.Now().UTC()
	obs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-tier1-1",
		Type:          "snmp.system",
		Scope:         "asset",
		SiteID:        sqlite.DefaultSiteID,
		Emitter:       &observations.Emitter{Kind: "monolith", ID: "local", Capability: "snmp"},
		ObservedAt:    now,
		Identifiers:   &observations.Identifiers{Hostnames: []string{"core-sw-01"}, SNMPEngineID: "80000009030000112233"},
		Addresses:     &observations.Addresses{IPAddresses: []string{"10.10.0.1"}},
		Facts: map[string]any{
			"vendor":     "Cisco",
			"model":      "C9300",
			"os_name":    "IOS-XE",
			"os_version": "17.9.4a",
		},
		Evidence: &observations.Evidence{Confidence: 0.98, SourceProtocol: "snmp"},
	}
	obsRaw, _ := json.Marshal(obs)
	_, err = repo.CreateObservation(context.Background(), sqlite.CreateObservationParams{
		ID: obs.ObservationID, SiteID: obs.SiteID, Type: obs.Type, Scope: obs.Scope, ObservedAt: obs.ObservedAt, Payload: obsRaw,
	})
	if err != nil {
		t.Fatalf("CreateObservation() error = %v", err)
	}
	asset, err := correlation.NewService(repo).Correlate(context.Background(), obs)
	if err != nil {
		t.Fatalf("Correlate() error = %v", err)
	}

	csvReq := httptest.NewRequest(http.MethodGet, "/api/v1/assets.csv", nil)
	for _, c := range cookies {
		csvReq.AddCookie(c)
	}
	csvRec := httptest.NewRecorder()
	handler.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/assets.csv status = %d, want 200", csvRec.Code)
	}
	csvBody := csvRec.Body.String()
	for _, want := range []string{"vendor,model,os_name,os_version", "Cisco", "C9300", "IOS-XE"} {
		if !strings.Contains(csvBody, want) {
			t.Fatalf("CSV missing %q:\n%s", want, csvBody)
		}
	}

	detailReq := httptest.NewRequest(http.MethodGet, "/assets/"+asset.ID, nil)
	for _, c := range cookies {
		detailReq.AddCookie(c)
	}
	detailRec := httptest.NewRecorder()
	handler.ServeHTTP(detailRec, detailReq)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET /assets/%s status = %d, want 200", asset.ID, detailRec.Code)
	}
	detailBody := detailRec.Body.String()
	for _, want := range []string{"Cisco", "C9300", "IOS-XE 17.9.4a", "Rescan This Device", "10.10.0.1/32"} {
		if !strings.Contains(detailBody, want) {
			t.Fatalf("Asset detail page missing %q", want)
		}
	}

	// 3. Credential test endpoint validates invalid IP
	testReq := httptest.NewRequest(http.MethodPost, "/settings/credentials/test", strings.NewReader(`{"credential_profile_id":"missing","target_ip":"not-an-ip"}`))
	testReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		testReq.AddCookie(c)
	}
	testRec := httptest.NewRecorder()
	handler.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /settings/credentials/test (bad ip) status = %d, want 400", testRec.Code)
	}
}

func TestWebUIActiveDirectoryCredentialAndDiscover(t *testing.T) {
	t.Parallel()

	repo := newTestSQLiteRepo(t)
	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
	})
	cookies := loginTestAdmin(t, handler)

	// 1. Create an AD credential profile via Settings form.
	credForm := url.Values{
		"name":        {"Corp AD"},
		"protocol":    {"ad"},
		"ad_username": {"svc@corp.local"},
		"ad_password": {"secret-pass"},
		"ad_security": {"ldaps"},
		"ad_server":   {"dc01.corp.local"},
		"ad_base_dn":  {"DC=corp,DC=local"},
	}
	credReq := httptest.NewRequest(http.MethodPost, "/settings/credentials", strings.NewReader(credForm.Encode()))
	credReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		credReq.AddCookie(c)
	}
	credRec := httptest.NewRecorder()
	handler.ServeHTTP(credRec, credReq)
	if credRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings/credentials status = %d, want 303", credRec.Code)
	}
	creds, err := repo.ListCredentialProfiles(context.Background(), 10)
	if err != nil || len(creds) != 1 || creds[0].Protocol != "ad" {
		t.Fatalf("creds = %+v, err=%v, want 1 AD credential", creds, err)
	}

	// 2. Discover AD using a DC hostname.
	formHost := url.Values{
		"cidr":                   {"dc01.corp.local"},
		"capability":             {"ad"},
		"credential_profile_id":  {creds[0].ID},
		"ad_resolve_dns_present": {"1"},
		"ad_resolve_dns":         {"1"},
		"redirect":               {"/jobs"},
	}
	reqHost := httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(formHost.Encode()))
	reqHost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		reqHost.AddCookie(c)
	}
	recHost := httptest.NewRecorder()
	handler.ServeHTTP(recHost, reqHost)
	if recHost.Code != http.StatusSeeOther || !strings.Contains(recHost.Header().Get("Location"), "notice=") {
		t.Fatalf("POST /discover (AD hostname) = %d loc=%q", recHost.Code, recHost.Header().Get("Location"))
	}

	// 3. Discover AD using a DC IP.
	formIP := url.Values{
		"cidr":                   {"10.0.0.10"},
		"capability":             {"ad"},
		"credential_profile_id":  {creds[0].ID},
		"ad_resolve_dns_present": {"1"},
		"redirect":               {"/jobs"},
	}
	reqIP := httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(formIP.Encode()))
	reqIP.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		reqIP.AddCookie(c)
	}
	recIP := httptest.NewRecorder()
	handler.ServeHTTP(recIP, reqIP)
	if recIP.Code != http.StatusSeeOther || !strings.Contains(recIP.Header().Get("Location"), "notice=") {
		t.Fatalf("POST /discover (AD IP) = %d loc=%q", recIP.Code, recIP.Header().Get("Location"))
	}

	jobs, err := repo.ListJobs(context.Background(), 10)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("ListJobs() = %+v, err=%v, want 2 AD jobs", jobs, err)
	}

	// Verify jobs and settings pages render AD labels and summaries cleanly.
	for _, page := range []string{"/jobs", "/settings"} {
		pageReq := httptest.NewRequest(http.MethodGet, page, nil)
		for _, c := range cookies {
			pageReq.AddCookie(c)
		}
		pageRec := httptest.NewRecorder()
		handler.ServeHTTP(pageRec, pageReq)
		if pageRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", page, pageRec.Code)
		}
		if !strings.Contains(pageRec.Body.String(), "Active Directory") {
			t.Fatalf("GET %s missing 'Active Directory'", page)
		}
	}
}
