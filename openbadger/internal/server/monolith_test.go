package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/collector"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func newTestSQLiteRepo(t *testing.T) *sqlite.Repository {
	t.Helper()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "openbadger-server-test.db")
	db, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := sqlite.ApplyMigrations(ctx, db, nil); err != nil {
		t.Fatalf("sqlite.ApplyMigrations() error = %v", err)
	}

	secretBox, err := credentials.NewSecretBox("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("credentials.NewSecretBox() error = %v", err)
	}

	return sqlite.NewRepositoryWithOptions(db, sqlite.RepositoryOptions{SecretBox: secretBox})
}

func TestMonolithEndToEndJobWorkerCorrelationAndWebUI(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := newTestSQLiteRepo(t)
	obsSvc := newObservationService(repo)
	worker := newWorkerService(repo, obsSvc, collector.NewDefaultRegistry(), nil)

	job, err := repo.CreateJob(ctx, sqlite.CreateJobParams{
		SiteID:     sqlite.DefaultSiteID,
		Kind:       "demo",
		Capability: "icmp",
	})
	if err != nil {
		t.Fatalf("CreateJob() error = %v", err)
	}

	worked, err := worker.RunOnce(ctx, nil)
	if err != nil {
		t.Fatalf("worker.RunOnce() error = %v", err)
	}
	if !worked {
		t.Fatal("worker.RunOnce() worked = false, want true")
	}

	jobs, err := repo.ListJobs(ctx, 10)
	if err != nil {
		t.Fatalf("ListJobs() error = %v", err)
	}
	if len(jobs) != 1 || jobs[0].ID != job.ID || jobs[0].Status != jobtypes.StatusSuccess {
		t.Fatalf("jobs = %+v, want 1 completed job", jobs)
	}

	handler := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       obsSvc,
		AssetService:             newAssetService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         newAdminAuthService("admin", "secret", "session-secret", time.Hour, nil),
	})

	// Check health endpoints
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
	}

	// Unauthenticated API access must return 401
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/assets status = %d, want 401", unauthRec.Code)
	}

	// Login to Web UI first so we have an authenticated session cookie
	form := url.Values{"username": {"admin"}, "password": {"secret"}}
	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login status = %d, want 303", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	// Check assets JSON API
	rec := httptest.NewRecorder()
	assetsReq := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
	for _, c := range cookies {
		assetsReq.AddCookie(c)
	}
	handler.ServeHTTP(rec, assetsReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/assets status = %d, want 200", rec.Code)
	}
	var assetsResp struct {
		Assets []sqlite.AssetListItem `json:"assets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &assetsResp); err != nil {
		t.Fatalf("unmarshal assets: %v", err)
	}
	if len(assetsResp.Assets) != 1 {
		t.Fatalf("len(assets) = %d, want 1", len(assetsResp.Assets))
	}

	// Check assets CSV export
	csvRec := httptest.NewRecorder()
	csvReq := httptest.NewRequest(http.MethodGet, "/api/v1/assets.csv", nil)
	for _, c := range cookies {
		csvReq.AddCookie(c)
	}
	handler.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/assets.csv status = %d, want 200", csvRec.Code)
	}
	records, err := csv.NewReader(strings.NewReader(csvRec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("len(csv rows) = %d, want 2", len(records))
	}

	for _, page := range []string{"/", "/jobs", "/schedules", "/assets", "/assets/" + assetsResp.Assets[0].Asset.ID} {
		req := httptest.NewRequest(http.MethodGet, page, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		pageRec := httptest.NewRecorder()
		handler.ServeHTTP(pageRec, req)
		if pageRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", page, pageRec.Code)
		}
	}
}

func TestSchedulerCreatesDueJobInSQLite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := newTestSQLiteRepo(t)

	tr, err := repo.CreateTargetRange(ctx, sqlite.CreateTargetRangeParams{
		Name: "LAN",
		CIDR: "10.0.0.0/24",
	})
	if err != nil {
		t.Fatalf("CreateTargetRange() error = %v", err)
	}
	sp, err := repo.CreateScanProfile(ctx, sqlite.CreateScanProfileParams{
		Name:       "ICMP",
		Capability: "icmp",
		TimeoutMS:  1000,
	})
	if err != nil {
		t.Fatalf("CreateScanProfile() error = %v", err)
	}

	start := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if _, err := repo.CreateSchedule(ctx, sqlite.CreateScheduleParams{
		Name:           "Every 5m",
		CronExpression: "*/5 * * * *",
		TargetRangeID:  tr.ID,
		ScanProfileID:  sp.ID,
		Now:            start,
	}); err != nil {
		t.Fatalf("CreateSchedule() error = %v", err)
	}

	scheduler := newSchedulerService(repo, func() time.Time { return start.Add(6 * time.Minute) })
	created, err := scheduler.RunOnce(ctx, nil)
	if err != nil {
		t.Fatalf("scheduler.RunOnce() error = %v", err)
	}
	if created != 1 {
		t.Fatalf("created = %d, want 1", created)
	}

	jobs, err := repo.ListJobs(ctx, 10)
	if err != nil {
		t.Fatalf("ListJobs() error = %v", err)
	}
	if len(jobs) != 1 || jobs[0].Capability != "icmp" {
		t.Fatalf("jobs = %+v, want 1 icmp job", jobs)
	}
}
