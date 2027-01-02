package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func openTestRepository(t *testing.T) *sqlite.Repository {
	t.Helper()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "openbadger-test.db")
	db, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	applied, err := sqlite.ApplyMigrations(ctx, db, nil)
	if err != nil {
		t.Fatalf("ApplyMigrations() error = %v", err)
	}
	if applied != 9 {
		t.Fatalf("ApplyMigrations() applied = %d, want 9", applied)
	}

	// Second call should be a no-op.
	appliedAgain, err := sqlite.ApplyMigrations(ctx, db, nil)
	if err != nil {
		t.Fatalf("second ApplyMigrations() error = %v", err)
	}
	if appliedAgain != 0 {
		t.Fatalf("second ApplyMigrations() applied = %d, want 0", appliedAgain)
	}

	secretBox, err := credentials.NewSecretBox("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewSecretBox() error = %v", err)
	}

	return sqlite.NewRepositoryWithOptions(db, sqlite.RepositoryOptions{SecretBox: secretBox})
}

func TestRepositorySitesJobsAndSchedules(t *testing.T) {
	ctx := context.Background()
	repo := openTestRepository(t)

	sites, err := repo.ListSites(ctx)
	if err != nil {
		t.Fatalf("ListSites() error = %v", err)
	}
	if len(sites) != 1 || sites[0].ID != sqlite.DefaultSiteID {
		t.Fatalf("ListSites() = %+v, want seeded default site", sites)
	}

	tr, err := repo.CreateTargetRange(ctx, sqlite.CreateTargetRangeParams{
		Name:       "Office LAN",
		CIDR:       "10.0.0.0/24",
		Exclusions: []string{"10.0.0.1"},
	})
	if err != nil {
		t.Fatalf("CreateTargetRange() error = %v", err)
	}
	if tr.SiteID != sqlite.DefaultSiteID {
		t.Fatalf("tr.SiteID = %q, want %q", tr.SiteID, sqlite.DefaultSiteID)
	}

	cp, err := repo.CreateCredentialProfile(ctx, sqlite.CreateCredentialProfileParams{
		Name:     "SNMP Default",
		Protocol: credentials.ProtocolSNMP,
		SNMP: &credentials.SNMPProfile{
			Version:   "v2c",
			Community: "public",
		},
	})
	if err != nil {
		t.Fatalf("CreateCredentialProfile() error = %v", err)
	}

	sp, err := repo.CreateScanProfile(ctx, sqlite.CreateScanProfileParams{
		Name:                "SNMP Discovery",
		Capability:          "snmp",
		TimeoutMS:           2000,
		CredentialProfileID: &cp.ID,
	})
	if err != nil {
		t.Fatalf("CreateScanProfile() error = %v", err)
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	sched, err := repo.CreateSchedule(ctx, sqlite.CreateScheduleParams{
		Name:           "Every 5m",
		CronExpression: "*/5 * * * *",
		TargetRangeID:  tr.ID,
		ScanProfileID:  sp.ID,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("CreateSchedule() error = %v", err)
	}

	due, err := repo.ListDueSchedules(ctx, now.Add(10*time.Minute), 10)
	if err != nil {
		t.Fatalf("ListDueSchedules() error = %v", err)
	}
	if len(due) != 1 || due[0].Schedule.ID != sched.ID {
		t.Fatalf("ListDueSchedules() = %+v, want 1 due schedule", due)
	}
	if due[0].CredentialProfile == nil || due[0].CredentialProfile.SNMP == nil || due[0].CredentialProfile.SNMP.Community != "public" {
		t.Fatalf("due credential profile not decrypted: %+v", due[0].CredentialProfile)
	}

	payload, err := sqlite.BuildScheduleJobPayload(due[0])
	if err != nil {
		t.Fatalf("BuildScheduleJobPayload() error = %v", err)
	}

	job, err := repo.CreateJob(ctx, sqlite.CreateJobParams{
		SiteID:     sched.SiteID,
		Kind:       "scan",
		Capability: "snmp",
		Payload:    payload,
	})
	if err != nil {
		t.Fatalf("CreateJob() error = %v", err)
	}

	claimed, err := repo.ClaimNextJob(ctx, now)
	if err != nil {
		t.Fatalf("ClaimNextJob() error = %v", err)
	}
	if claimed.ID != job.ID || claimed.Status != jobtypes.StatusRunning {
		t.Fatalf("claimed = %+v, want running job %q", claimed, job.ID)
	}

	if _, err := repo.ClaimNextJob(ctx, now); !errors.Is(err, jobtypes.ErrNoQueuedJob) {
		t.Fatalf("second ClaimNextJob() error = %v, want ErrNoQueuedJob", err)
	}

	completed, err := repo.CompleteJob(ctx, sqlite.CompleteJobParams{
		JobID:  claimed.ID,
		Status: jobtypes.StatusSuccess,
		Now:    now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("CompleteJob() error = %v", err)
	}
	if completed.Status != jobtypes.StatusSuccess || completed.CompletedAt == nil {
		t.Fatalf("completed = %+v, want success with completed_at", completed)
	}
}

func TestRepositoryObservationsAndCorrelation(t *testing.T) {
	ctx := context.Background()
	repo := openTestRepository(t)
	correlator := correlation.NewService(repo)

	observedAt := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	obs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-1",
		Type:          "ssh.inventory",
		Scope:         "asset",
		SiteID:        sqlite.DefaultSiteID,
		Emitter: &observations.Emitter{
			Kind:       "monolith",
			ID:         "local",
			Name:       "openbadger",
			Version:    "0.1.0",
			Capability: "ssh",
		},
		ObservedAt: observedAt,
		Identifiers: &observations.Identifiers{
			Hostnames:              []string{"web-01"},
			SSHHostKeyFingerprints: []string{"SHA256:abc123"},
		},
		Addresses: &observations.Addresses{
			IPAddresses: []string{"10.0.0.10"},
		},
		Facts: map[string]any{"os_name": "Ubuntu"},
		Evidence: &observations.Evidence{
			Confidence:     0.95,
			SourceProtocol: "ssh",
		},
	}

	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	if _, err := repo.CreateObservation(ctx, sqlite.CreateObservationParams{
		ID:         obs.ObservationID,
		SiteID:     obs.SiteID,
		Type:       obs.Type,
		Scope:      obs.Scope,
		ObservedAt: obs.ObservedAt,
		Payload:    raw,
	}); err != nil {
		t.Fatalf("CreateObservation() error = %v", err)
	}

	asset, err := correlator.Correlate(ctx, obs)
	if err != nil {
		t.Fatalf("Correlate() error = %v", err)
	}

	list, err := repo.ListAssets(ctx, sqlite.ListAssetsParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListAssets() error = %v", err)
	}
	if len(list) != 1 || list[0].Asset.ID != asset.ID {
		t.Fatalf("ListAssets() = %+v, want asset %q", list, asset.ID)
	}
	if len(list[0].Hostnames) != 1 || list[0].Hostnames[0] != "web-01" {
		t.Fatalf("list[0].Hostnames = %v, want [web-01]", list[0].Hostnames)
	}

	detail, err := repo.GetAssetDetail(ctx, asset.ID)
	if err != nil {
		t.Fatalf("GetAssetDetail() error = %v", err)
	}
	if len(detail.Sightings) != 1 {
		t.Fatalf("len(detail.Sightings) = %d, want 1", len(detail.Sightings))
	}
	if detail.Asset.OSName != "Ubuntu" {
		t.Fatalf("detail.Asset.OSName = %q, want %q", detail.Asset.OSName, "Ubuntu")
	}

	// Subsequent ICMP observation without OS facts must preserve previously learned OSName.
	icmpObs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-2",
		Type:          "icmp.alive",
		Scope:         "sighting",
		SiteID:        sqlite.DefaultSiteID,
		Emitter: &observations.Emitter{
			Kind:       "monolith",
			ID:         "local",
			Name:       "openbadger",
			Version:    "0.1.0",
			Capability: "icmp",
		},
		ObservedAt: observedAt.Add(30 * time.Second),
		Addresses: &observations.Addresses{
			IPAddresses: []string{"10.0.0.10"},
		},
		Facts: map[string]any{"rtt_ms": 1.2},
		Evidence: &observations.Evidence{
			Confidence:     0.6,
			SourceProtocol: "icmp",
		},
	}
	icmpRaw, err := json.Marshal(icmpObs)
	if err != nil {
		t.Fatalf("json.Marshal(icmpObs) error = %v", err)
	}
	if _, err := repo.CreateObservation(ctx, sqlite.CreateObservationParams{
		ID:         icmpObs.ObservationID,
		SiteID:     icmpObs.SiteID,
		Type:       icmpObs.Type,
		Scope:      icmpObs.Scope,
		ObservedAt: icmpObs.ObservedAt,
		Payload:    icmpRaw,
	}); err != nil {
		t.Fatalf("CreateObservation(icmp) error = %v", err)
	}
	if _, err := correlator.Correlate(ctx, icmpObs); err != nil {
		t.Fatalf("Correlate(icmp) error = %v", err)
	}
	detailAfterICMP, err := repo.GetAssetDetail(ctx, asset.ID)
	if err != nil {
		t.Fatalf("GetAssetDetail(after icmp) error = %v", err)
	}
	if detailAfterICMP.Asset.OSName != "Ubuntu" {
		t.Fatalf("detailAfterICMP.Asset.OSName = %q, want %q preserved", detailAfterICMP.Asset.OSName, "Ubuntu")
	}

	// Test Site create & delete protection
	branch, err := repo.CreateSite(ctx, sqlite.CreateSiteParams{
		Slug:        "branch-office",
		Name:        "Branch Office",
		Description: "Remote site",
	})
	if err != nil {
		t.Fatalf("CreateSite() error = %v", err)
	}
	if err := repo.DeleteSite(ctx, sqlite.DefaultSiteID); err == nil {
		t.Fatal("DeleteSite(default) expected error, got nil")
	}
	if err := repo.DeleteSite(ctx, branch.ID); err != nil {
		t.Fatalf("DeleteSite(branch) error = %v", err)
	}

	deleted, err := repo.DeleteObservationsBefore(ctx, observedAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("DeleteObservationsBefore() error = %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want 2", deleted)
	}
}

func TestRepositoryADCredentialAndSchedulePayload(t *testing.T) {
	ctx := context.Background()
	repo := openTestRepository(t)

	cred, err := repo.CreateCredentialProfile(ctx, credentials.CreateRequest{
		SiteID:   sqlite.DefaultSiteID,
		Name:     "Corp AD",
		Protocol: credentials.ProtocolAD,
		AD: &credentials.ADProfile{
			Server:   "dc01.corp.local",
			Username: "svc@corp.local",
			Password: "super-secret-ad-password",
			BaseDN:   "DC=corp,DC=local",
			Security: credentials.ADSecurityLDAPS,
		},
	})
	if err != nil {
		t.Fatalf("CreateCredentialProfile(ad) error = %v", err)
	}

	list, err := repo.ListCredentialProfiles(ctx, 10)
	if err != nil || len(list) != 1 || list[0].AD == nil || list[0].AD.Password != "" {
		t.Fatalf("ListCredentialProfiles() = %+v, err=%v, want password redacted", list, err)
	}

	got, err := repo.GetCredentialProfile(ctx, cred.ID)
	if err != nil || got.AD == nil || got.AD.Password != "super-secret-ad-password" {
		t.Fatalf("GetCredentialProfile() = %+v, err=%v, want decrypted password", got, err)
	}

	due := sqlite.DueSchedule{
		TargetRange:       sqlite.TargetRange{CIDR: "10.0.0.10/32"},
		ScanProfile:       sqlite.ScanProfile{Capability: "ad", TimeoutMS: 5000, CredentialProfileID: &cred.ID},
		CredentialProfile: &got,
	}
	rawPayload, err := sqlite.BuildScheduleJobPayload(due)
	if err != nil {
		t.Fatalf("BuildScheduleJobPayload(ad) error = %v", err)
	}
	parsed, err := jobtypes.ParseADScanPayload(rawPayload)
	if err != nil {
		t.Fatalf("ParseADScanPayload() error = %v", err)
	}
	if parsed.EffectiveBaseDN() != "DC=corp,DC=local" || parsed.EffectivePort() != 636 {
		t.Fatalf("parsed AD payload = %+v", parsed)
	}
}
