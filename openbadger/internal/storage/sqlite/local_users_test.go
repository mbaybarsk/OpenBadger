package sqlite

import (
	"context"
	"strings"
	"testing"

	"github.com/mbaybarsk/openbadger/internal/credentials"
)

func TestLocalUsersMFAEncryptionAndAuthSettings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := ApplyMigrations(ctx, db, nil); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	box, err := credentials.NewSecretBox("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	repo := NewRepositoryWithOptions(db, RepositoryOptions{SecretBox: box})

	// Auth settings persistence
	enabled := false
	if err := repo.SaveAuthSettings(ctx, AuthSettings{LocalLoginEnabled: &enabled, RequireLocalMFA: true}); err != nil {
		t.Fatalf("SaveAuthSettings: %v", err)
	}
	gotSettings, err := repo.GetAuthSettings(ctx)
	if err != nil {
		t.Fatalf("GetAuthSettings: %v", err)
	}
	if gotSettings.LocalLoginEnabled == nil || *gotSettings.LocalLoginEnabled != false || !gotSettings.RequireLocalMFA {
		t.Fatalf("unexpected auth settings: %+v", gotSettings)
	}

	// Create local user & duplicate check
	created, err := repo.CreateLocalUser(ctx, CreateLocalUserParams{
		Username:     "alice",
		DisplayName:  "Alice Local",
		Email:        "alice@example.com",
		PasswordHash: "$2a$10$examplehashvalue",
		Role:         "admin",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("CreateLocalUser: %v", err)
	}
	if _, err := repo.CreateLocalUser(ctx, CreateLocalUserParams{
		Username: "ALICE", PasswordHash: "hash", Role: "admin", Enabled: true,
	}); err == nil {
		t.Fatal("expected case-insensitive duplicate username error")
	}

	// Store & activate encrypted MFA secret
	plainSecret := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	if err := repo.SetLocalUserPendingMFASecret(ctx, created.ID, plainSecret); err != nil {
		t.Fatalf("SetLocalUserPendingMFASecret: %v", err)
	}
	var rawPending string
	if err := db.QueryRowContext(ctx, `SELECT mfa_pending_secret_encrypted FROM local_users WHERE id = ?`, created.ID).Scan(&rawPending); err != nil {
		t.Fatalf("query pending secret: %v", err)
	}
	if strings.Contains(rawPending, plainSecret) || rawPending == "" {
		t.Fatalf("pending secret must be encrypted at rest: %q", rawPending)
	}

	if err := repo.ActivateLocalUserMFA(ctx, created.ID, plainSecret, []string{"h1", "h2"}, 42); err != nil {
		t.Fatalf("ActivateLocalUserMFA: %v", err)
	}
	var rawActive string
	if err := db.QueryRowContext(ctx, `SELECT mfa_secret_encrypted FROM local_users WHERE id = ?`, created.ID).Scan(&rawActive); err != nil {
		t.Fatalf("query active secret: %v", err)
	}
	if strings.Contains(rawActive, plainSecret) || rawActive == "" {
		t.Fatalf("active MFA secret must be encrypted at rest: %q", rawActive)
	}

	rec, err := repo.GetLocalUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetLocalUserByUsername: %v", err)
	}
	if !rec.MFAEnabled || rec.MFASecret != plainSecret || rec.MFAPendingSecret != "" || rec.MFALastStep != 42 || rec.RecoveryCodesRemaining != 2 {
		t.Fatalf("unexpected user record: %+v", rec)
	}

	if err := repo.DisableLocalUserMFA(ctx, created.ID); err != nil {
		t.Fatalf("DisableLocalUserMFA: %v", err)
	}
	recAfter, _ := repo.GetLocalUserByID(ctx, created.ID)
	if recAfter.MFAEnabled || recAfter.MFASecret != "" || recAfter.RecoveryCodesRemaining != 0 {
		t.Fatalf("expected MFA cleared: %+v", recAfter)
	}
}
