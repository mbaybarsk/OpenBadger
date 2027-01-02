package sqlite

import (
	"context"
	"strings"
	"testing"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/credentials"
)

func TestAuthProvidersCRUDAndSecretEncryption(t *testing.T) {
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

	plainSecret := "super-secret-entra-client-secret-999"
	created, err := repo.CreateAuthProvider(ctx, sso.CreateProviderRequest{
		ProviderType:   sso.ProviderEntra,
		Name:           "Corporate Entra ID",
		Slug:           "entra",
		Enabled:        true,
		TenantID:       "11111111-2222-3333-4444-555555555555",
		ClientID:       "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ClientSecret:   plainSecret,
		AllowedDomains: []string{"example.com"},
		AdminGroups:    []string{"OB-Admins"},
		DefaultRole:    sso.RoleViewer,
	})
	if err != nil {
		t.Fatalf("CreateAuthProvider: %v", err)
	}
	if !created.HasClientSecret || created.IssuerURL != "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0" {
		t.Fatalf("unexpected created provider: %+v", created)
	}

	// Verify raw SQLite column does not contain plaintext secret
	var rawEncrypted string
	if err := db.QueryRowContext(ctx, `SELECT secret_encrypted FROM auth_providers WHERE id = ?`, created.ID).Scan(&rawEncrypted); err != nil {
		t.Fatalf("query raw secret_encrypted: %v", err)
	}
	if strings.Contains(rawEncrypted, plainSecret) || rawEncrypted == "" {
		t.Fatalf("secret_encrypted must be encrypted and not contain plaintext: %q", rawEncrypted)
	}

	// Lookup by slug decrypts secret
	bySlug, err := repo.GetAuthProviderBySlug(ctx, "entra")
	if err != nil {
		t.Fatalf("GetAuthProviderBySlug: %v", err)
	}
	if bySlug.ClientSecret != plainSecret {
		t.Fatalf("decrypted secret = %q, want %q", bySlug.ClientSecret, plainSecret)
	}

	// Disable and verify enabled list excludes it
	if err := repo.SetAuthProviderEnabled(ctx, created.ID, false); err != nil {
		t.Fatalf("SetAuthProviderEnabled: %v", err)
	}
	enabled, err := repo.ListEnabledAuthProviders(ctx)
	if err != nil || len(enabled) != 0 {
		t.Fatalf("ListEnabledAuthProviders = %+v, err=%v, want 0", enabled, err)
	}
	all, err := repo.ListAuthProviders(ctx)
	if err != nil || len(all) != 1 || all[0].Enabled {
		t.Fatalf("ListAuthProviders = %+v, err=%v, want 1 disabled", all, err)
	}

	// Delete
	if err := repo.DeleteAuthProvider(ctx, created.ID); err != nil {
		t.Fatalf("DeleteAuthProvider: %v", err)
	}
	if _, err := repo.GetAuthProviderByID(ctx, created.ID); err != ErrAuthProviderNotFound {
		t.Fatalf("expected ErrAuthProviderNotFound after delete, got %v", err)
	}
}
