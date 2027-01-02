package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/auth/sso"
)

var ErrAuthProviderNotFound = errors.New("auth provider not found")

func (r *Repository) CreateAuthProvider(ctx context.Context, req sso.CreateProviderRequest) (sso.Provider, error) {
	if r == nil || r.db == nil {
		return sso.Provider{}, fmt.Errorf("repository database is required")
	}

	if err := sso.ValidateCreateRequest(req); err != nil {
		return sso.Provider{}, err
	}

	providerType := sso.NormalizeProviderType(req.ProviderType)
	name := strings.TrimSpace(req.Name)
	explicitSlug := strings.TrimSpace(req.Slug) != ""
	slug := sso.NormalizeSlug(req.Slug, providerType)
	if !explicitSlug {
		slug = r.ensureUniqueAuthProviderSlug(ctx, slug)
	} else {
		var exists int
		err := r.db.QueryRowContext(ctx, `SELECT 1 FROM auth_providers WHERE slug = ?`, slug).Scan(&exists)
		if err == nil {
			return sso.Provider{}, fmt.Errorf("an SSO provider with slug %q already exists", slug)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return sso.Provider{}, fmt.Errorf("check auth provider slug: %w", err)
		}
	}

	issuerURL := sso.EffectiveIssuerURL(providerType, req.IssuerURL, req.TenantID)
	tenantID := strings.TrimSpace(req.TenantID)
	clientID := strings.TrimSpace(req.ClientID)
	scopes := sso.NormalizeScopes(providerType, req.Scopes)
	groupsClaim := strings.TrimSpace(req.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = sso.DefaultGroupsClaim
	}
	allowedDomains := sso.NormalizeStringList(req.AllowedDomains)
	allowedEmails := sso.NormalizeStringList(req.AllowedEmails)
	allowedGroups := sso.NormalizeStringList(req.AllowedGroups)
	adminGroups := sso.NormalizeStringList(req.AdminGroups)
	defaultRole := sso.NormalizeRole(req.DefaultRole)

	secretEncrypted := ""
	hasSecret := strings.TrimSpace(req.ClientSecret) != ""
	if hasSecret {
		if r.secretBox == nil {
			return sso.Provider{}, fmt.Errorf("credential encryption box is required to store client secret")
		}
		secretRaw, err := json.Marshal(sso.ProviderSecret{ClientSecret: req.ClientSecret})
		if err != nil {
			return sso.Provider{}, fmt.Errorf("marshal auth provider secret: %w", err)
		}
		encrypted, err := r.secretBox.EncryptJSON(secretRaw)
		if err != nil {
			return sso.Provider{}, fmt.Errorf("encrypt auth provider secret: %w", err)
		}
		secretEncrypted = string(encrypted)
	}

	scopesJSON, err := marshalStringSliceJSON(scopes)
	if err != nil {
		return sso.Provider{}, fmt.Errorf("marshal scopes: %w", err)
	}
	allowedDomainsJSON, err := marshalStringSliceJSON(allowedDomains)
	if err != nil {
		return sso.Provider{}, fmt.Errorf("marshal allowed domains: %w", err)
	}
	allowedEmailsJSON, err := marshalStringSliceJSON(allowedEmails)
	if err != nil {
		return sso.Provider{}, fmt.Errorf("marshal allowed emails: %w", err)
	}
	allowedGroupsJSON, err := marshalStringSliceJSON(allowedGroups)
	if err != nil {
		return sso.Provider{}, fmt.Errorf("marshal allowed groups: %w", err)
	}
	adminGroupsJSON, err := marshalStringSliceJSON(adminGroups)
	if err != nil {
		return sso.Provider{}, fmt.Errorf("marshal admin groups: %w", err)
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	provider := sso.Provider{
		ID:              uuid.NewString(),
		Slug:            slug,
		ProviderType:    providerType,
		Name:            name,
		Enabled:         req.Enabled,
		IssuerURL:       issuerURL,
		TenantID:        tenantID,
		ClientID:        clientID,
		HasClientSecret: hasSecret,
		Scopes:          scopes,
		GroupsClaim:     groupsClaim,
		AllowedDomains:  allowedDomains,
		AllowedEmails:   allowedEmails,
		AllowedGroups:   allowedGroups,
		AdminGroups:     adminGroups,
		DefaultRole:     defaultRole,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO auth_providers (
			id, slug, provider_type, name, enabled, issuer_url, tenant_id, client_id,
			secret_encrypted, scopes, groups_claim, allowed_domains, allowed_emails,
			allowed_groups, admin_groups, default_role, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, provider.ID, provider.Slug, provider.ProviderType, provider.Name, boolToInt(provider.Enabled),
		provider.IssuerURL, provider.TenantID, provider.ClientID, secretEncrypted,
		scopesJSON, provider.GroupsClaim, allowedDomainsJSON, allowedEmailsJSON,
		allowedGroupsJSON, adminGroupsJSON, provider.DefaultRole, nowStr, nowStr); err != nil {
		return sso.Provider{}, fmt.Errorf("insert auth provider: %w", err)
	}

	return provider, nil
}

func (r *Repository) ensureUniqueAuthProviderSlug(ctx context.Context, base string) string {
	candidate := base
	for i := 2; i < 100; i++ {
		var exists int
		err := r.db.QueryRowContext(ctx, `SELECT 1 FROM auth_providers WHERE slug = ?`, candidate).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return candidate
		}
		if err != nil {
			break
		}
		suffix := fmt.Sprintf("-%d", i)
		trimmed := base
		if len(trimmed)+len(suffix) > 48 {
			trimmed = strings.Trim(trimmed[:48-len(suffix)], "-")
		}
		candidate = trimmed + suffix
	}
	return fmt.Sprintf("%s-%s", strings.Trim(base[:min(len(base), 39)], "-"), uuid.NewString()[:8])
}

func (r *Repository) ListAuthProviders(ctx context.Context) ([]sso.Provider, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, slug, provider_type, name, enabled, issuer_url, tenant_id, client_id,
		       secret_encrypted, scopes, groups_claim, allowed_domains, allowed_emails,
		       allowed_groups, admin_groups, default_role, created_at, updated_at
		FROM auth_providers
		ORDER BY name ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list auth providers: %w", err)
	}
	defer rows.Close()

	out := make([]sso.Provider, 0)
	for rows.Next() {
		p, _, err := scanAuthProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate auth providers: %w", err)
	}
	return out, nil
}

func (r *Repository) ListEnabledAuthProviders(ctx context.Context) ([]sso.Provider, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, slug, provider_type, name, enabled, issuer_url, tenant_id, client_id,
		       secret_encrypted, scopes, groups_claim, allowed_domains, allowed_emails,
		       allowed_groups, admin_groups, default_role, created_at, updated_at
		FROM auth_providers
		WHERE enabled = 1
		ORDER BY name ASC, created_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list enabled auth providers: %w", err)
	}
	defer rows.Close()

	out := make([]sso.Provider, 0)
	for rows.Next() {
		p, _, err := scanAuthProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate enabled auth providers: %w", err)
	}
	return out, nil
}

func (r *Repository) GetAuthProviderByID(ctx context.Context, id string) (sso.ResolvedProvider, error) {
	if r == nil || r.db == nil {
		return sso.ResolvedProvider{}, fmt.Errorf("repository database is required")
	}
	row := r.db.QueryRowContext(ctx, `
		SELECT id, slug, provider_type, name, enabled, issuer_url, tenant_id, client_id,
		       secret_encrypted, scopes, groups_claim, allowed_domains, allowed_emails,
		       allowed_groups, admin_groups, default_role, created_at, updated_at
		FROM auth_providers
		WHERE id = ?
	`, strings.TrimSpace(id))
	return r.resolveAuthProviderRow(row)
}

func (r *Repository) GetAuthProviderBySlug(ctx context.Context, slug string) (sso.ResolvedProvider, error) {
	if r == nil || r.db == nil {
		return sso.ResolvedProvider{}, fmt.Errorf("repository database is required")
	}
	row := r.db.QueryRowContext(ctx, `
		SELECT id, slug, provider_type, name, enabled, issuer_url, tenant_id, client_id,
		       secret_encrypted, scopes, groups_claim, allowed_domains, allowed_emails,
		       allowed_groups, admin_groups, default_role, created_at, updated_at
		FROM auth_providers
		WHERE slug = ?
	`, strings.ToLower(strings.TrimSpace(slug)))
	return r.resolveAuthProviderRow(row)
}

func (r *Repository) resolveAuthProviderRow(row rowScanner) (sso.ResolvedProvider, error) {
	p, secretEncrypted, err := scanAuthProvider(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sso.ResolvedProvider{}, ErrAuthProviderNotFound
		}
		return sso.ResolvedProvider{}, err
	}

	resolved := sso.ResolvedProvider{Provider: p}
	if strings.TrimSpace(secretEncrypted) != "" {
		if r.secretBox == nil {
			return sso.ResolvedProvider{}, fmt.Errorf("credential encryption box is required to decrypt auth provider secret")
		}
		decrypted, err := r.secretBox.DecryptStoredJSON([]byte(secretEncrypted))
		if err != nil {
			return sso.ResolvedProvider{}, fmt.Errorf("decrypt auth provider secret: %w", err)
		}
		var secret sso.ProviderSecret
		if err := json.Unmarshal(decrypted, &secret); err != nil {
			return sso.ResolvedProvider{}, fmt.Errorf("decode auth provider secret: %w", err)
		}
		resolved.ClientSecret = secret.ClientSecret
	}

	return resolved, nil
}

func (r *Repository) SetAuthProviderEnabled(ctx context.Context, id string, enabled bool) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	nowStr := formatTime(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE auth_providers
		SET enabled = ?, updated_at = ?
		WHERE id = ?
	`, boolToInt(enabled), nowStr, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("update auth provider enabled: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAuthProviderNotFound
	}
	return nil
}

func (r *Repository) DeleteAuthProvider(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM auth_providers WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("delete auth provider: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAuthProviderNotFound
	}
	return nil
}

func scanAuthProvider(row rowScanner) (sso.Provider, string, error) {
	var p sso.Provider
	var enabledInt int
	var secretEncrypted string
	var scopesRaw, domainsRaw, emailsRaw, groupsRaw, adminGroupsRaw string
	var createdAtRaw, updatedAtRaw string

	if err := row.Scan(
		&p.ID,
		&p.Slug,
		&p.ProviderType,
		&p.Name,
		&enabledInt,
		&p.IssuerURL,
		&p.TenantID,
		&p.ClientID,
		&secretEncrypted,
		&scopesRaw,
		&p.GroupsClaim,
		&domainsRaw,
		&emailsRaw,
		&groupsRaw,
		&adminGroupsRaw,
		&p.DefaultRole,
		&createdAtRaw,
		&updatedAtRaw,
	); err != nil {
		return sso.Provider{}, "", err
	}

	p.Enabled = enabledInt != 0
	p.HasClientSecret = strings.TrimSpace(secretEncrypted) != ""
	p.Scopes = sso.NormalizeScopes(p.ProviderType, unmarshalStringSliceJSON(scopesRaw))
	if strings.TrimSpace(p.GroupsClaim) == "" {
		p.GroupsClaim = sso.DefaultGroupsClaim
	}
	p.AllowedDomains = sso.NormalizeStringList(unmarshalStringSliceJSON(domainsRaw))
	p.AllowedEmails = sso.NormalizeStringList(unmarshalStringSliceJSON(emailsRaw))
	p.AllowedGroups = sso.NormalizeStringList(unmarshalStringSliceJSON(groupsRaw))
	p.AdminGroups = sso.NormalizeStringList(unmarshalStringSliceJSON(adminGroupsRaw))
	p.DefaultRole = sso.NormalizeRole(p.DefaultRole)

	var err error
	if p.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return sso.Provider{}, "", fmt.Errorf("parse auth provider created_at: %w", err)
	}
	if p.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
		return sso.Provider{}, "", fmt.Errorf("parse auth provider updated_at: %w", err)
	}

	return p, secretEncrypted, nil
}

func marshalStringSliceJSON(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	b, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalStringSliceJSON(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}
