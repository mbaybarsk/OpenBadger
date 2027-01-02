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
)

var ErrAPITokenNotFound = errors.New("api token not found")

type APIToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Scopes      []string   `json:"scopes"`
	CreatedBy   string     `json:"created_by"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type CreateAPITokenParams struct {
	Name        string
	TokenPrefix string
	TokenHash   string
	Scopes      []string
	CreatedBy   string
	ExpiresAt   *time.Time
}

func (r *Repository) CreateAPIToken(ctx context.Context, params CreateAPITokenParams) (APIToken, error) {
	if r == nil || r.db == nil {
		return APIToken{}, fmt.Errorf("repository database is required")
	}

	name := strings.TrimSpace(params.Name)
	if name == "" {
		return APIToken{}, fmt.Errorf("token name is required")
	}

	prefix := strings.TrimSpace(params.TokenPrefix)
	if prefix == "" {
		return APIToken{}, fmt.Errorf("token prefix is required")
	}

	hash := strings.TrimSpace(params.TokenHash)
	if hash == "" {
		return APIToken{}, fmt.Errorf("token hash is required")
	}

	scopes := normalizeAPITokenScopes(params.Scopes)
	scopesRaw, err := json.Marshal(scopes)
	if err != nil {
		return APIToken{}, fmt.Errorf("marshal token scopes: %w", err)
	}

	createdBy := strings.TrimSpace(params.CreatedBy)
	if createdBy == "" {
		createdBy = "admin"
	}

	var expiresAt *time.Time
	if params.ExpiresAt != nil && !params.ExpiresAt.IsZero() {
		t := params.ExpiresAt.UTC()
		expiresAt = &t
	}

	now := time.Now().UTC()
	token := APIToken{
		ID:          uuid.NewString(),
		Name:        name,
		TokenPrefix: prefix,
		Scopes:      scopes,
		CreatedBy:   createdBy,
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO api_tokens (id, name, token_prefix, token_hash, scopes, created_by, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, token.ID, token.Name, token.TokenPrefix, hash, string(scopesRaw), token.CreatedBy, formatOptionalTime(token.ExpiresAt), formatTime(token.CreatedAt)); err != nil {
		return APIToken{}, fmt.Errorf("insert api token: %w", err)
	}

	return token, nil
}

func (r *Repository) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, token_prefix, scopes, created_by, last_used_at, expires_at, revoked_at, created_at
		FROM api_tokens
		ORDER BY created_at DESC, id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()

	tokens := make([]APIToken, 0)
	for rows.Next() {
		token, err := scanAPIToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan api token: %w", err)
		}
		tokens = append(tokens, token)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api tokens: %w", err)
	}

	return tokens, nil
}

func (r *Repository) LookupAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error) {
	if r == nil || r.db == nil {
		return APIToken{}, fmt.Errorf("repository database is required")
	}

	hash := strings.TrimSpace(tokenHash)
	if hash == "" {
		return APIToken{}, ErrAPITokenNotFound
	}

	token, err := scanAPIToken(r.db.QueryRowContext(ctx, `
		SELECT id, name, token_prefix, scopes, created_by, last_used_at, expires_at, revoked_at, created_at
		FROM api_tokens
		WHERE token_hash = ? AND revoked_at IS NULL
	`, hash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return APIToken{}, ErrAPITokenNotFound
		}
		return APIToken{}, fmt.Errorf("lookup api token: %w", err)
	}

	return token, nil
}

func (r *Repository) TouchAPITokenLastUsed(ctx context.Context, id string, usedAt time.Time) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("token id is required")
	}
	if usedAt.IsZero() {
		usedAt = time.Now().UTC()
	}

	if _, err := r.db.ExecContext(ctx, `
		UPDATE api_tokens
		SET last_used_at = ?
		WHERE id = ?
	`, formatTime(usedAt.UTC()), id); err != nil {
		return fmt.Errorf("touch api token last_used_at: %w", err)
	}

	return nil
}

func (r *Repository) RevokeAPIToken(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("token id is required")
	}

	nowStr := formatTime(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE api_tokens
		SET revoked_at = ?
		WHERE id = ? AND revoked_at IS NULL
	`, nowStr, id)
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		var exists int
		err := r.db.QueryRowContext(ctx, `SELECT 1 FROM api_tokens WHERE id = ?`, id).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAPITokenNotFound
		}
	}

	return nil
}

func (r *Repository) DeleteAPIToken(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("token id is required")
	}

	res, err := r.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete api token: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAPITokenNotFound
	}

	return nil
}

func normalizeAPITokenScopes(scopes []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "read", "metrics", "admin":
			key := strings.ToLower(strings.TrimSpace(s))
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, key)
			}
		}
	}
	if len(out) == 0 {
		return []string{"read"}
	}
	return out
}

func scanAPIToken(row rowScanner) (APIToken, error) {
	var token APIToken
	var scopesRaw, createdAtRaw string
	var lastUsedRaw, expiresRaw, revokedRaw sql.NullString

	err := row.Scan(
		&token.ID,
		&token.Name,
		&token.TokenPrefix,
		&scopesRaw,
		&token.CreatedBy,
		&lastUsedRaw,
		&expiresRaw,
		&revokedRaw,
		&createdAtRaw,
	)
	if err != nil {
		return APIToken{}, err
	}

	if err := json.Unmarshal([]byte(scopesRaw), &token.Scopes); err != nil {
		token.Scopes = []string{"read"}
	}
	token.Scopes = normalizeAPITokenScopes(token.Scopes)

	if token.LastUsedAt, err = parseOptionalTime(lastUsedRaw); err != nil {
		return APIToken{}, fmt.Errorf("parse api token last_used_at: %w", err)
	}
	if token.ExpiresAt, err = parseOptionalTime(expiresRaw); err != nil {
		return APIToken{}, fmt.Errorf("parse api token expires_at: %w", err)
	}
	if token.RevokedAt, err = parseOptionalTime(revokedRaw); err != nil {
		return APIToken{}, fmt.Errorf("parse api token revoked_at: %w", err)
	}
	if token.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return APIToken{}, fmt.Errorf("parse api token created_at: %w", err)
	}

	return token, nil
}
