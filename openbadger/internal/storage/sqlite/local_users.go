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

const (
	authSettingLocalLoginEnabled = "local_login_enabled"
	authSettingRequireLocalMFA   = "require_local_mfa"
)

var (
	ErrLocalUserNotFound = errors.New("local user not found")
	ErrLocalUserExists   = errors.New("local user already exists")
)

type AuthSettings struct {
	LocalLoginEnabled *bool `json:"local_login_enabled,omitempty"`
	RequireLocalMFA   bool  `json:"require_local_mfa"`
}

type LocalUser struct {
	ID                     string     `json:"id"`
	Username               string     `json:"username"`
	DisplayName            string     `json:"display_name"`
	Email                  string     `json:"email"`
	Role                   string     `json:"role"`
	Enabled                bool       `json:"enabled"`
	MFAEnabled             bool       `json:"mfa_enabled"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
	LastLoginAt            *time.Time `json:"last_login_at,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

type LocalUserRecord struct {
	LocalUser
	PasswordHash      string
	MFASecret         string
	MFAPendingSecret  string
	MFARecoveryHashes []string
	MFALastStep       int64
}

type CreateLocalUserParams struct {
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	Role         string
	Enabled      bool
}

type mfaSecretPayload struct {
	Secret string `json:"secret"`
}

func (r *Repository) GetAuthSettings(ctx context.Context) (AuthSettings, error) {
	if r == nil || r.db == nil {
		return AuthSettings{}, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `SELECT key, value FROM auth_settings`)
	if err != nil {
		return AuthSettings{}, fmt.Errorf("query auth settings: %w", err)
	}
	defer rows.Close()

	var settings AuthSettings
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return AuthSettings{}, fmt.Errorf("scan auth setting: %w", err)
		}
		v := strings.EqualFold(strings.TrimSpace(value), "true") || strings.TrimSpace(value) == "1"
		switch strings.TrimSpace(key) {
		case authSettingLocalLoginEnabled:
			b := v
			settings.LocalLoginEnabled = &b
		case authSettingRequireLocalMFA:
			settings.RequireLocalMFA = v
		}
	}
	if err := rows.Err(); err != nil {
		return AuthSettings{}, fmt.Errorf("iterate auth settings: %w", err)
	}
	return settings, nil
}

func (r *Repository) SaveAuthSettings(ctx context.Context, settings AuthSettings) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	nowStr := formatTime(time.Now().UTC())
	upsert := func(key, value string) error {
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO auth_settings (key, value, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, key, value, nowStr)
		return err
	}
	if settings.LocalLoginEnabled != nil {
		val := "false"
		if *settings.LocalLoginEnabled {
			val = "true"
		}
		if err := upsert(authSettingLocalLoginEnabled, val); err != nil {
			return fmt.Errorf("save local_login_enabled: %w", err)
		}
	}
	mfaVal := "false"
	if settings.RequireLocalMFA {
		mfaVal = "true"
	}
	if err := upsert(authSettingRequireLocalMFA, mfaVal); err != nil {
		return fmt.Errorf("save require_local_mfa: %w", err)
	}
	return nil
}

func (r *Repository) CountLocalUsers(ctx context.Context) (int, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}
	var count int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM local_users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count local users: %w", err)
	}
	return count, nil
}

func (r *Repository) CreateLocalUser(ctx context.Context, params CreateLocalUserParams) (LocalUser, error) {
	if r == nil || r.db == nil {
		return LocalUser{}, fmt.Errorf("repository database is required")
	}
	username := strings.TrimSpace(params.Username)
	if username == "" {
		return LocalUser{}, fmt.Errorf("username is required")
	}
	if strings.TrimSpace(params.PasswordHash) == "" {
		return LocalUser{}, fmt.Errorf("password hash is required")
	}

	var exists int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM local_users WHERE lower(username) = lower(?)`, username).Scan(&exists)
	if err == nil {
		return LocalUser{}, fmt.Errorf("%w: %q", ErrLocalUserExists, username)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return LocalUser{}, fmt.Errorf("check local user uniqueness: %w", err)
	}

	displayName := strings.TrimSpace(params.DisplayName)
	if displayName == "" {
		displayName = username
	}
	role := sso.NormalizeRole(params.Role)
	now := time.Now().UTC()
	nowStr := formatTime(now)

	user := LocalUser{
		ID:          uuid.NewString(),
		Username:    username,
		DisplayName: displayName,
		Email:       strings.TrimSpace(params.Email),
		Role:        role,
		Enabled:     params.Enabled,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO local_users (
			id, username, display_name, email, password_hash, role, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, user.ID, user.Username, user.DisplayName, user.Email, params.PasswordHash, user.Role, boolToInt(user.Enabled), nowStr, nowStr); err != nil {
		return LocalUser{}, fmt.Errorf("insert local user: %w", err)
	}

	return user, nil
}

func (r *Repository) ListLocalUsers(ctx context.Context) ([]LocalUser, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, username, display_name, email, role, enabled, mfa_enabled, mfa_recovery_hashes, last_login_at, created_at, updated_at
		FROM local_users
		ORDER BY created_at ASC, username ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list local users: %w", err)
	}
	defer rows.Close()

	out := make([]LocalUser, 0)
	for rows.Next() {
		var u LocalUser
		var enabledInt, mfaInt int
		var hashesRaw, createdAtRaw, updatedAtRaw string
		var lastLoginRaw sql.NullString
		if err := rows.Scan(
			&u.ID,
			&u.Username,
			&u.DisplayName,
			&u.Email,
			&u.Role,
			&enabledInt,
			&mfaInt,
			&hashesRaw,
			&lastLoginRaw,
			&createdAtRaw,
			&updatedAtRaw,
		); err != nil {
			return nil, fmt.Errorf("scan local user: %w", err)
		}
		u.Enabled = enabledInt != 0
		u.MFAEnabled = mfaInt != 0
		u.Role = sso.NormalizeRole(u.Role)
		u.RecoveryCodesRemaining = len(unmarshalStringSliceJSON(hashesRaw))
		if u.LastLoginAt, err = parseOptionalTime(lastLoginRaw); err != nil {
			return nil, fmt.Errorf("parse local user last_login_at: %w", err)
		}
		if u.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse local user created_at: %w", err)
		}
		if u.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
			return nil, fmt.Errorf("parse local user updated_at: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate local users: %w", err)
	}
	return out, nil
}

func (r *Repository) GetLocalUserByID(ctx context.Context, id string) (LocalUserRecord, error) {
	if r == nil || r.db == nil {
		return LocalUserRecord{}, fmt.Errorf("repository database is required")
	}
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, email, password_hash, role, enabled,
		       mfa_enabled, mfa_secret_encrypted, mfa_pending_secret_encrypted,
		       mfa_recovery_hashes, mfa_last_step, last_login_at, created_at, updated_at
		FROM local_users
		WHERE id = ?
	`, strings.TrimSpace(id))
	return r.scanLocalUserRecord(row)
}

func (r *Repository) GetLocalUserByUsername(ctx context.Context, username string) (LocalUserRecord, error) {
	if r == nil || r.db == nil {
		return LocalUserRecord{}, fmt.Errorf("repository database is required")
	}
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, email, password_hash, role, enabled,
		       mfa_enabled, mfa_secret_encrypted, mfa_pending_secret_encrypted,
		       mfa_recovery_hashes, mfa_last_step, last_login_at, created_at, updated_at
		FROM local_users
		WHERE lower(username) = lower(?)
	`, strings.TrimSpace(username))
	return r.scanLocalUserRecord(row)
}

func (r *Repository) scanLocalUserRecord(row rowScanner) (LocalUserRecord, error) {
	var rec LocalUserRecord
	var enabledInt, mfaInt int
	var secretEnc, pendingEnc, hashesRaw, createdAtRaw, updatedAtRaw string
	var lastLoginRaw sql.NullString

	if err := row.Scan(
		&rec.ID,
		&rec.Username,
		&rec.DisplayName,
		&rec.Email,
		&rec.PasswordHash,
		&rec.Role,
		&enabledInt,
		&mfaInt,
		&secretEnc,
		&pendingEnc,
		&hashesRaw,
		&rec.MFALastStep,
		&lastLoginRaw,
		&createdAtRaw,
		&updatedAtRaw,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return LocalUserRecord{}, ErrLocalUserNotFound
		}
		return LocalUserRecord{}, fmt.Errorf("scan local user record: %w", err)
	}

	var err error
	rec.Enabled = enabledInt != 0
	rec.MFAEnabled = mfaInt != 0
	rec.Role = sso.NormalizeRole(rec.Role)
	rec.MFARecoveryHashes = unmarshalStringSliceJSON(hashesRaw)
	rec.RecoveryCodesRemaining = len(rec.MFARecoveryHashes)

	if rec.MFASecret, err = r.decryptMFASecret(secretEnc); err != nil {
		return LocalUserRecord{}, err
	}
	if rec.MFAPendingSecret, err = r.decryptMFASecret(pendingEnc); err != nil {
		return LocalUserRecord{}, err
	}
	if rec.LastLoginAt, err = parseOptionalTime(lastLoginRaw); err != nil {
		return LocalUserRecord{}, fmt.Errorf("parse local user last_login_at: %w", err)
	}
	if rec.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return LocalUserRecord{}, fmt.Errorf("parse local user created_at: %w", err)
	}
	if rec.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
		return LocalUserRecord{}, fmt.Errorf("parse local user updated_at: %w", err)
	}

	return rec, nil
}

func (r *Repository) UpdateLocalUserPassword(ctx context.Context, id, passwordHash string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE local_users SET password_hash = ?, updated_at = ? WHERE id = ?
	`, passwordHash, formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("update local user password: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) SetLocalUserEnabled(ctx context.Context, id string, enabled bool) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE local_users SET enabled = ?, updated_at = ? WHERE id = ?
	`, boolToInt(enabled), formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("update local user enabled: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) DeleteLocalUser(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM local_users WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("delete local user: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) TouchLocalUserLastLogin(ctx context.Context, id string, at time.Time) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE local_users SET last_login_at = ?, updated_at = ? WHERE id = ?
	`, formatTime(at.UTC()), formatTime(at.UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("touch local user last_login_at: %w", err)
	}
	return nil
}

func (r *Repository) SetLocalUserPendingMFASecret(ctx context.Context, id, secret string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	enc, err := r.encryptMFASecret(secret)
	if err != nil {
		return err
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE local_users SET mfa_pending_secret_encrypted = ?, updated_at = ? WHERE id = ?
	`, enc, formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("save pending mfa secret: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) ActivateLocalUserMFA(ctx context.Context, id, secret string, recoveryHashes []string, lastStep int64) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	enc, err := r.encryptMFASecret(secret)
	if err != nil {
		return err
	}
	hashesJSON, err := marshalStringSliceJSON(recoveryHashes)
	if err != nil {
		return fmt.Errorf("marshal mfa recovery hashes: %w", err)
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE local_users
		SET mfa_enabled = 1,
		    mfa_secret_encrypted = ?,
		    mfa_pending_secret_encrypted = '',
		    mfa_recovery_hashes = ?,
		    mfa_last_step = ?,
		    updated_at = ?
		WHERE id = ?
	`, enc, hashesJSON, lastStep, formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("activate local user mfa: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) DisableLocalUserMFA(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE local_users
		SET mfa_enabled = 0,
		    mfa_secret_encrypted = '',
		    mfa_pending_secret_encrypted = '',
		    mfa_recovery_hashes = '[]',
		    mfa_last_step = 0,
		    updated_at = ?
		WHERE id = ?
	`, formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("disable local user mfa: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrLocalUserNotFound
	}
	return nil
}

func (r *Repository) UpdateLocalUserMFAUsage(ctx context.Context, id string, lastStep int64, recoveryHashes []string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	hashesJSON, err := marshalStringSliceJSON(recoveryHashes)
	if err != nil {
		return fmt.Errorf("marshal mfa recovery hashes: %w", err)
	}
	_, err = r.db.ExecContext(ctx, `
		UPDATE local_users
		SET mfa_last_step = ?, mfa_recovery_hashes = ?, updated_at = ?
		WHERE id = ?
	`, lastStep, hashesJSON, formatTime(time.Now().UTC()), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("update local user mfa usage: %w", err)
	}
	return nil
}

func (r *Repository) encryptMFASecret(secret string) (string, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", nil
	}
	if r.secretBox == nil {
		return "", fmt.Errorf("credential encryption box is required to store MFA secret")
	}
	raw, err := json.Marshal(mfaSecretPayload{Secret: secret})
	if err != nil {
		return "", fmt.Errorf("marshal mfa secret: %w", err)
	}
	enc, err := r.secretBox.EncryptJSON(raw)
	if err != nil {
		return "", fmt.Errorf("encrypt mfa secret: %w", err)
	}
	return string(enc), nil
}

func (r *Repository) decryptMFASecret(encrypted string) (string, error) {
	if strings.TrimSpace(encrypted) == "" {
		return "", nil
	}
	if r.secretBox == nil {
		return "", fmt.Errorf("credential encryption box is required to decrypt MFA secret")
	}
	decrypted, err := r.secretBox.DecryptStoredJSON([]byte(encrypted))
	if err != nil {
		return "", fmt.Errorf("decrypt mfa secret: %w", err)
	}
	var payload mfaSecretPayload
	if err := json.Unmarshal(decrypted, &payload); err != nil {
		return "", fmt.Errorf("decode mfa secret: %w", err)
	}
	return payload.Secret, nil
}
