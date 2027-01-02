package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/auth/totp"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"golang.org/x/crypto/bcrypt"
)

var (
	errInvalidMFACode = errors.New("invalid authenticator or recovery code")
	errLastLocalAdmin = errors.New("at least one active local administrator account is required")
)

type localUserStore interface {
	GetAuthSettings(ctx context.Context) (sqlite.AuthSettings, error)
	SaveAuthSettings(ctx context.Context, settings sqlite.AuthSettings) error
	CountLocalUsers(ctx context.Context) (int, error)
	CreateLocalUser(ctx context.Context, params sqlite.CreateLocalUserParams) (sqlite.LocalUser, error)
	ListLocalUsers(ctx context.Context) ([]sqlite.LocalUser, error)
	GetLocalUserByID(ctx context.Context, id string) (sqlite.LocalUserRecord, error)
	GetLocalUserByUsername(ctx context.Context, username string) (sqlite.LocalUserRecord, error)
	UpdateLocalUserPassword(ctx context.Context, id, passwordHash string) error
	SetLocalUserEnabled(ctx context.Context, id string, enabled bool) error
	DeleteLocalUser(ctx context.Context, id string) error
	TouchLocalUserLastLogin(ctx context.Context, id string, at time.Time) error
	SetLocalUserPendingMFASecret(ctx context.Context, id, secret string) error
	ActivateLocalUserMFA(ctx context.Context, id, secret string, recoveryHashes []string, lastStep int64) error
	DisableLocalUserMFA(ctx context.Context, id string) error
	UpdateLocalUserMFAUsage(ctx context.Context, id string, lastStep int64, recoveryHashes []string) error
}

type MFAEnrollmentSetup struct {
	UserID          string `json:"user_id"`
	Username        string `json:"username"`
	Issuer          string `json:"issuer"`
	Secret          string `json:"secret"`
	SecretFormatted string `json:"secret_formatted"`
	OTPAuthURI      string `json:"otpauth_uri"`
	QRDataURI       string `json:"qr_data_uri"`
}

type localUserService struct {
	store  localUserStore
	now    func() time.Time
	issuer string
}

func newLocalUserService(store localUserStore, now func() time.Time) *localUserService {
	if now == nil {
		now = time.Now
	}
	return &localUserService{
		store:  store,
		now:    now,
		issuer: totp.DefaultIssuer,
	}
}

func (s *localUserService) EnsureBootstrapAdmin(ctx context.Context, username, password string) error {
	if s == nil || s.store == nil {
		return nil
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil
	}
	count, err := s.store.CountLocalUsers(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash bootstrap admin password: %w", err)
	}
	_, err = s.store.CreateLocalUser(ctx, sqlite.CreateLocalUserParams{
		Username:     username,
		DisplayName:  username,
		PasswordHash: string(hash),
		Role:         sso.RoleAdmin,
		Enabled:      true,
	})
	if err != nil && !errors.Is(err, sqlite.ErrLocalUserExists) {
		return err
	}
	return nil
}

func (s *localUserService) CreateUser(ctx context.Context, username, displayName, email, password, role string, enabled bool) (sqlite.LocalUser, error) {
	if s == nil || s.store == nil {
		return sqlite.LocalUser{}, errServiceUnavailable("local users")
	}
	username = strings.TrimSpace(username)
	if len(username) < 2 {
		return sqlite.LocalUser{}, fmt.Errorf("username must be at least 2 characters")
	}
	if strings.ContainsAny(username, " \t\r\n") {
		return sqlite.LocalUser{}, fmt.Errorf("username cannot contain whitespace")
	}
	if len(password) < 8 {
		return sqlite.LocalUser{}, fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return sqlite.LocalUser{}, fmt.Errorf("hash password: %w", err)
	}
	return s.store.CreateLocalUser(ctx, sqlite.CreateLocalUserParams{
		Username:     username,
		DisplayName:  strings.TrimSpace(displayName),
		Email:        strings.TrimSpace(email),
		PasswordHash: string(hash),
		Role:         sso.NormalizeRole(role),
		Enabled:      enabled,
	})
}

func (s *localUserService) AuthenticatePassword(ctx context.Context, username, password string) (sqlite.LocalUserRecord, error) {
	if s == nil || s.store == nil {
		return sqlite.LocalUserRecord{}, errServiceUnavailable("local users")
	}
	rec, err := s.store.GetLocalUserByUsername(ctx, strings.TrimSpace(username))
	if err != nil {
		if errors.Is(err, sqlite.ErrLocalUserNotFound) {
			return sqlite.LocalUserRecord{}, errInvalidAdminCredentials
		}
		return sqlite.LocalUserRecord{}, err
	}
	if !rec.Enabled {
		return sqlite.LocalUserRecord{}, errInvalidAdminCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(password)); err != nil {
		return sqlite.LocalUserRecord{}, errInvalidAdminCredentials
	}
	return rec, nil
}

func (s *localUserService) ChangePassword(ctx context.Context, id, newPassword string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("local users")
	}
	if len(newPassword) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	return s.store.UpdateLocalUserPassword(ctx, id, string(hash))
}

func (s *localUserService) SetEnabled(ctx context.Context, id string, enabled bool) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("local users")
	}
	if !enabled {
		if err := s.ensureAnotherActiveAdmin(ctx, id); err != nil {
			return err
		}
	}
	return s.store.SetLocalUserEnabled(ctx, id, enabled)
}

func (s *localUserService) DeleteUser(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("local users")
	}
	if err := s.ensureAnotherActiveAdmin(ctx, id); err != nil {
		return err
	}
	return s.store.DeleteLocalUser(ctx, id)
}

func (s *localUserService) ensureAnotherActiveAdmin(ctx context.Context, targetID string) error {
	users, err := s.store.ListLocalUsers(ctx)
	if err != nil {
		return err
	}
	targetIsActiveAdmin := false
	otherActiveAdmins := 0
	for _, u := range users {
		if u.ID == targetID {
			if u.Enabled && u.Role == sso.RoleAdmin {
				targetIsActiveAdmin = true
			}
			continue
		}
		if u.Enabled && u.Role == sso.RoleAdmin {
			otherActiveAdmins++
		}
	}
	if targetIsActiveAdmin && otherActiveAdmins == 0 {
		return errLastLocalAdmin
	}
	return nil
}

func (s *localUserService) ListUsers(ctx context.Context) ([]sqlite.LocalUser, error) {
	if s == nil || s.store == nil {
		return nil, nil
	}
	return s.store.ListLocalUsers(ctx)
}

func (s *localUserService) GetAuthSettings(ctx context.Context) (sqlite.AuthSettings, error) {
	if s == nil || s.store == nil {
		return sqlite.AuthSettings{}, nil
	}
	return s.store.GetAuthSettings(ctx)
}

func (s *localUserService) SaveAuthSettings(ctx context.Context, settings sqlite.AuthSettings) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("local users")
	}
	return s.store.SaveAuthSettings(ctx, settings)
}

func (s *localUserService) TouchLastLogin(ctx context.Context, userID string) error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.TouchLocalUserLastLogin(ctx, userID, s.now().UTC())
}

func (s *localUserService) BeginMFAEnrollment(ctx context.Context, userID string) (MFAEnrollmentSetup, error) {
	if s == nil || s.store == nil {
		return MFAEnrollmentSetup{}, errServiceUnavailable("local users")
	}
	rec, err := s.store.GetLocalUserByID(ctx, userID)
	if err != nil {
		return MFAEnrollmentSetup{}, err
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return MFAEnrollmentSetup{}, err
	}
	if err := s.store.SetLocalUserPendingMFASecret(ctx, rec.ID, secret); err != nil {
		return MFAEnrollmentSetup{}, err
	}
	return s.buildSetup(rec, secret)
}

func (s *localUserService) GetOrCreateMFAEnrollment(ctx context.Context, userID string) (MFAEnrollmentSetup, error) {
	if s == nil || s.store == nil {
		return MFAEnrollmentSetup{}, errServiceUnavailable("local users")
	}
	rec, err := s.store.GetLocalUserByID(ctx, userID)
	if err != nil {
		return MFAEnrollmentSetup{}, err
	}
	secret := strings.TrimSpace(rec.MFAPendingSecret)
	if secret == "" {
		secret, err = totp.GenerateSecret()
		if err != nil {
			return MFAEnrollmentSetup{}, err
		}
		if err := s.store.SetLocalUserPendingMFASecret(ctx, rec.ID, secret); err != nil {
			return MFAEnrollmentSetup{}, err
		}
	}
	return s.buildSetup(rec, secret)
}

func (s *localUserService) buildSetup(rec sqlite.LocalUserRecord, secret string) (MFAEnrollmentSetup, error) {
	account := rec.Username
	if strings.TrimSpace(rec.Email) != "" {
		account = strings.TrimSpace(rec.Email)
	}
	uri := totp.BuildOTPAuthURI(s.issuer, account, secret)
	qrDataURI, err := totp.GenerateQRDataURI(uri)
	if err != nil {
		return MFAEnrollmentSetup{}, err
	}
	return MFAEnrollmentSetup{
		UserID:          rec.ID,
		Username:        rec.Username,
		Issuer:          s.issuer,
		Secret:          secret,
		SecretFormatted: totp.FormatSecretForDisplay(secret),
		OTPAuthURI:      uri,
		QRDataURI:       qrDataURI,
	}, nil
}

func (s *localUserService) ConfirmMFAEnrollment(ctx context.Context, userID, code string) ([]string, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("local users")
	}
	rec, err := s.store.GetLocalUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(rec.MFAPendingSecret) == "" {
		return nil, fmt.Errorf("MFA enrollment has not been started for this user")
	}
	matchedStep, ok := totp.VerifyCode(rec.MFAPendingSecret, code, s.now().UTC(), 0)
	if !ok {
		return nil, errInvalidMFACode
	}
	plainCodes, hashes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.ActivateLocalUserMFA(ctx, rec.ID, rec.MFAPendingSecret, hashes, matchedStep); err != nil {
		return nil, err
	}
	return plainCodes, nil
}

func (s *localUserService) VerifyMFA(ctx context.Context, userID, code string) (usedRecovery bool, remaining int, err error) {
	if s == nil || s.store == nil {
		return false, 0, errServiceUnavailable("local users")
	}
	rec, err := s.store.GetLocalUserByID(ctx, userID)
	if err != nil {
		return false, 0, err
	}
	if !rec.MFAEnabled || strings.TrimSpace(rec.MFASecret) == "" {
		return false, 0, fmt.Errorf("MFA is not enabled for this user")
	}

	if matchedStep, ok := totp.VerifyCode(rec.MFASecret, code, s.now().UTC(), rec.MFALastStep); ok {
		if err := s.store.UpdateLocalUserMFAUsage(ctx, rec.ID, matchedStep, rec.MFARecoveryHashes); err != nil {
			return false, len(rec.MFARecoveryHashes), err
		}
		return false, len(rec.MFARecoveryHashes), nil
	}

	if rem, ok := totp.VerifyAndConsumeRecoveryCode(code, rec.MFARecoveryHashes); ok {
		if err := s.store.UpdateLocalUserMFAUsage(ctx, rec.ID, rec.MFALastStep, rem); err != nil {
			return true, len(rem), err
		}
		return true, len(rem), nil
	}

	return false, len(rec.MFARecoveryHashes), errInvalidMFACode
}

func (s *localUserService) DisableMFA(ctx context.Context, userID string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("local users")
	}
	return s.store.DisableLocalUserMFA(ctx, userID)
}
