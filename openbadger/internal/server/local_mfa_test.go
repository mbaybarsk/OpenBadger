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

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/auth/totp"
	"github.com/mbaybarsk/openbadger/internal/config"
)

func TestLocalUsersMFAFlowMandatoryEnrollAndAuthSettingsSection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Now().UTC().Truncate(30 * time.Second).Add(5 * time.Second)
	nowFn := func() time.Time { return now }

	repo := newTestSQLiteRepo(t)
	authSvc := newAdminAuthService("admin", "secret", "session-secret", time.Hour, nowFn)
	localUserSvc := newLocalUserService(repo, nowFn)
	if err := localUserSvc.EnsureBootstrapAdmin(ctx, "admin", "secret"); err != nil {
		t.Fatalf("EnsureBootstrapAdmin: %v", err)
	}
	ssoSvc := newSSOService(repo, config.SSOConfig{}, authSvc, "http://openbadger.local", false, sso.NewClient(nil, nowFn))

	h := newHandler(HandlerOptions{
		JobService:               newJobService(repo),
		ObservationService:       newObservationService(repo),
		AssetService:             newAssetService(repo),
		SiteService:              newSiteService(repo),
		TargetRangeService:       newTargetRangeService(repo),
		CredentialProfileService: newCredentialProfileService(repo),
		ScanProfileService:       newScanProfileService(repo),
		ScheduleService:          newScheduleService(repo),
		AdminAuthService:         authSvc,
		LocalUserService:         localUserSvc,
		SSOService:               ssoSvc,
		APITokenService:          newAPITokenService(repo),
		BackupService:            newBackupService(repo, ":memory:"),
	})

	// 1. Login as bootstrap admin
	adminCookies := loginTestAdmin(t, h)

	// 2. Settings dedicated tab renders Local Accounts & SSO section
	settingsReq := httptest.NewRequest(http.MethodGet, "/settings?tab=auth", nil)
	for _, c := range adminCookies {
		settingsReq.AddCookie(c)
	}
	settingsRec := httptest.NewRecorder()
	h.ServeHTTP(settingsRec, settingsReq)
	if settingsRec.Code != http.StatusOK {
		t.Fatalf("GET /settings?tab=auth = %d, want 200", settingsRec.Code)
	}
	body := settingsRec.Body.String()
	for _, want := range []string{"SSO &amp; Accounts", "Authentication Methods", "Local Accounts &amp; Authenticator MFA", "Single Sign-On (Entra ID &amp; OIDC / OAuth2)", "Setup MFA"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}

	// 3. Cannot disable local login when zero SSO providers are enabled
	policyReq := httptest.NewRequest(http.MethodPost, "/settings/auth/policy", strings.NewReader(url.Values{"require_local_mfa": {"1"}}.Encode()))
	policyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range adminCookies {
		policyReq.AddCookie(c)
	}
	policyRec := httptest.NewRecorder()
	h.ServeHTTP(policyRec, policyReq)
	if policyRec.Code != http.StatusSeeOther || !strings.Contains(policyRec.Header().Get("Location"), "error=") {
		t.Fatalf("expected error disabling local login with no SSO: %d %s", policyRec.Code, policyRec.Header().Get("Location"))
	}

	// 4. Create second local user and enroll MFA via start + confirm endpoints
	createUserReq := httptest.NewRequest(http.MethodPost, "/settings/local-users", strings.NewReader(url.Values{
		"username":     {"jdoe"},
		"display_name": {"Jane Doe"},
		"email":        {"jane@example.com"},
		"password":     {"strongpass123"},
		"role":         {"viewer"},
	}.Encode()))
	createUserReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range adminCookies {
		createUserReq.AddCookie(c)
	}
	createUserRec := httptest.NewRecorder()
	h.ServeHTTP(createUserRec, createUserReq)
	if createUserRec.Code != http.StatusSeeOther || !strings.Contains(createUserRec.Header().Get("Location"), "notice=") {
		t.Fatalf("POST /settings/local-users = %d loc=%s", createUserRec.Code, createUserRec.Header().Get("Location"))
	}

	jdoe, err := repo.GetLocalUserByUsername(ctx, "jdoe")
	if err != nil {
		t.Fatalf("GetLocalUserByUsername(jdoe): %v", err)
	}

	startReq := httptest.NewRequest(http.MethodPost, "/settings/local-users/mfa/start", strings.NewReader(`{"id":"`+jdoe.ID+`"}`))
	startReq.Header.Set("Content-Type", "application/json")
	for _, c := range adminCookies {
		startReq.AddCookie(c)
	}
	startRec := httptest.NewRecorder()
	h.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("POST mfa/start = %d body=%s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		OK    bool               `json:"ok"`
		Setup MFAEnrollmentSetup `json:"setup"`
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &startResp); err != nil || !startResp.OK || !strings.HasPrefix(startResp.Setup.QRDataURI, "data:image/png;base64,") {
		t.Fatalf("unexpected mfa/start response: %+v err=%v", startResp, err)
	}

	// Confirm enrollment with live TOTP code
	enrollCode, err := totp.GenerateCode(startResp.Setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	confirmReq := httptest.NewRequest(http.MethodPost, "/settings/local-users/mfa/confirm", strings.NewReader(`{"id":"`+jdoe.ID+`","code":"`+enrollCode+`"}`))
	confirmReq.Header.Set("Content-Type", "application/json")
	for _, c := range adminCookies {
		confirmReq.AddCookie(c)
	}
	confirmRec := httptest.NewRecorder()
	h.ServeHTTP(confirmRec, confirmReq)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("POST mfa/confirm = %d body=%s", confirmRec.Code, confirmRec.Body.String())
	}
	var confirmResp struct {
		OK            bool     `json:"ok"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(confirmRec.Body.Bytes(), &confirmResp); err != nil || !confirmResp.OK || len(confirmResp.RecoveryCodes) != 8 {
		t.Fatalf("unexpected mfa/confirm response: %+v err=%v", confirmResp, err)
	}

	// 5. Two-step login for jdoe: /login -> /login/mfa
	loginPost := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"username": {"jdoe"}, "password": {"strongpass123"}, "next": {"/assets"}}.Encode()))
	loginPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginPostRec := httptest.NewRecorder()
	h.ServeHTTP(loginPostRec, loginPost)
	if loginPostRec.Code != http.StatusSeeOther || loginPostRec.Header().Get("Location") != "/login/mfa" {
		t.Fatalf("POST /login (MFA user) = %d loc=%q, want 303 /login/mfa", loginPostRec.Code, loginPostRec.Header().Get("Location"))
	}
	mfaCookies := loginPostRec.Result().Cookies()

	// GET /login/mfa renders verification screen
	mfaGet := httptest.NewRequest(http.MethodGet, "/login/mfa", nil)
	for _, c := range mfaCookies {
		mfaGet.AddCookie(c)
	}
	mfaGetRec := httptest.NewRecorder()
	h.ServeHTTP(mfaGetRec, mfaGet)
	if mfaGetRec.Code != http.StatusOK || !strings.Contains(mfaGetRec.Body.String(), "Two-Factor Verification") {
		t.Fatalf("GET /login/mfa = %d", mfaGetRec.Code)
	}

	// Reject replayed enrollment step code
	replayPost := httptest.NewRequest(http.MethodPost, "/login/mfa", strings.NewReader(url.Values{"code": {enrollCode}}.Encode()))
	replayPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range mfaCookies {
		replayPost.AddCookie(c)
	}
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayPost)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed TOTP code to return 401, got %d", replayRec.Code)
	}

	// Advance clock by 30s and accept fresh TOTP code
	now = now.Add(30 * time.Second)
	freshCode, _ := totp.GenerateCode(startResp.Setup.Secret, now)
	okPost := httptest.NewRequest(http.MethodPost, "/login/mfa", strings.NewReader(url.Values{"code": {freshCode}}.Encode()))
	okPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range mfaCookies {
		okPost.AddCookie(c)
	}
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okPost)
	if okRec.Code != http.StatusSeeOther || okRec.Header().Get("Location") != "/assets" {
		t.Fatalf("POST /login/mfa (valid code) = %d loc=%q, want 303 /assets", okRec.Code, okRec.Header().Get("Location"))
	}

	// Also verify single-use recovery code works
	recPost := httptest.NewRequest(http.MethodPost, "/login/mfa", strings.NewReader(url.Values{"code": {confirmResp.RecoveryCodes[0]}}.Encode()))
	recPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range mfaCookies {
		recPost.AddCookie(c)
	}
	recRec := httptest.NewRecorder()
	h.ServeHTTP(recRec, recPost)
	if recRec.Code != http.StatusSeeOther {
		t.Fatalf("expected recovery code to succeed, got %d", recRec.Code)
	}
	updatedJDoe, _ := repo.GetLocalUserByID(ctx, jdoe.ID)
	if updatedJDoe.RecoveryCodesRemaining != 7 {
		t.Fatalf("expected 7 recovery codes left, got %d", updatedJDoe.RecoveryCodesRemaining)
	}

	// 6. Enable mandatory MFA policy -> admin (without MFA) gets redirected to guided enroll QR page
	mfaPolicyReq := httptest.NewRequest(http.MethodPost, "/settings/auth/policy", strings.NewReader(url.Values{
		"local_login_enabled": {"1"},
		"require_local_mfa":   {"1"},
	}.Encode()))
	mfaPolicyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range adminCookies {
		mfaPolicyReq.AddCookie(c)
	}
	mfaPolicyRec := httptest.NewRecorder()
	h.ServeHTTP(mfaPolicyRec, mfaPolicyReq)
	if mfaPolicyRec.Code != http.StatusSeeOther || !strings.Contains(mfaPolicyRec.Header().Get("Location"), "notice=") {
		t.Fatalf("save require MFA policy = %d %s", mfaPolicyRec.Code, mfaPolicyRec.Header().Get("Location"))
	}

	adminLogin := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"secret"}}.Encode()))
	adminLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	adminLoginRec := httptest.NewRecorder()
	h.ServeHTTP(adminLoginRec, adminLogin)
	if adminLoginRec.Code != http.StatusSeeOther || adminLoginRec.Header().Get("Location") != "/login/mfa" {
		t.Fatalf("admin login with required MFA = %d loc=%q", adminLoginRec.Code, adminLoginRec.Header().Get("Location"))
	}
	enrollGet := httptest.NewRequest(http.MethodGet, "/login/mfa", nil)
	for _, c := range adminLoginRec.Result().Cookies() {
		enrollGet.AddCookie(c)
	}
	enrollGetRec := httptest.NewRecorder()
	h.ServeHTTP(enrollGetRec, enrollGet)
	if enrollGetRec.Code != http.StatusOK || !strings.Contains(enrollGetRec.Body.String(), "data:image/png;base64,") {
		t.Fatalf("expected QR data URI on forced MFA enroll page (code=%d)", enrollGetRec.Code)
	}
}
