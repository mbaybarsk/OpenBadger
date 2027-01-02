package server

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

const (
	pageLoginMFA           = "login_mfa"
	mfaChallengeCookieName = "openbadger_mfa_challenge"
	mfaChallengeTTL        = 5 * time.Minute
)

type mfaChallengeState struct {
	UserID      string `json:"uid"`
	Username    string `json:"u"`
	DisplayName string `json:"d,omitempty"`
	Email       string `json:"e,omitempty"`
	Role        string `json:"r"`
	Next        string `json:"next"`
	Mode        string `json:"mode"` // "verify" or "enroll"
	Exp         int64  `json:"exp"`
}

type mfaSetupView struct {
	UserID          string
	Username        string
	Issuer          string
	SecretFormatted string
	QRDataURI       template.URL
}

type loginMFAPageData struct {
	basePageData
	Mode          string // "verify", "enroll", "recovery"
	Username      string
	Next          string
	Error         string
	Setup         *mfaSetupView
	RecoveryCodes []string
}

func (w *webUI) safeListLocalUsers(ctx context.Context) []sqlite.LocalUser {
	if w == nil || w.localUsers == nil {
		return nil
	}
	items, err := w.localUsers.ListUsers(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) effectiveAuthSettings(ctx context.Context) (localLoginEnabled bool, requireLocalMFA bool) {
	localLoginEnabled = true
	if w != nil && w.sso != nil && w.sso.disableLocalLogin {
		localLoginEnabled = false
	}
	if w != nil && w.localUsers != nil {
		if s, err := w.localUsers.GetAuthSettings(ctx); err == nil {
			if s.LocalLoginEnabled != nil {
				localLoginEnabled = *s.LocalLoginEnabled
			}
			requireLocalMFA = s.RequireLocalMFA
		}
	}
	return localLoginEnabled, requireLocalMFA
}

func (w *webUI) localLoginAllowed(ctx context.Context) bool {
	localLoginEnabled, _ := w.effectiveAuthSettings(ctx)
	if localLoginEnabled {
		return true
	}
	enabledSSO := w.safeListEnabledSSOProviders(ctx)
	// Break-glass safety: never lock administrators out if no SSO provider is active.
	return len(enabledSSO) == 0
}

func (w *webUI) writeMFAChallengeCookie(rw http.ResponseWriter, r *http.Request, state mfaChallengeState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(w.auth.sign("mfa." + payload))
	http.SetCookie(rw, &http.Cookie{
		Name:     mfaChallengeCookieName,
		Value:    payload + "." + sig,
		Path:     "/login",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, w.auth != nil && w.auth.trustProxyHeaders),
		MaxAge:   int(mfaChallengeTTL.Seconds()),
		Expires:  time.Unix(state.Exp, 0).UTC(),
	})
	return nil
}

func (w *webUI) readMFAChallengeCookie(r *http.Request) (mfaChallengeState, error) {
	cookie, err := r.Cookie(mfaChallengeCookieName)
	if err != nil {
		return mfaChallengeState{}, err
	}
	parts := strings.Split(strings.TrimSpace(cookie.Value), ".")
	if len(parts) != 2 {
		return mfaChallengeState{}, fmt.Errorf("invalid mfa cookie")
	}
	expected := w.auth.sign("mfa." + parts[0])
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(provided, expected) {
		return mfaChallengeState{}, fmt.Errorf("invalid mfa cookie signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return mfaChallengeState{}, err
	}
	var state mfaChallengeState
	if err := json.Unmarshal(raw, &state); err != nil {
		return mfaChallengeState{}, err
	}
	if time.Unix(state.Exp, 0).UTC().Before(time.Now().UTC()) {
		return mfaChallengeState{}, fmt.Errorf("mfa challenge expired")
	}
	return state, nil
}

func (w *webUI) clearMFAChallengeCookie(rw http.ResponseWriter, r *http.Request) {
	http.SetCookie(rw, &http.Cookie{
		Name:     mfaChallengeCookieName,
		Value:    "",
		Path:     "/login",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecureWithProxy(r, w.auth != nil && w.auth.trustProxyHeaders),
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
	})
}

func (w *webUI) loginMFAHandler(rw http.ResponseWriter, r *http.Request) {
	if w == nil || w.auth == nil || !w.auth.enabled() || w.localUsers == nil {
		http.Redirect(rw, r, "/login", http.StatusSeeOther)
		return
	}

	challenge, err := w.readMFAChallengeCookie(r)
	if err != nil {
		w.clearMFAChallengeCookie(rw, r)
		redirectLoginError(rw, r, "Verification session expired. Please sign in again.")
		return
	}

	buildSetupView := func() *mfaSetupView {
		setup, err := w.localUsers.GetOrCreateMFAEnrollment(r.Context(), challenge.UserID)
		if err != nil {
			return nil
		}
		return &mfaSetupView{
			UserID:          setup.UserID,
			Username:        setup.Username,
			Issuer:          setup.Issuer,
			SecretFormatted: setup.SecretFormatted,
			QRDataURI:       template.URL(setup.QRDataURI),
		}
	}

	switch r.Method {
	case http.MethodGet:
		data := loginMFAPageData{
			basePageData: basePageData{Title: "Two-Factor Verification", CurrentPath: "/login/mfa"},
			Mode:         challenge.Mode,
			Username:     challenge.Username,
			Next:         sanitizeNextPath(challenge.Next, "/"),
		}
		if challenge.Mode == "enroll" {
			data.Setup = buildSetupView()
			if data.Setup == nil {
				redirectLoginError(rw, r, "Could not prepare authenticator setup.")
				return
			}
		}
		w.render(rw, pageLoginMFA, data)

	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(rw, "invalid form", http.StatusBadRequest)
			return
		}
		code := strings.TrimSpace(r.FormValue("code"))
		next := sanitizeNextPath(challenge.Next, "/")
		mfaIPKey := w.authLimiter.clientKey(r, "mfa")
		mfaUserKey := "mfa-user:" + strings.ToLower(strings.TrimSpace(challenge.UserID))
		if ok, retryAfter := w.authLimiter.Allow(mfaIPKey); !ok {
			rw.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
			rw.WriteHeader(http.StatusTooManyRequests)
			w.render(rw, pageLoginMFA, loginMFAPageData{
				basePageData: basePageData{Title: "Two-Factor Verification", CurrentPath: "/login/mfa"},
				Mode:         challenge.Mode,
				Username:     challenge.Username,
				Next:         next,
				Error:        "Too many failed verification attempts. Please wait a few minutes and try again.",
				Setup:        func() *mfaSetupView { if challenge.Mode == "enroll" { return buildSetupView() }; return nil }(),
			})
			return
		}
		if ok, retryAfter := w.authLimiter.Allow(mfaUserKey); !ok {
			rw.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
			rw.WriteHeader(http.StatusTooManyRequests)
			w.render(rw, pageLoginMFA, loginMFAPageData{
				basePageData: basePageData{Title: "Two-Factor Verification", CurrentPath: "/login/mfa"},
				Mode:         challenge.Mode,
				Username:     challenge.Username,
				Next:         next,
				Error:        "Too many failed verification attempts. Please wait a few minutes and try again.",
				Setup:        func() *mfaSetupView { if challenge.Mode == "enroll" { return buildSetupView() }; return nil }(),
			})
			return
		}

		if challenge.Mode == "enroll" {
			recoveryCodes, err := w.localUsers.ConfirmMFAEnrollment(r.Context(), challenge.UserID, code)
			if err != nil {
				w.authLimiter.RecordFailure(mfaIPKey)
				w.authLimiter.RecordFailure(mfaUserKey)
				rw.WriteHeader(http.StatusUnauthorized)
				w.render(rw, pageLoginMFA, loginMFAPageData{
					basePageData: basePageData{Title: "Set Up Authenticator", CurrentPath: "/login/mfa"},
					Mode:         "enroll",
					Username:     challenge.Username,
					Next:         next,
					Error:        "Invalid 6-digit code. Check your authenticator app time and try again.",
					Setup:        buildSetupView(),
				})
				return
			}
			w.authLimiter.Reset(mfaIPKey)
			w.authLimiter.Reset(mfaUserKey)
			w.clearMFAChallengeCookie(rw, r)
			_ = w.localUsers.TouchLastLogin(r.Context(), challenge.UserID)
			if err := w.auth.BeginIdentitySession(rw, r, SessionIdentity{
				Username:    challenge.Username,
				DisplayName: challenge.DisplayName,
				Email:       challenge.Email,
				Provider:    "local",
				Role:        challenge.Role,
			}); err != nil {
				redirectLoginError(rw, r, "Could not create session.")
				return
			}
			w.render(rw, pageLoginMFA, loginMFAPageData{
				basePageData:  basePageData{Title: "Save Recovery Codes", CurrentPath: "/login/mfa"},
				Mode:          "recovery",
				Username:      challenge.Username,
				Next:          next,
				RecoveryCodes: recoveryCodes,
			})
			return
		}

		// Standard MFA verification mode
		if _, _, err := w.localUsers.VerifyMFA(r.Context(), challenge.UserID, code); err != nil {
			w.authLimiter.RecordFailure(mfaIPKey)
			w.authLimiter.RecordFailure(mfaUserKey)
			rw.WriteHeader(http.StatusUnauthorized)
			w.render(rw, pageLoginMFA, loginMFAPageData{
				basePageData: basePageData{Title: "Two-Factor Verification", CurrentPath: "/login/mfa"},
				Mode:         "verify",
				Username:     challenge.Username,
				Next:         next,
				Error:        "Invalid authenticator or recovery code. Please try again.",
			})
			return
		}

		w.authLimiter.Reset(mfaIPKey)
		w.authLimiter.Reset(mfaUserKey)

		w.clearMFAChallengeCookie(rw, r)
		_ = w.localUsers.TouchLastLogin(r.Context(), challenge.UserID)
		if err := w.auth.BeginIdentitySession(rw, r, SessionIdentity{
			Username:    challenge.Username,
			DisplayName: challenge.DisplayName,
			Email:       challenge.Email,
			Provider:    "local",
			Role:        challenge.Role,
		}); err != nil {
			redirectLoginError(rw, r, "Could not create session.")
			return
		}
		http.Redirect(rw, r, next, http.StatusSeeOther)

	default:
		rw.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (w *webUI) updateAuthPolicyHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	localEnabled := r.FormValue("local_login_enabled") == "1" || r.FormValue("local_login_enabled") == "on"
	requireMFA := r.FormValue("require_local_mfa") == "1" || r.FormValue("require_local_mfa") == "on"

	if !localEnabled && len(w.safeListEnabledSSOProviders(r.Context())) == 0 {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Cannot disable local accounts until at least one SSO provider is enabled (break-glass protection).")
		return
	}

	if err := w.localUsers.SaveAuthSettings(r.Context(), sqlite.AuthSettings{
		LocalLoginEnabled: &localEnabled,
		RequireLocalMFA:   requireMFA,
	}); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not update authentication policy: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", "Authentication policy updated.", "")
}

func (w *webUI) createLocalUserHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	user, err := w.localUsers.CreateUser(
		r.Context(),
		r.FormValue("username"),
		r.FormValue("display_name"),
		r.FormValue("email"),
		r.FormValue("password"),
		r.FormValue("role"),
		true,
	)
	if err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not create local account: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", fmt.Sprintf("Local account %q created.", user.Username), "")
}

func (w *webUI) changeLocalUserPasswordHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	if err := w.localUsers.ChangePassword(r.Context(), strings.TrimSpace(r.FormValue("id")), r.FormValue("password")); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not update password: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", "Local account password updated.", "")
}

func (w *webUI) toggleLocalUserHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	enabled := r.FormValue("enabled") == "1" || r.FormValue("enabled") == "true"
	if err := w.localUsers.SetEnabled(r.Context(), strings.TrimSpace(r.FormValue("id")), enabled); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not update account: %v", err))
		return
	}
	msg := "Local account disabled."
	if enabled {
		msg = "Local account enabled."
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", msg, "")
}

func (w *webUI) deleteLocalUserHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	if err := w.localUsers.DeleteUser(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not delete account: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", "Local account deleted.", "")
}

func (w *webUI) startLocalUserMFAHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		writeJSONError(rw, http.StatusServiceUnavailable, "local user service unavailable")
		return
	}
	var id string
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeJSONError(rw, http.StatusBadRequest, "invalid request payload")
			return
		}
		id = strings.TrimSpace(body.ID)
	} else {
		_ = r.ParseForm()
		id = strings.TrimSpace(r.FormValue("id"))
	}
	setup, err := w.localUsers.BeginMFAEnrollment(r.Context(), id)
	if err != nil {
		writeJSONError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "setup": setup})
}

func (w *webUI) confirmLocalUserMFAHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		writeJSONError(rw, http.StatusServiceUnavailable, "local user service unavailable")
		return
	}
	var id, code string
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		var body struct {
			ID   string `json:"id"`
			Code string `json:"code"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeJSONError(rw, http.StatusBadRequest, "invalid request payload")
			return
		}
		id = strings.TrimSpace(body.ID)
		code = strings.TrimSpace(body.Code)
	} else {
		_ = r.ParseForm()
		id = strings.TrimSpace(r.FormValue("id"))
		code = strings.TrimSpace(r.FormValue("code"))
	}
	codes, err := w.localUsers.ConfirmMFAEnrollment(r.Context(), id, code)
	if err != nil {
		writeJSONError(rw, http.StatusBadRequest, "Invalid 6-digit verification code. Please check your authenticator app and try again.")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "recovery_codes": codes})
}

func (w *webUI) disableLocalUserMFAHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.localUsers == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Local user service is unavailable.")
		return
	}
	_ = r.ParseForm()
	if err := w.localUsers.DisableMFA(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not disable MFA: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", "Authenticator MFA disabled for account.", "")
}
