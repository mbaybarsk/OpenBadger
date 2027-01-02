package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/mbaybarsk/openbadger/internal/auth/sso"
)

func (w *webUI) requireAdmin(next http.Handler) http.Handler {
	if w == nil || w.auth == nil || !w.auth.enabled() {
		return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, "admin auth unavailable", http.StatusServiceUnavailable)
		})
	}
	return w.auth.RequireAdmin(next)
}

func (w *webUI) ssoAuthHandler(rw http.ResponseWriter, r *http.Request) {
	if w == nil || w.sso == nil {
		http.NotFound(rw, r)
		return
	}
	w.sso.HandleSSO(rw, r)
}

func (w *webUI) safeListSSOProviders(ctx context.Context) []sso.Provider {
	if w == nil || w.sso == nil {
		return nil
	}
	items, err := w.sso.ListProviders(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeListEnabledSSOProviders(ctx context.Context) []sso.Provider {
	if w == nil || w.sso == nil {
		return nil
	}
	items, err := w.sso.ListEnabledProviders(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) ssoLocalLoginAllowed(ctx context.Context) bool {
	if w == nil || w.sso == nil {
		return true
	}
	return w.sso.LocalLoginAllowed(ctx)
}

func (w *webUI) ssoDisableLocalLogin() bool {
	if w == nil || w.sso == nil {
		return false
	}
	return w.sso.disableLocalLogin
}

func (w *webUI) ssoBaseURL(r *http.Request) string {
	if w == nil || w.sso == nil {
		scheme := "http"
		if requestIsSecure(r) {
			scheme = "https"
		}
		host := "localhost:8080"
		if r != nil && strings.TrimSpace(r.Host) != "" {
			host = strings.TrimSpace(r.Host)
		}
		return scheme + "://" + host
	}
	return w.sso.BaseURL(r)
}

func (w *webUI) createSSOProviderHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sso == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "SSO service is unavailable.")
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "Invalid form submission.")
		return
	}

	enabled := true
	if r.FormValue("enabled_present") == "1" {
		enabled = r.FormValue("enabled") == "1" || r.FormValue("enabled") == "on"
	}

	req := sso.CreateProviderRequest{
		ProviderType:   strings.TrimSpace(r.FormValue("provider_type")),
		Name:           strings.TrimSpace(r.FormValue("name")),
		Slug:           strings.TrimSpace(r.FormValue("slug")),
		Enabled:        enabled,
		IssuerURL:      strings.TrimSpace(r.FormValue("issuer_url")),
		TenantID:       strings.TrimSpace(r.FormValue("tenant_id")),
		ClientID:       strings.TrimSpace(r.FormValue("client_id")),
		ClientSecret:   r.FormValue("client_secret"),
		Scopes:         parseCommaOrLineList(r.FormValue("scopes")),
		GroupsClaim:    strings.TrimSpace(r.FormValue("groups_claim")),
		AllowedDomains: parseCommaOrLineList(r.FormValue("allowed_domains")),
		AllowedEmails:  parseCommaOrLineList(r.FormValue("allowed_emails")),
		AllowedGroups:  parseCommaOrLineList(r.FormValue("allowed_groups")),
		AdminGroups:    parseCommaOrLineList(r.FormValue("admin_groups")),
		DefaultRole:    strings.TrimSpace(r.FormValue("default_role")),
	}

	created, err := w.sso.CreateProvider(r.Context(), req)
	if err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not save SSO provider: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", fmt.Sprintf("SSO provider %q saved. Callback URI: %s", created.Name, w.sso.CallbackURL(r, created.Slug)), "")
}

func (w *webUI) toggleSSOProviderHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sso == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "SSO service is unavailable.")
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	enabled := r.FormValue("enabled") == "1" || r.FormValue("enabled") == "true"
	if err := w.sso.SetEnabled(r.Context(), id, enabled); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not update SSO provider: %v", err))
		return
	}
	msg := "SSO provider disabled."
	if enabled {
		msg = "SSO provider enabled."
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", msg, "")
}

func (w *webUI) deleteSSOProviderHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sso == nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "SSO service is unavailable.")
		return
	}
	_ = r.ParseForm()
	if err := w.sso.DeleteProvider(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("Could not delete SSO provider: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", "SSO provider deleted.", "")
}

func (w *webUI) testSSOProviderHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sso == nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusServiceUnavailable, "SSO service unavailable.")
			return
		}
		redirectWithFlash(rw, r, "/settings?tab=auth", "", "SSO service unavailable.")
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

	result, err := w.sso.TestProvider(r.Context(), id)
	if err != nil {
		if wantsJSON(r) {
			writeJSON(rw, http.StatusOK, sso.DiscoveryTestResult{
				OK:           false,
				ProviderType: result.ProviderType,
				Issuer:       result.Issuer,
				Message:      err.Error(),
			})
			return
		}
		redirectWithFlash(rw, r, "/settings?tab=auth", "", fmt.Sprintf("SSO discovery test failed: %v", err))
		return
	}

	if wantsJSON(r) {
		writeJSON(rw, http.StatusOK, result)
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=auth", result.Message, "")
}
