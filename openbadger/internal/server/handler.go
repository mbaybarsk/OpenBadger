package server

import (
	"context"
	"encoding/json"
	"expvar"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type HandlerOptions struct {
	JobService               *jobService
	ObservationService       *observationService
	AssetService             *assetService
	AlertService             *alertService
	SiteService              *siteService
	TargetRangeService       *targetRangeService
	CredentialProfileService *credentialProfileService
	ScanProfileService       *scanProfileService
	ScheduleService          *scheduleService
	AdminAuthService         *adminAuthService
	LocalUserService         *localUserService
	SSOService               *ssoService
	APITokenService          *apiTokenService
	TopologyService          *topologyService
	BackupService            *backupService
	MetricsStore             metricsStore
	ReadinessCheck           func(context.Context) error
	PublicURL                string
	TrustProxyHeaders        bool
	EnableDebugEndpoints     bool
	MetricsPublic            bool
}

type errorResponse struct {
	Error string `json:"error"`
}

func NewHandler() http.Handler {
	return newHandler(HandlerOptions{})
}

func newHandler(options HandlerOptions) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthHandler)
	mux.HandleFunc("/readyz", readyHandler(options.ReadinessCheck))

	authAPI := func(scope string, h http.Handler) http.Handler {
		return requireAPIAuth(options.AdminAuthService, options.APITokenService, scope, h)
	}

	mux.Handle("/api/v1/assets.csv", authAPI(apiScopeRead, assetsCSVHandler(options.AssetService)))
	mux.Handle("/api/v1/assets/", authAPI(apiScopeRead, assetDetailHandler(options.AssetService)))
	mux.Handle("/api/v1/assets", authAPI(apiScopeRead, assetsHandler(options.AssetService)))
	mux.Handle("/api/v1/events", authAPI(apiScopeRead, eventsAPIHandler(options.AlertService)))
	mux.Handle("/api/v1/reports/compliance", authAPI(apiScopeRead, complianceReportAPIHandler(options.AssetService, options.AlertService)))
	mux.Handle("/api/v1/ipam", authAPI(apiScopeRead, ipamAPIHandler(options.AssetService, options.TargetRangeService)))
	mux.Handle("/api/v1/topology", authAPI(apiScopeRead, topologyAPIHandler(options.TopologyService)))
	mux.Handle("/api/v1/exports/ansible", authAPI(apiScopeRead, ansibleInventoryHandler(options.AssetService)))
	mux.Handle("/api/v1/exports/netbox.csv", authAPI(apiScopeRead, netboxCSVHandler(options.AssetService)))
	mux.Handle("/mcp", authAPI(apiScopeRead, mcpHTTPHandler(options)))
	mux.Handle("/api/v1/admin/backup", authAPI(apiScopeAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if options.BackupService == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "backup service unavailable")
			return
		}
		options.BackupService.WriteBackupResponse(w, r)
	})))

	if options.MetricsPublic {
		mux.Handle("/metrics", metricsHandler(options.MetricsStore))
	} else {
		mux.Handle("/metrics", authAPI(apiScopeMetrics, metricsHandler(options.MetricsStore)))
	}

	if options.EnableDebugEndpoints {
		mux.Handle("/debug/jobs", authAPI(apiScopeAdmin, debugJobsHandler(options.JobService)))
		mux.Handle("/debug/observations", authAPI(apiScopeAdmin, debugObservationsHandler(options.ObservationService)))
		mux.Handle("/debug/sites", authAPI(apiScopeAdmin, debugSitesHandler(options.SiteService)))
		mux.Handle("/debug/target-ranges", authAPI(apiScopeAdmin, debugTargetRangesHandler(options.TargetRangeService)))
		mux.Handle("/debug/credential-profiles", authAPI(apiScopeAdmin, debugCredentialProfilesHandler(options.CredentialProfileService)))
		mux.Handle("/debug/scan-profiles", authAPI(apiScopeAdmin, debugScanProfilesHandler(options.ScanProfileService)))
		mux.Handle("/debug/schedules", authAPI(apiScopeAdmin, debugSchedulesHandler(options.ScheduleService)))
		mux.Handle("/debug/vars", authAPI(apiScopeAdmin, expvar.Handler()))
	}

	webUI := newWebUI(options)
	mux.Handle("/static/", webUI.staticHandler())
	mux.Handle("/login", webUI.loginHandler())
	mux.HandleFunc("/login/mfa", webUI.loginMFAHandler)
	mux.HandleFunc("/auth/sso/", webUI.ssoAuthHandler)
	mux.Handle("/logout", webUI.requireAuth(http.HandlerFunc(webUI.logoutHandler)))
	mux.Handle("/discover", webUI.requireAdmin(http.HandlerFunc(webUI.discoverHandler)))
	mux.Handle("/jobs/", webUI.requireAuth(http.HandlerFunc(webUI.jobDetailPageHandler)))
	mux.Handle("/jobs", webUI.requireAuth(http.HandlerFunc(webUI.jobsPageHandler)))
	mux.Handle("/schedules/create", webUI.requireAdmin(http.HandlerFunc(webUI.createScheduleHandler)))
	mux.Handle("/schedules/toggle", webUI.requireAdmin(http.HandlerFunc(webUI.toggleScheduleHandler)))
	mux.Handle("/schedules/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteScheduleHandler)))
	mux.Handle("/schedules", webUI.requireAuth(http.HandlerFunc(webUI.schedulesPageHandler)))
	mux.Handle("/settings/sites/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteSiteHandler)))
	mux.Handle("/settings/sites", webUI.requireAdmin(http.HandlerFunc(webUI.createSiteHandler)))
	mux.Handle("/settings/target-ranges/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteTargetRangeHandler)))
	mux.Handle("/settings/target-ranges", webUI.requireAdmin(http.HandlerFunc(webUI.createTargetRangeHandler)))
	mux.Handle("/settings/credentials/test", webUI.requireAdmin(http.HandlerFunc(webUI.testCredentialProfileHandler)))
	mux.Handle("/settings/credentials/toggle-auto", webUI.requireAdmin(http.HandlerFunc(webUI.toggleCredentialAutoHandler)))
	mux.Handle("/settings/credentials/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteCredentialProfileHandler)))
	mux.Handle("/settings/credentials", webUI.requireAdmin(http.HandlerFunc(webUI.createCredentialProfileHandler)))
	mux.Handle("/settings/scan-profiles/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteScanProfileHandler)))
	mux.Handle("/settings/scan-profiles", webUI.requireAdmin(http.HandlerFunc(webUI.createScanProfileHandler)))
	mux.Handle("/settings/notifications/test", webUI.requireAdmin(http.HandlerFunc(webUI.testNotificationChannelHandler)))
	mux.Handle("/settings/notifications/toggle", webUI.requireAdmin(http.HandlerFunc(webUI.toggleNotificationChannelHandler)))
	mux.Handle("/settings/notifications/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteNotificationChannelHandler)))
	mux.Handle("/settings/notifications", webUI.requireAdmin(http.HandlerFunc(webUI.createNotificationChannelHandler)))
	mux.Handle("/settings/auth/policy", webUI.requireAdmin(http.HandlerFunc(webUI.updateAuthPolicyHandler)))
	mux.Handle("/settings/local-users/mfa/start", webUI.requireAdmin(http.HandlerFunc(webUI.startLocalUserMFAHandler)))
	mux.Handle("/settings/local-users/mfa/confirm", webUI.requireAdmin(http.HandlerFunc(webUI.confirmLocalUserMFAHandler)))
	mux.Handle("/settings/local-users/mfa/disable", webUI.requireAdmin(http.HandlerFunc(webUI.disableLocalUserMFAHandler)))
	mux.Handle("/settings/local-users/password", webUI.requireAdmin(http.HandlerFunc(webUI.changeLocalUserPasswordHandler)))
	mux.Handle("/settings/local-users/toggle", webUI.requireAdmin(http.HandlerFunc(webUI.toggleLocalUserHandler)))
	mux.Handle("/settings/local-users/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteLocalUserHandler)))
	mux.Handle("/settings/local-users", webUI.requireAdmin(http.HandlerFunc(webUI.createLocalUserHandler)))
	mux.Handle("/settings/sso/test", webUI.requireAdmin(http.HandlerFunc(webUI.testSSOProviderHandler)))
	mux.Handle("/settings/sso/toggle", webUI.requireAdmin(http.HandlerFunc(webUI.toggleSSOProviderHandler)))
	mux.Handle("/settings/sso/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteSSOProviderHandler)))
	mux.Handle("/settings/sso", webUI.requireAdmin(http.HandlerFunc(webUI.createSSOProviderHandler)))
	mux.Handle("/settings/api-tokens/revoke", webUI.requireAdmin(http.HandlerFunc(webUI.revokeAPITokenHandler)))
	mux.Handle("/settings/api-tokens/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteAPITokenHandler)))
	mux.Handle("/settings/api-tokens", webUI.requireAdmin(http.HandlerFunc(webUI.createAPITokenHandler)))
	mux.Handle("/settings/backup/download", webUI.requireAdmin(http.HandlerFunc(webUI.downloadBackupHandler)))
	mux.Handle("/settings", webUI.requireAdmin(http.HandlerFunc(webUI.settingsPageHandler)))
	mux.Handle("/ipam", webUI.requireAuth(http.HandlerFunc(webUI.ipamPageHandler)))
	mux.Handle("/topology", webUI.requireAuth(http.HandlerFunc(webUI.topologyPageHandler)))
	mux.Handle("/events/acknowledge-all", webUI.requireAdmin(http.HandlerFunc(webUI.acknowledgeAllEventsHandler)))
	mux.Handle("/events/acknowledge", webUI.requireAdmin(http.HandlerFunc(webUI.acknowledgeEventHandler)))
	mux.Handle("/events", webUI.requireAuth(http.HandlerFunc(webUI.eventsPageHandler)))
	mux.Handle("/reports/snapshot.csv", webUI.requireAuth(http.HandlerFunc(webUI.complianceSnapshotCSVHandler)))
	mux.Handle("/reports", webUI.requireAuth(http.HandlerFunc(webUI.reportsPageHandler)))
	mux.Handle("/api/v1/oui/lookup", authAPI(apiScopeRead, http.HandlerFunc(webUI.ouiLookupHandler)))
	mux.Handle("/api/v1/ui/status", authAPI(apiScopeRead, http.HandlerFunc(webUI.uiStatusHandler)))
	mux.Handle("/assets/tags/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteTagGloballyHandler)))
	mux.Handle("/assets/tags", webUI.requireAdmin(http.HandlerFunc(webUI.updateAssetTagHandler)))
	mux.Handle("/assets/bulk", webUI.requireAdmin(http.HandlerFunc(webUI.bulkAssetsHandler)))
	mux.Handle("/assets/merge", webUI.requireAdmin(http.HandlerFunc(webUI.mergeAssetsHandler)))
	mux.Handle("/assets/metadata", webUI.requireAdmin(http.HandlerFunc(webUI.updateAssetMetadataHandler)))
	mux.Handle("/assets/archive", webUI.requireAdmin(http.HandlerFunc(webUI.archiveAssetHandler)))
	mux.Handle("/assets/unarchive", webUI.requireAdmin(http.HandlerFunc(webUI.unarchiveAssetHandler)))
	mux.Handle("/assets/delete", webUI.requireAdmin(http.HandlerFunc(webUI.deleteAssetHandler)))
	mux.Handle("/assets/", webUI.requireAuth(http.HandlerFunc(webUI.assetDetailPageHandler)))
	mux.Handle("/assets", webUI.requireAuth(http.HandlerFunc(webUI.assetsPageHandler)))
	mux.Handle("/", webUI.requireAuth(http.HandlerFunc(webUI.dashboardHandler)))

	handler := withCrossOriginProtection(mux, options.PublicURL)
	return withSecurityHeaders(handler, options.TrustProxyHeaders)
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	writeJSONStatus(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

func readyHandler(check func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if check != nil {
			if err := check(r.Context()); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"status": "not_ready",
					"error":  "database check failed",
				})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	}
}

func writeJSONStatus(w http.ResponseWriter, r *http.Request, statusCode int, payload map[string]string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, statusCode, payload)
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, statusCode int, message string) {
	writeJSON(w, statusCode, errorResponse{Error: message})
}

func decodeJSON(r *http.Request, target any) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("request body is required")
	}

	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(target); err != nil {
		return err
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing data")
	}

	return nil
}

func isValidationError(err error) bool {
	if err == nil {
		return false
	}

	message := strings.ToLower(err.Error())
	return strings.Contains(message, "is required") ||
		strings.Contains(message, "is invalid") ||
		strings.Contains(message, "must be") ||
		strings.Contains(message, "invalid ")
}
