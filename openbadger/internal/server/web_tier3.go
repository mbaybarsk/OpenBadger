package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/alerts"
	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

const (
	pageEvents  = "events"
	pageReports = "reports"
)

type eventsPageData struct {
	basePageData
	Events           []sqlite.AssetEvent
	UnackCount       int
	SelectedType     string
	SelectedSeverity string
}

type reportsPageData struct {
	basePageData
	Report        ComplianceReport
	Sites         []sqlite.Site
	SelectedSite  string
	StaleDays     int
	StaleOptions  []int
}

func (w *webUI) safeUnackEventCount(ctx context.Context) int {
	if w.alerts == nil {
		return 0
	}
	count, err := w.alerts.CountUnacknowledged(ctx)
	if err != nil {
		return 0
	}
	return count
}

func (w *webUI) safeListNotificationChannels(ctx context.Context) []alerts.Channel {
	if w.alerts == nil {
		return nil
	}
	items, err := w.alerts.ListChannels(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) deleteTagGloballyHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	tag := strings.TrimSpace(r.FormValue("tag"))
	if tag == "" {
		writeJSONError(rw, http.StatusBadRequest, "tag is required")
		return
	}

	count, err := w.assets.DeleteTagGlobally(r.Context(), tag)
	if err != nil {
		writeAssetError(rw, err)
		return
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":      true,
		"tag":     tag,
		"updated": count,
		"message": fmt.Sprintf("Deleted tag %q from %d asset(s).", tag, count),
	})
}

func (w *webUI) updateAssetTagHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	assetID := strings.TrimSpace(r.FormValue("asset_id"))
	tag := strings.TrimSpace(r.FormValue("tag"))
	mode := strings.TrimSpace(r.FormValue("mode"))
	if mode == "" {
		mode = "toggle"
	}

	if assetID == "" || tag == "" {
		writeJSONError(rw, http.StatusBadRequest, "asset_id and tag are required")
		return
	}

	updated, err := w.assets.UpdateTag(r.Context(), assetID, tag, mode)
	if err != nil {
		writeAssetError(rw, err)
		return
	}

	tags := updated.Tags
	if tags == nil {
		tags = []string{}
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":          true,
		"asset_id":    updated.ID,
		"tags":        tags,
		"criticality": updated.Criticality,
	})
}

func (w *webUI) updateAssetMetadataHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	assetID := strings.TrimSpace(r.FormValue("asset_id"))
	redirectTo := safeRedirectPath(r.FormValue("redirect"), "/assets/"+assetID)

	if assetID == "" || w.assets == nil {
		redirectWithFlash(rw, r, "/assets", "", "Asset ID is required.")
		return
	}

	tagsRaw := strings.Split(r.FormValue("tags"), ",")
	tags := make([]string, 0, len(tagsRaw))
	for _, t := range tagsRaw {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}

	updated, err := w.assets.UpdateMetadata(r.Context(), sqlite.UpdateAssetMetadataParams{
		AssetID:         assetID,
		LifecycleStatus: r.FormValue("lifecycle_status"),
		Criticality:     strings.TrimSpace(r.FormValue("criticality")),
		Owner:           r.FormValue("owner"),
		Department:      r.FormValue("department"),
		Location:        r.FormValue("location"),
		Tags:            tags,
		Notes:           r.FormValue("notes"),
	})
	if err != nil {
		redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Failed to save metadata: %v", err))
		return
	}

	msg := fmt.Sprintf("Saved governance metadata (%s).", strings.Title(updated.LifecycleStatus))
	if updated.Criticality == correlation.CriticalityCritical || updated.Criticality == correlation.CriticalityHigh {
		msg = fmt.Sprintf("Saved governance metadata (%s · %s priority).", strings.Title(updated.LifecycleStatus), strings.Title(updated.Criticality))
	}
	redirectWithFlash(rw, r, redirectTo, msg, "")
}

func wantsJSON(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("X-Requested-With"), "fetch") ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func (w *webUI) bulkAssetsHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	redirectTo := safeRedirectPath(r.FormValue("redirect"), "/assets")
	assetIDs := r.Form["asset_ids"]
	action := strings.TrimSpace(r.FormValue("action"))

	if len(assetIDs) == 0 {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusBadRequest, "Select at least one asset first.")
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", "Select at least one asset first.")
		return
	}

	if action == "merge" {
		if len(assetIDs) != 2 {
			redirectWithFlash(rw, r, redirectTo, "", "Select exactly 2 assets to merge.")
			return
		}
		merged, err := w.assets.Merge(r.Context(), assetIDs[0], assetIDs[1])
		if err != nil {
			redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Merge failed: %v", err))
			return
		}
		redirectWithFlash(rw, r, "/assets/"+merged.ID, "Merged duplicate assets successfully.", "")
		return
	}

	params := sqlite.BulkUpdateAssetsParams{AssetIDs: assetIDs}
	var label string
	switch action {
	case "approve":
		params.LifecycleStatus = correlation.LifecycleStatusAuthorized
		label = "approved"
	case "set_status":
		params.LifecycleStatus = r.FormValue("lifecycle_status")
		label = "updated status for"
	case "set_criticality":
		params.Criticality = r.FormValue("criticality")
		label = "updated criticality for"
	case "add_tag":
		tag := strings.TrimSpace(r.FormValue("tag"))
		if tag == "" {
			if wantsJSON(r) {
				writeJSONError(rw, http.StatusBadRequest, "Enter a tag to apply.")
				return
			}
			redirectWithFlash(rw, r, redirectTo, "", "Enter a tag to apply.")
			return
		}
		params.AddTag = tag
		label = fmt.Sprintf("tagged (%s)", tag)
	case "archive":
		params.Archive = true
		label = "archived"
	default:
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusBadRequest, "Unknown bulk action.")
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", "Unknown bulk action.")
		return
	}

	count, err := w.assets.BulkUpdate(r.Context(), params)
	if err != nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusInternalServerError, fmt.Sprintf("Bulk action failed: %v", err))
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Bulk action failed: %v", err))
		return
	}
	if wantsJSON(r) {
		writeJSON(rw, http.StatusOK, map[string]any{
			"ok":      true,
			"updated": count,
			"action":  action,
			"message": fmt.Sprintf("Successfully %s %d asset(s).", label, count),
		})
		return
	}
	redirectWithFlash(rw, r, redirectTo, fmt.Sprintf("Successfully %s %d asset(s).", label, count), "")
}

func (w *webUI) mergeAssetsHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	targetID := strings.TrimSpace(r.FormValue("target_asset_id"))
	sourceID := strings.TrimSpace(r.FormValue("source_asset_id"))

	merged, err := w.assets.Merge(r.Context(), targetID, sourceID)
	if err != nil {
		redirectWithFlash(rw, r, "/assets/"+targetID, "", fmt.Sprintf("Merge failed: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/assets/"+merged.ID, "Merged duplicate asset into this record.", "")
}

func (w *webUI) archiveAssetHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	assetID := strings.TrimSpace(r.FormValue("asset_id"))
	redirectTo := safeRedirectPath(r.FormValue("redirect"), "/assets")
	if err := w.assets.Archive(r.Context(), assetID); err != nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusInternalServerError, fmt.Sprintf("Failed to archive asset: %v", err))
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Failed to archive asset: %v", err))
		return
	}
	if wantsJSON(r) {
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "Asset archived and marked as Retired."})
		return
	}
	redirectWithFlash(rw, r, redirectTo, "Asset archived and marked as Retired.", "")
}

func (w *webUI) unarchiveAssetHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	assetID := strings.TrimSpace(r.FormValue("asset_id"))
	redirectTo := safeRedirectPath(r.FormValue("redirect"), "/assets/"+assetID)
	if err := w.assets.Unarchive(r.Context(), assetID); err != nil {
		redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Failed to restore asset: %v", err))
		return
	}
	redirectWithFlash(rw, r, redirectTo, "Asset restored from archive.", "")
}

func (w *webUI) deleteAssetHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	assetID := strings.TrimSpace(r.FormValue("asset_id"))
	if err := w.assets.Delete(r.Context(), assetID); err != nil {
		redirectWithFlash(rw, r, "/assets", "", fmt.Sprintf("Failed to delete asset: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/assets", "Asset permanently deleted.", "")
}

func (w *webUI) eventsPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	selectedType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	selectedSeverity := strings.TrimSpace(r.URL.Query().Get("severity"))

	var events []sqlite.AssetEvent
	if w.alerts != nil {
		var err error
		events, err = w.alerts.ListEvents(r.Context(), sqlite.ListAssetEventsParams{
			EventType: selectedType,
			Severity:  selectedSeverity,
			Limit:     200,
		})
		if err != nil {
			writePageError(rw, err)
			return
		}
	}

	w.render(rw, pageEvents, eventsPageData{
		basePageData:     w.baseData(r, "Alerts & Change Events", "/events", w.safeActiveJobCount(r.Context())),
		Events:           events,
		UnackCount:       w.safeUnackEventCount(r.Context()),
		SelectedType:     selectedType,
		SelectedSeverity: selectedSeverity,
	})
}

func (w *webUI) acknowledgeEventHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	redirectTo := safeRedirectPath(r.FormValue("redirect"), "/events")
	if w.alerts == nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusServiceUnavailable, "Alert service unavailable.")
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", "Alert service unavailable.")
		return
	}
	if err := w.alerts.AcknowledgeEvent(r.Context(), r.FormValue("event_id")); err != nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusInternalServerError, fmt.Sprintf("Could not acknowledge event: %v", err))
			return
		}
		redirectWithFlash(rw, r, redirectTo, "", fmt.Sprintf("Could not acknowledge event: %v", err))
		return
	}
	if wantsJSON(r) {
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "Event acknowledged."})
		return
	}
	redirectWithFlash(rw, r, redirectTo, "Event acknowledged.", "")
}

func (w *webUI) acknowledgeAllEventsHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.alerts == nil {
		redirectWithFlash(rw, r, "/events", "", "Alert service unavailable.")
		return
	}
	if err := w.alerts.AcknowledgeAllEvents(r.Context()); err != nil {
		redirectWithFlash(rw, r, "/events", "", fmt.Sprintf("Could not acknowledge events: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/events", "All change events acknowledged.", "")
}

func (w *webUI) createNotificationChannelHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.alerts == nil {
		redirectWithFlash(rw, r, "/settings?tab=notifications", "", "Alert service unavailable.")
		return
	}
	_ = r.ParseForm()

	channelType := strings.TrimSpace(r.FormValue("channel_type"))
	thresholdHours, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("offline_threshold_hours")))
	if thresholdHours <= 0 {
		thresholdHours = 24
	}
	smtpPort, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("smtp_port")))
	var smtpTo []string
	for _, addr := range strings.Split(r.FormValue("smtp_to"), ",") {
		if trimmed := strings.TrimSpace(addr); trimmed != "" {
			smtpTo = append(smtpTo, trimmed)
		}
	}

	req := alerts.CreateChannelRequest{
		SiteID:                strings.TrimSpace(r.FormValue("site_id")),
		Name:                  strings.TrimSpace(r.FormValue("name")),
		ChannelType:           channelType,
		Enabled:               true,
		Events:                r.Form["events"],
		OfflineThresholdHours: thresholdHours,
		Config: alerts.ChannelConfig{
			WebhookURL:   strings.TrimSpace(r.FormValue("webhook_url")),
			SecretHeader: strings.TrimSpace(r.FormValue("secret_header")),
			SMTPHost:     strings.TrimSpace(r.FormValue("smtp_host")),
			SMTPPort:     smtpPort,
			SMTPUsername: strings.TrimSpace(r.FormValue("smtp_username")),
			SMTPPassword: r.FormValue("smtp_password"),
			SMTPFrom:     strings.TrimSpace(r.FormValue("smtp_from")),
			SMTPTo:       smtpTo,
			SMTPUseTLS:   r.FormValue("smtp_use_tls") == "1",
		},
	}

	created, err := w.alerts.CreateChannel(r.Context(), req)
	if err != nil {
		redirectWithFlash(rw, r, "/settings?tab=notifications", "", fmt.Sprintf("Could not save notification channel: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=notifications", fmt.Sprintf("Notification channel %q created.", created.Name), "")
}

func (w *webUI) toggleNotificationChannelHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	enabled := r.FormValue("enabled") == "1"
	if err := w.alerts.SetChannelEnabled(r.Context(), r.FormValue("id"), enabled); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=notifications", "", fmt.Sprintf("Failed to update channel: %v", err))
		return
	}
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	redirectWithFlash(rw, r, "/settings?tab=notifications", fmt.Sprintf("Notification channel %s.", state), "")
}

func (w *webUI) testNotificationChannelHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.alerts.TestChannel(r.Context(), r.FormValue("id")); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=notifications", "", fmt.Sprintf("Test notification failed: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=notifications", "Test notification delivered successfully.", "")
}

func (w *webUI) deleteNotificationChannelHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.alerts.DeleteChannel(r.Context(), r.FormValue("id")); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=notifications", "", fmt.Sprintf("Failed to delete channel: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=notifications", "Notification channel deleted.", "")
}

func (w *webUI) reportsPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	staleDays := parseStaleDays(r.URL.Query().Get("stale_days"))

	allAssets, err := w.assets.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
		SiteID:          siteID,
		IncludeArchived: true,
		Limit:           5000,
	})
	if err != nil {
		writePageError(rw, err)
		return
	}

	var events []sqlite.AssetEvent
	if w.alerts != nil {
		events, _ = w.alerts.ListEvents(r.Context(), sqlite.ListAssetEventsParams{SiteID: siteID, Limit: 25})
	}

	report := buildComplianceReport(allAssets, events, siteID, staleDays, time.Now().UTC())

	w.render(rw, pageReports, reportsPageData{
		basePageData: w.baseData(r, "Compliance & Audit Reports", "/reports", w.safeActiveJobCount(r.Context())),
		Report:       report,
		Sites:        w.safeListSites(r.Context()),
		SelectedSite: siteID,
		StaleDays:    staleDays,
		StaleOptions: []int{7, 14, 30, 60, 90},
	})
}

func (w *webUI) complianceSnapshotCSVHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	staleDays := parseStaleDays(r.URL.Query().Get("stale_days"))

	allAssets, err := w.assets.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
		SiteID:          siteID,
		IncludeArchived: true,
		Limit:           5000,
	})
	if err != nil {
		writePageError(rw, err)
		return
	}

	now := time.Now().UTC()
	body, err := renderComplianceSnapshotCSV(allAssets, staleDays, now)
	if err != nil {
		writePageError(rw, err)
		return
	}

	filename := fmt.Sprintf("openbadger-compliance-%s.csv", now.Format("2006-01-02"))
	rw.Header().Set("Content-Type", "text/csv; charset=utf-8")
	rw.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(body)
}

func safeRedirectPath(candidate, fallback string) string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" || !strings.HasPrefix(candidate, "/") || strings.HasPrefix(candidate, "//") {
		return fallback
	}
	return candidate
}
