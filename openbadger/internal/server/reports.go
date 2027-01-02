package server

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type ComplianceBreakdown struct {
	Label string `json:"label"`
	Key   string `json:"key"`
	Count int    `json:"count"`
	Pct   int    `json:"pct"`
}

type ComplianceReport struct {
	GeneratedAt        time.Time              `json:"generated_at"`
	SiteID             string                 `json:"site_id,omitempty"`
	StaleDays          int                    `json:"stale_days"`
	TotalAssets        int                    `json:"total_assets"`
	ActiveAssets       int                    `json:"active_assets"`
	ArchivedAssets     int                    `json:"archived_assets"`
	VerifiedCount      int                    `json:"verified_count"`
	ProvisionalCount   int                    `json:"provisional_count"`
	VerifiedPct        int                    `json:"verified_pct"`
	OwnerAssignedCount int                    `json:"owner_assigned_count"`
	OwnerAssignedPct   int                    `json:"owner_assigned_pct"`
	ReviewedCount      int                    `json:"reviewed_count"`
	UnreviewedCount    int                    `json:"unreviewed_count"`
	ReviewedPct        int                    `json:"reviewed_pct"`
	SeenLast7Days      int                    `json:"seen_last_7_days"`
	SeenLast7DaysPct   int                    `json:"seen_last_7_days_pct"`
	SeenLast30Days     int                    `json:"seen_last_30_days"`
	SeenLast30DaysPct  int                    `json:"seen_last_30_days_pct"`
	StaleCount         int                    `json:"stale_count"`
	CompletenessScore  int                    `json:"completeness_score"`
	CompletenessGrade  string                 `json:"completeness_grade"`
	StatusBreakdown    []ComplianceBreakdown  `json:"status_breakdown"`
	CriticalityStats   []ComplianceBreakdown  `json:"criticality_breakdown"`
	DeviceTypeStats    []ComplianceBreakdown  `json:"device_type_breakdown"`
	UnreviewedAssets   []sqlite.AssetListItem `json:"unreviewed_assets"`
	StaleAssets        []sqlite.AssetListItem `json:"stale_assets"`
	RecentEvents       []sqlite.AssetEvent    `json:"recent_events"`
}

func buildComplianceReport(allAssets []sqlite.AssetListItem, events []sqlite.AssetEvent, siteID string, staleDays int, now time.Time) ComplianceReport {
	if staleDays <= 0 {
		staleDays = 30
	}
	now = now.UTC()
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	cutoff30d := now.Add(-30 * 24 * time.Hour)
	staleCutoff := now.Add(-time.Duration(staleDays) * 24 * time.Hour)

	report := ComplianceReport{
		GeneratedAt:      now,
		SiteID:           strings.TrimSpace(siteID),
		StaleDays:        staleDays,
		TotalAssets:      len(allAssets),
		UnreviewedAssets: make([]sqlite.AssetListItem, 0),
		StaleAssets:      make([]sqlite.AssetListItem, 0),
		RecentEvents:     events,
	}

	statusMap := map[string]int{
		correlation.LifecycleStatusAuthorized: 0,
		correlation.LifecycleStatusManaged:    0,
		correlation.LifecycleStatusUnreviewed: 0,
		correlation.LifecycleStatusRetired:    0,
	}
	critMap := map[string]int{
		correlation.CriticalityCritical: 0,
		correlation.CriticalityHigh:     0,
		"standard":                      0,
	}
	typeMap := map[string]int{}

	for _, item := range allAssets {
		a := item.Asset
		if a.ArchivedAt != nil {
			report.ArchivedAssets++
			continue
		}
		report.ActiveAssets++

		if a.Provisional {
			report.ProvisionalCount++
		} else {
			report.VerifiedCount++
		}

		if strings.TrimSpace(a.Owner) != "" {
			report.OwnerAssignedCount++
		}

		status := correlation.NormalizeLifecycleStatus(a.LifecycleStatus)
		if status == "" {
			status = correlation.LifecycleStatusUnreviewed
		}
		statusMap[status]++
		if status == correlation.LifecycleStatusUnreviewed {
			report.UnreviewedCount++
			report.UnreviewedAssets = append(report.UnreviewedAssets, item)
		} else {
			report.ReviewedCount++
		}

		crit := correlation.CriticalityFromTags(a.Tags)
		if crit == correlation.CriticalityCritical || crit == correlation.CriticalityHigh {
			critMap[crit]++
		} else {
			critMap["standard"]++
		}

		dt := strings.TrimSpace(a.DeviceType)
		if dt == "" {
			dt = "unknown"
		}
		typeMap[dt]++

		if !a.LastSeen.Before(cutoff7d) {
			report.SeenLast7Days++
		}
		if !a.LastSeen.Before(cutoff30d) {
			report.SeenLast30Days++
		}
		if a.LastSeen.Before(staleCutoff) {
			report.StaleCount++
			report.StaleAssets = append(report.StaleAssets, item)
		}
	}

	if report.ActiveAssets > 0 {
		pct := func(n int) int {
			return int(math.Round(float64(n) * 100.0 / float64(report.ActiveAssets)))
		}
		report.VerifiedPct = pct(report.VerifiedCount)
		report.OwnerAssignedPct = pct(report.OwnerAssignedCount)
		report.ReviewedPct = pct(report.ReviewedCount)
		report.SeenLast7DaysPct = pct(report.SeenLast7Days)
		report.SeenLast30DaysPct = pct(report.SeenLast30Days)

		// Weighted completeness score: 30% verified + 25% owner + 25% reviewed + 20% seen in 30d
		score := float64(report.VerifiedPct)*0.30 +
			float64(report.OwnerAssignedPct)*0.25 +
			float64(report.ReviewedPct)*0.25 +
			float64(report.SeenLast30DaysPct)*0.20
		report.CompletenessScore = int(math.Round(score))
	}

	switch {
	case report.CompletenessScore >= 90:
		report.CompletenessGrade = "A"
	case report.CompletenessScore >= 80:
		report.CompletenessGrade = "B"
	case report.CompletenessScore >= 65:
		report.CompletenessGrade = "C"
	case report.CompletenessScore >= 50:
		report.CompletenessGrade = "D"
	default:
		report.CompletenessGrade = "F"
	}

	denom := report.ActiveAssets
	if denom == 0 {
		denom = 1
	}

	for _, entry := range []struct{ key, label string }{
		{correlation.LifecycleStatusAuthorized, "Authorized"},
		{correlation.LifecycleStatusManaged, "Managed"},
		{correlation.LifecycleStatusUnreviewed, "Unreviewed / Unknown"},
		{correlation.LifecycleStatusRetired, "Retired"},
	} {
		c := statusMap[entry.key]
		report.StatusBreakdown = append(report.StatusBreakdown, ComplianceBreakdown{
			Key: entry.key, Label: entry.label, Count: c, Pct: int(math.Round(float64(c) * 100.0 / float64(denom))),
		})
	}

	for _, entry := range []struct{ key, label string }{
		{correlation.CriticalityCritical, "Critical (tagged)"},
		{correlation.CriticalityHigh, "High Priority (tagged)"},
		{"standard", "Standard (untagged)"},
	} {
		c := critMap[entry.key]
		report.CriticalityStats = append(report.CriticalityStats, ComplianceBreakdown{
			Key: entry.key, Label: entry.label, Count: c, Pct: int(math.Round(float64(c) * 100.0 / float64(denom))),
		})
	}

	typeKeys := make([]string, 0, len(typeMap))
	for k := range typeMap {
		typeKeys = append(typeKeys, k)
	}
	sort.Slice(typeKeys, func(i, j int) bool {
		if typeMap[typeKeys[i]] != typeMap[typeKeys[j]] {
			return typeMap[typeKeys[i]] > typeMap[typeKeys[j]]
		}
		return typeKeys[i] < typeKeys[j]
	})
	for _, k := range typeKeys {
		c := typeMap[k]
		label := strings.ToUpper(k[:1]) + k[1:]
		if k == "vm" {
			label = "Virtual Machine"
		}
		report.DeviceTypeStats = append(report.DeviceTypeStats, ComplianceBreakdown{
			Key: k, Label: label, Count: c, Pct: int(math.Round(float64(c) * 100.0 / float64(denom))),
		})
	}

	return report
}

func renderComplianceSnapshotCSV(allAssets []sqlite.AssetListItem, staleDays int, now time.Time) ([]byte, error) {
	if staleDays <= 0 {
		staleDays = 30
	}
	staleCutoff := now.UTC().Add(-time.Duration(staleDays) * 24 * time.Hour)

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	rows := [][]string{{
		"snapshot_time",
		"asset_id",
		"site_id",
		"hostname",
		"ip_addresses",
		"mac_addresses",
		"vendor",
		"model",
		"os",
		"device_type",
		"verification",
		"lifecycle_status",
		"criticality",
		"owner",
		"department",
		"location",
		"tags",
		"stale_flag",
		"unreviewed_flag",
		"archived",
		"first_seen",
		"last_seen",
		"notes",
	}}

	snapTime := now.UTC().Format(timeFormatRFC3339)
	for _, item := range allAssets {
		a := item.Asset
		verification := "verified"
		if a.Provisional {
			verification = "provisional"
		}
		osLabel := strings.TrimSpace(a.OSName + " " + a.OSVersion)
		isStale := a.ArchivedAt == nil && a.LastSeen.Before(staleCutoff)
		isUnreviewed := a.ArchivedAt == nil && a.LifecycleStatus == correlation.LifecycleStatusUnreviewed
		rows = append(rows, []string{
			snapTime,
			a.ID,
			a.SiteID,
			assetItemDisplayName(item),
			strings.Join(item.IPAddresses, ";"),
			strings.Join(item.MACAddresses, ";"),
			a.Vendor,
			a.Model,
			osLabel,
			a.DeviceType,
			verification,
			a.LifecycleStatus,
			a.Criticality,
			a.Owner,
			a.Department,
			a.Location,
			strings.Join(a.Tags, ";"),
			strconv.FormatBool(isStale),
			strconv.FormatBool(isUnreviewed),
			strconv.FormatBool(a.ArchivedAt != nil),
			a.FirstSeen.UTC().Format(timeFormatRFC3339),
			a.LastSeen.UTC().Format(timeFormatRFC3339),
			a.Notes,
		})
	}

	if err := writer.WriteAll(rows); err != nil {
		return nil, fmt.Errorf("write compliance snapshot csv: %w", err)
	}
	return buf.Bytes(), nil
}

func complianceReportAPIHandler(assets *assetService, alertSvc *alertService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if assets == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
		staleDays := parseStaleDays(r.URL.Query().Get("stale_days"))

		allAssets, err := assets.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
			SiteID:          siteID,
			IncludeArchived: true,
			Limit:           5000,
		})
		if err != nil {
			writeAssetError(w, err)
			return
		}

		var events []sqlite.AssetEvent
		if alertSvc != nil {
			events, _ = alertSvc.ListEvents(r.Context(), sqlite.ListAssetEventsParams{SiteID: siteID, Limit: 30})
		}

		report := buildComplianceReport(allAssets, events, siteID, staleDays, time.Now().UTC())
		writeJSON(w, http.StatusOK, report)
	}
}

func parseStaleDays(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 30
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 365 {
		return 30
	}
	return n
}
