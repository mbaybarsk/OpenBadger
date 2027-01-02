package server

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/ops"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type metricsStore interface {
	CountMetricsStats(ctx context.Context, now time.Time) (sqlite.MetricsStats, error)
}

func metricsHandler(store metricsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if store == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "metrics store unavailable")
			return
		}

		stats, err := store.CountMetricsStats(r.Context(), time.Now().UTC())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to collect metrics")
			return
		}

		var b strings.Builder
		writeGauge(&b, "openbadger_assets_total", "Total active (non-archived) assets.", stats.AssetsTotal)
		writeGauge(&b, "openbadger_assets_archived_total", "Total archived assets.", stats.AssetsArchived)
		writeGauge(&b, "openbadger_assets_provisional_total", "Total active provisional assets.", stats.AssetsProvisional)
		writeGauge(&b, "openbadger_assets_verified_total", "Total active verified assets.", stats.AssetsVerified)
		writeGauge(&b, "openbadger_assets_stale_total", "Total active assets not seen in 30 days.", stats.AssetsStale30d)

		writeLabeledGauge(&b, "openbadger_assets_by_lifecycle_status", "Active assets grouped by lifecycle status.", "status", stats.AssetsByLifecycle)
		writeLabeledGauge(&b, "openbadger_assets_by_device_type", "Active assets grouped by device type.", "device_type", stats.AssetsByDeviceType)
		writeLabeledGauge(&b, "openbadger_assets_by_site", "Active assets grouped by site.", "site_id", stats.AssetsBySite)
		writeLabeledGauge(&b, "openbadger_jobs_total", "Discovery jobs grouped by status.", "status", stats.JobsByStatus)

		writeGauge(&b, "openbadger_events_unacknowledged_total", "Total unacknowledged change/alert events.", stats.UnackEventsTotal)
		writeGauge(&b, "openbadger_observations_total", "Total stored observations.", stats.ObservationsTotal)
		writeGauge(&b, "openbadger_schedules_enabled_total", "Total enabled recurring scan schedules.", stats.SchedulesEnabledTotal)

		writeCounter(&b, "openbadger_credential_profiles_created_total", "Total credential profiles created since start.", ops.CredentialProfilesCreatedTotal.Value())
		writeCounter(&b, "openbadger_observation_batches_total", "Total observation batches ingested since start.", ops.ObservationBatchesTotal.Value())
		writeCounter(&b, "openbadger_observations_accepted_total", "Total observations accepted since start.", ops.ObservationsAcceptedTotal.Value())
		writeCounter(&b, "openbadger_scheduled_jobs_created_total", "Total scheduled jobs created since start.", ops.ScheduledJobsCreatedTotal.Value())
		writeCounter(&b, "openbadger_observation_retention_runs_total", "Total observation retention runs since start.", ops.ObservationRetentionRunsTotal.Value())
		writeCounter(&b, "openbadger_observations_deleted_total", "Total observations deleted by retention since start.", ops.ObservationsDeletedTotal.Value())

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
	}
}

func writeGauge(b *strings.Builder, name, help string, value int) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	fmt.Fprintf(b, "%s %d\n", name, value)
}

func writeCounter(b *strings.Builder, name, help string, value int64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	fmt.Fprintf(b, "%s %d\n", name, value)
}

func writeLabeledGauge(b *strings.Builder, name, help, labelKey string, values map[string]int) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	if len(values) == 0 {
		return
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=\"%s\"} %d\n", name, labelKey, escapePromLabel(k), values[k])
	}
}

func escapePromLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}
