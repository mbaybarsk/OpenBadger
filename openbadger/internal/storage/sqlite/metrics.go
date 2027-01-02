package sqlite

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type MetricsStats struct {
	AssetsTotal           int
	AssetsArchived        int
	AssetsProvisional     int
	AssetsVerified        int
	AssetsStale30d        int
	AssetsByLifecycle     map[string]int
	AssetsByDeviceType    map[string]int
	AssetsBySite          map[string]int
	JobsByStatus          map[string]int
	UnackEventsTotal      int
	ObservationsTotal     int
	SchedulesEnabledTotal int
}

func (r *Repository) CountMetricsStats(ctx context.Context, now time.Time) (MetricsStats, error) {
	if r == nil || r.db == nil {
		return MetricsStats{}, fmt.Errorf("repository database is required")
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	staleCutoff := formatTime(now.UTC().Add(-30 * 24 * time.Hour))

	stats := MetricsStats{
		AssetsByLifecycle:  make(map[string]int),
		AssetsByDeviceType: make(map[string]int),
		AssetsBySite:       make(map[string]int),
		JobsByStatus: map[string]int{
			"queued":  0,
			"running": 0,
			"success": 0,
			"failed":  0,
		},
	}

	if err := r.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN archived_at IS NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN archived_at IS NOT NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN archived_at IS NULL AND provisional = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN archived_at IS NULL AND provisional = 0 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN archived_at IS NULL AND last_seen < ? THEN 1 ELSE 0 END), 0)
		FROM assets
	`, staleCutoff).Scan(
		&stats.AssetsTotal,
		&stats.AssetsArchived,
		&stats.AssetsProvisional,
		&stats.AssetsVerified,
		&stats.AssetsStale30d,
	); err != nil {
		return MetricsStats{}, fmt.Errorf("count assets metrics: %w", err)
	}

	if err := r.collectGroupCounts(ctx, `
		SELECT COALESCE(NULLIF(LOWER(TRIM(lifecycle_status)), ''), 'unreviewed'), COUNT(*)
		FROM assets
		WHERE archived_at IS NULL
		GROUP BY 1
	`, stats.AssetsByLifecycle); err != nil {
		return MetricsStats{}, fmt.Errorf("count assets by lifecycle: %w", err)
	}

	if err := r.collectGroupCounts(ctx, `
		SELECT COALESCE(NULLIF(LOWER(TRIM(device_type)), ''), 'unknown'), COUNT(*)
		FROM assets
		WHERE archived_at IS NULL
		GROUP BY 1
	`, stats.AssetsByDeviceType); err != nil {
		return MetricsStats{}, fmt.Errorf("count assets by device type: %w", err)
	}

	if err := r.collectGroupCounts(ctx, `
		SELECT site_id, COUNT(*)
		FROM assets
		WHERE archived_at IS NULL
		GROUP BY site_id
	`, stats.AssetsBySite); err != nil {
		return MetricsStats{}, fmt.Errorf("count assets by site: %w", err)
	}

	if err := r.collectGroupCounts(ctx, `
		SELECT LOWER(TRIM(status)), COUNT(*)
		FROM jobs
		GROUP BY 1
	`, stats.JobsByStatus); err != nil {
		return MetricsStats{}, fmt.Errorf("count jobs by status: %w", err)
	}

	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_events WHERE acknowledged = 0`).Scan(&stats.UnackEventsTotal); err != nil {
		return MetricsStats{}, fmt.Errorf("count unacknowledged events: %w", err)
	}

	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations`).Scan(&stats.ObservationsTotal); err != nil {
		return MetricsStats{}, fmt.Errorf("count observations: %w", err)
	}

	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schedules WHERE enabled = 1`).Scan(&stats.SchedulesEnabledTotal); err != nil {
		return MetricsStats{}, fmt.Errorf("count enabled schedules: %w", err)
	}

	return stats, nil
}

func (r *Repository) collectGroupCounts(ctx context.Context, query string, target map[string]int) error {
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return err
		}
		target[strings.TrimSpace(key)] = count
	}

	return rows.Err()
}
