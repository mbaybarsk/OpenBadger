package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/correlation"
)

type AssetEvent = correlation.AssetEvent

type ListAssetEventsParams struct {
	SiteID             string
	AssetID            string
	EventType          string
	Severity           string
	OnlyUnacknowledged bool
	Limit              int
}

func (r *Repository) CreateAssetEvent(ctx context.Context, event AssetEvent) (AssetEvent, error) {
	if r == nil || r.db == nil {
		return AssetEvent{}, fmt.Errorf("repository database is required")
	}

	if strings.TrimSpace(event.ID) == "" {
		event.ID = uuid.NewString()
	}
	event.SiteID = normalizeSiteID(event.SiteID)
	event.EventType = strings.TrimSpace(event.EventType)
	if event.EventType == "" {
		return AssetEvent{}, fmt.Errorf("event_type is required")
	}
	event.Severity = strings.TrimSpace(event.Severity)
	if event.Severity == "" {
		event.Severity = correlation.EventSeverityInfo
	}
	event.Title = strings.TrimSpace(event.Title)
	if event.Title == "" {
		event.Title = event.EventType
	}
	event.Summary = strings.TrimSpace(event.Summary)
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	} else {
		event.CreatedAt = event.CreatedAt.UTC()
	}

	detailsJSON := "{}"
	if len(event.Details) > 0 {
		raw, err := json.Marshal(event.Details)
		if err != nil {
			return AssetEvent{}, fmt.Errorf("marshal event details: %w", err)
		}
		detailsJSON = string(raw)
	}

	var assetID any
	if trimmed := strings.TrimSpace(event.AssetID); trimmed != "" {
		assetID = trimmed
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO asset_events (
			event_id, site_id, asset_id, event_type, severity, title, summary, details, acknowledged, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, event.ID, event.SiteID, assetID, event.EventType, event.Severity, event.Title, event.Summary, detailsJSON, boolToInt(event.Acknowledged), formatTime(event.CreatedAt)); err != nil {
		return AssetEvent{}, fmt.Errorf("insert asset event: %w", err)
	}

	return event, nil
}

func (r *Repository) ListAssetEvents(ctx context.Context, params ListAssetEventsParams) ([]AssetEvent, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	var query strings.Builder
	args := make([]any, 0, 5)
	query.WriteString(`
		SELECT event_id, site_id, asset_id, event_type, severity, title, summary, details, acknowledged, created_at
		FROM asset_events
		WHERE 1=1
	`)

	if siteID := strings.TrimSpace(params.SiteID); siteID != "" {
		query.WriteString(" AND site_id = ?")
		args = append(args, siteID)
	}
	if assetID := strings.TrimSpace(params.AssetID); assetID != "" {
		query.WriteString(" AND asset_id = ?")
		args = append(args, assetID)
	}
	if eventType := strings.TrimSpace(params.EventType); eventType != "" {
		query.WriteString(" AND event_type = ?")
		args = append(args, eventType)
	}
	if severity := strings.TrimSpace(params.Severity); severity != "" {
		query.WriteString(" AND severity = ?")
		args = append(args, severity)
	}
	if params.OnlyUnacknowledged {
		query.WriteString(" AND acknowledged = 0")
	}

	limit := params.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	query.WriteString(" ORDER BY created_at DESC LIMIT ?")
	args = append(args, limit)

	rows, err := r.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list asset events: %w", err)
	}
	defer rows.Close()

	events := make([]AssetEvent, 0)
	for rows.Next() {
		var evt AssetEvent
		var assetID sql.NullString
		var detailsRaw string
		var ackInt int
		var createdAtRaw string
		if err := rows.Scan(
			&evt.ID,
			&evt.SiteID,
			&assetID,
			&evt.EventType,
			&evt.Severity,
			&evt.Title,
			&evt.Summary,
			&detailsRaw,
			&ackInt,
			&createdAtRaw,
		); err != nil {
			return nil, fmt.Errorf("scan asset event: %w", err)
		}
		if assetID.Valid {
			evt.AssetID = assetID.String
		}
		evt.Acknowledged = ackInt != 0
		if evt.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse asset event created_at: %w", err)
		}
		if strings.TrimSpace(detailsRaw) != "" && detailsRaw != "{}" {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(detailsRaw), &parsed); err == nil {
				evt.Details = parsed
			}
		}
		events = append(events, evt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate asset events: %w", err)
	}

	return events, nil
}

func (r *Repository) CountUnacknowledgedEvents(ctx context.Context) (int, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}
	var count int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_events WHERE acknowledged = 0`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count unacknowledged events: %w", err)
	}
	return count, nil
}

func (r *Repository) AcknowledgeAssetEvent(ctx context.Context, eventID string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return fmt.Errorf("event id is required")
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE asset_events SET acknowledged = 1 WHERE event_id = ?`, eventID); err != nil {
		return fmt.Errorf("acknowledge event: %w", err)
	}
	return nil
}

func (r *Repository) AcknowledgeAllAssetEvents(ctx context.Context) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE asset_events SET acknowledged = 1 WHERE acknowledged = 0`); err != nil {
		return fmt.Errorf("acknowledge all events: %w", err)
	}
	return nil
}

// FindOfflineCriticalAssets returns non-archived high/critical assets whose last_seen is before cutoff
// and which do not already have a critical_asset_offline event recorded after their last_seen.
func (r *Repository) FindOfflineCriticalAssets(ctx context.Context, cutoff time.Time) ([]Asset, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT `+assetSelectColumns+`
		FROM assets a
		WHERE a.archived_at IS NULL
			AND a.lifecycle_status != 'retired'
			AND (a.criticality IN ('high', 'critical') OR lower(a.tags) LIKE '%"critical"%' OR lower(a.tags) LIKE '%"high"%')
			AND a.last_seen < ?
			AND NOT EXISTS (
				SELECT 1 FROM asset_events e
				WHERE e.asset_id = a.asset_id
					AND e.event_type = ?
					AND e.created_at >= a.last_seen
			)
		ORDER BY a.last_seen ASC
		LIMIT 100
	`, formatTime(cutoff.UTC()), correlation.EventTypeCriticalAssetOffline)
	if err != nil {
		return nil, fmt.Errorf("find offline critical assets: %w", err)
	}
	defer rows.Close()

	out := make([]Asset, 0)
	for rows.Next() {
		asset, err := scanAsset(rows)
		if err != nil {
			return nil, fmt.Errorf("scan offline critical asset: %w", err)
		}
		out = append(out, asset)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate offline critical assets: %w", err)
	}
	return out, nil
}
