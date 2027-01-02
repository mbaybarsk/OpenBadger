package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

func (r *Repository) ListTopologyObservations(ctx context.Context, siteID string, limit int) ([]Observation, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	if limit <= 0 {
		limit = 2000
	}
	if limit > 5000 {
		limit = 5000
	}

	siteID = strings.TrimSpace(siteID)
	var (
		rows *sql.Rows
		err  error
	)

	if siteID != "" {
		rows, err = r.db.QueryContext(ctx, `
			SELECT observation_id, site_id, job_id, type, scope, observed_at, payload, created_at
			FROM observations
			WHERE type IN ('snmp.interface', 'snmp.fdb_entry', 'snmp.arp_entry', 'snmp.lldp_neighbor', 'snmp.cdp_neighbor')
			  AND site_id = ?
			ORDER BY observed_at DESC, created_at DESC
			LIMIT ?
		`, siteID, limit)
	} else {
		rows, err = r.db.QueryContext(ctx, `
			SELECT observation_id, site_id, job_id, type, scope, observed_at, payload, created_at
			FROM observations
			WHERE type IN ('snmp.interface', 'snmp.fdb_entry', 'snmp.arp_entry', 'snmp.lldp_neighbor', 'snmp.cdp_neighbor')
			ORDER BY observed_at DESC, created_at DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list topology observations: %w", err)
	}
	defer rows.Close()

	observations := make([]Observation, 0)
	for rows.Next() {
		var observation Observation
		var jobID sql.NullString
		var observedAtRaw, payloadRaw, createdAtRaw string
		if err := rows.Scan(
			&observation.ID,
			&observation.SiteID,
			&jobID,
			&observation.Type,
			&observation.Scope,
			&observedAtRaw,
			&payloadRaw,
			&createdAtRaw,
		); err != nil {
			return nil, fmt.Errorf("scan topology observation: %w", err)
		}

		if jobID.Valid {
			value := jobID.String
			observation.JobID = &value
		}
		if observation.ObservedAt, err = parseTime(observedAtRaw); err != nil {
			return nil, fmt.Errorf("parse topology observation observed_at: %w", err)
		}
		if observation.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse topology observation created_at: %w", err)
		}
		observation.Payload = json.RawMessage(payloadRaw)

		observations = append(observations, observation)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate topology observations: %w", err)
	}

	return observations, nil
}
