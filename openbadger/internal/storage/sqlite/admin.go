package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/profiles"
	"github.com/mbaybarsk/openbadger/internal/schedules"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type TargetRange = targets.Record
type CreateTargetRangeParams = targets.CreateRequest

type CredentialProfile = credentials.Profile
type CreateCredentialProfileParams = credentials.CreateRequest

type ScanProfile = profiles.ScanProfile
type CreateScanProfileParams = profiles.CreateScanProfileRequest

type Schedule = schedules.Record
type CreateScheduleParams = schedules.CreateRequest
type DueSchedule = schedules.DueRecord

type UpdateScheduleRunParams struct {
	ScheduleID string
	RunAt      time.Time
	NextRunAt  time.Time
}

func (r *Repository) CreateTargetRange(ctx context.Context, params CreateTargetRangeParams) (TargetRange, error) {
	if r == nil || r.db == nil {
		return TargetRange{}, fmt.Errorf("repository database is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	name := strings.TrimSpace(params.Name)
	if name == "" {
		return TargetRange{}, fmt.Errorf("target range name is required")
	}

	cidr, err := targets.NormalizeCIDR(params.CIDR)
	if err != nil {
		return TargetRange{}, fmt.Errorf("target range %w", err)
	}

	exclusions, err := targets.NormalizeExclusions(params.Exclusions)
	if err != nil {
		return TargetRange{}, fmt.Errorf("target range %w", err)
	}

	exclusionsJSON, err := json.Marshal(exclusions)
	if err != nil {
		return TargetRange{}, fmt.Errorf("marshal target range exclusions: %w", err)
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	record := TargetRange{
		ID:         uuid.NewString(),
		SiteID:     siteID,
		Name:       name,
		CIDR:       cidr,
		Exclusions: exclusions,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO target_ranges (id, site_id, name, cidr, exclusions, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, record.ID, record.SiteID, record.Name, record.CIDR, string(exclusionsJSON), nowStr, nowStr); err != nil {
		return TargetRange{}, fmt.Errorf("insert target range: %w", err)
	}

	return record, nil
}

func (r *Repository) CreateCredentialProfile(ctx context.Context, params CreateCredentialProfileParams) (CredentialProfile, error) {
	if r == nil || r.db == nil {
		return CredentialProfile{}, fmt.Errorf("repository database is required")
	}

	params.SiteID = normalizeSiteID(params.SiteID)
	if err := credentials.ValidateCreateRequest(params); err != nil {
		return CredentialProfile{}, err
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	record := CredentialProfile{
		ID:        uuid.NewString(),
		SiteID:    params.SiteID,
		Name:      strings.TrimSpace(params.Name),
		Protocol:  credentials.NormalizeProtocol(params.Protocol),
		SNMP:      credentials.CloneSNMPProfile(params.SNMP),
		SSH:       credentials.CloneSSHProfile(params.SSH),
		WinRM:     credentials.CloneWinRMProfile(params.WinRM),
		CreatedAt: now,
		UpdatedAt: now,
	}

	var payload any
	switch record.Protocol {
	case credentials.ProtocolSNMP:
		payload = record.SNMP
	case credentials.ProtocolSSH:
		payload = record.SSH
	case credentials.ProtocolWinRM:
		payload = record.WinRM
	default:
		return CredentialProfile{}, fmt.Errorf("credential profile protocol %q is invalid", record.Protocol)
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return CredentialProfile{}, fmt.Errorf("marshal credential profile payload: %w", err)
	}

	storedPayloadJSON, err := r.encryptJSONPayload(payloadJSON)
	if err != nil {
		return CredentialProfile{}, err
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO credential_profiles (id, site_id, name, protocol, payload, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, record.ID, record.SiteID, record.Name, record.Protocol, string(storedPayloadJSON), nowStr, nowStr); err != nil {
		return CredentialProfile{}, fmt.Errorf("insert credential profile: %w", err)
	}

	return record, nil
}

func (r *Repository) CreateScanProfile(ctx context.Context, params CreateScanProfileParams) (ScanProfile, error) {
	if r == nil || r.db == nil {
		return ScanProfile{}, fmt.Errorf("repository database is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	name := strings.TrimSpace(params.Name)
	if name == "" {
		return ScanProfile{}, fmt.Errorf("scan profile name is required")
	}

	capability := strings.ToLower(strings.TrimSpace(params.Capability))
	if capability == "" {
		return ScanProfile{}, fmt.Errorf("scan profile capability is required")
	}

	timeoutMS := params.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 1000
	}

	if params.RetryCount < 0 {
		return ScanProfile{}, fmt.Errorf("scan profile retry count is invalid")
	}

	concurrency := params.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}

	if params.RateLimitPerMinute < 0 {
		return ScanProfile{}, fmt.Errorf("scan profile rate limit is invalid")
	}

	credentialProfileID := trimOptionalStringPointer(params.CredentialProfileID)
	if (capability == "snmp" || capability == "ssh" || capability == "winrm") && credentialProfileID == nil {
		return ScanProfile{}, fmt.Errorf("scan profile credential profile id is required for capability %q", capability)
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	record := ScanProfile{
		ID:                  uuid.NewString(),
		SiteID:              siteID,
		Name:                name,
		Capability:          capability,
		TimeoutMS:           timeoutMS,
		RetryCount:          params.RetryCount,
		Concurrency:         concurrency,
		RateLimitPerMinute:  params.RateLimitPerMinute,
		CredentialProfileID: credentialProfileID,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO scan_profiles (id, site_id, name, capability, timeout_ms, retry_count, concurrency, rate_limit_per_minute, credential_profile_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, record.ID, record.SiteID, record.Name, record.Capability, record.TimeoutMS, record.RetryCount, record.Concurrency, record.RateLimitPerMinute, record.CredentialProfileID, nowStr, nowStr); err != nil {
		return ScanProfile{}, fmt.Errorf("insert scan profile: %w", err)
	}

	return record, nil
}

func (r *Repository) CreateSchedule(ctx context.Context, params CreateScheduleParams) (Schedule, error) {
	if r == nil || r.db == nil {
		return Schedule{}, fmt.Errorf("repository database is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	name := strings.TrimSpace(params.Name)
	if name == "" {
		return Schedule{}, fmt.Errorf("schedule name is required")
	}

	cronExpression := strings.TrimSpace(params.CronExpression)
	if cronExpression == "" {
		return Schedule{}, fmt.Errorf("schedule cron expression is required")
	}

	targetRangeID := strings.TrimSpace(params.TargetRangeID)
	if targetRangeID == "" {
		return Schedule{}, fmt.Errorf("schedule target range id is required")
	}

	scanProfileID := strings.TrimSpace(params.ScanProfileID)
	if scanProfileID == "" {
		return Schedule{}, fmt.Errorf("schedule scan profile id is required")
	}

	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	nextRunAt, err := schedules.NextRun(cronExpression, now)
	if err != nil {
		return Schedule{}, err
	}

	createdAt := time.Now().UTC()
	createdAtStr := formatTime(createdAt)
	enabled := schedules.EnabledValue(params.Enabled)

	record := Schedule{
		ID:             uuid.NewString(),
		SiteID:         siteID,
		Name:           name,
		CronExpression: cronExpression,
		TargetRangeID:  targetRangeID,
		ScanProfileID:  scanProfileID,
		Enabled:        enabled,
		NextRunAt:      nextRunAt,
		CreatedAt:      createdAt,
		UpdatedAt:      createdAt,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO schedules (id, site_id, name, cron_expression, target_range_id, scan_profile_id, enabled, next_run_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, record.ID, record.SiteID, record.Name, record.CronExpression, record.TargetRangeID, record.ScanProfileID, boolToInt(record.Enabled), formatTime(record.NextRunAt), createdAtStr, createdAtStr); err != nil {
		return Schedule{}, fmt.Errorf("insert schedule: %w", err)
	}

	return record, nil
}

func (r *Repository) ListDueSchedules(ctx context.Context, now time.Time, limit int) ([]DueSchedule, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if limit <= 0 {
		limit = 16
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT
			s.id, s.site_id, s.name, s.cron_expression, s.target_range_id, s.scan_profile_id, s.enabled, s.next_run_at, s.last_run_at, s.created_at, s.updated_at,
			tr.id, tr.site_id, tr.name, tr.cidr, tr.exclusions, tr.created_at, tr.updated_at,
			sp.id, sp.site_id, sp.name, sp.capability, sp.timeout_ms, sp.retry_count, sp.concurrency, sp.rate_limit_per_minute, sp.credential_profile_id, sp.created_at, sp.updated_at,
			cp.id, cp.site_id, cp.name, cp.protocol, cp.payload, cp.created_at, cp.updated_at
		FROM schedules AS s
		JOIN target_ranges AS tr ON tr.id = s.target_range_id
		JOIN scan_profiles AS sp ON sp.id = s.scan_profile_id
		LEFT JOIN credential_profiles AS cp ON cp.id = sp.credential_profile_id
		WHERE s.enabled = 1 AND s.next_run_at <= ?
		ORDER BY s.next_run_at ASC, s.created_at ASC, s.id ASC
		LIMIT ?
	`, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("list due schedules: %w", err)
	}
	defer rows.Close()

	result := make([]DueSchedule, 0)
	for rows.Next() {
		var due DueSchedule
		var enabledInt int
		var sNextRunRaw, sCreatedRaw, sUpdatedRaw string
		var sLastRunRaw sql.NullString
		var exclusionsRaw, trCreatedRaw, trUpdatedRaw string
		var spCredID sql.NullString
		var spCreatedRaw, spUpdatedRaw string
		var cpID, cpSiteID, cpName, cpProtocol, cpPayload, cpCreatedRaw, cpUpdatedRaw sql.NullString

		if err := rows.Scan(
			&due.Schedule.ID,
			&due.Schedule.SiteID,
			&due.Schedule.Name,
			&due.Schedule.CronExpression,
			&due.Schedule.TargetRangeID,
			&due.Schedule.ScanProfileID,
			&enabledInt,
			&sNextRunRaw,
			&sLastRunRaw,
			&sCreatedRaw,
			&sUpdatedRaw,
			&due.TargetRange.ID,
			&due.TargetRange.SiteID,
			&due.TargetRange.Name,
			&due.TargetRange.CIDR,
			&exclusionsRaw,
			&trCreatedRaw,
			&trUpdatedRaw,
			&due.ScanProfile.ID,
			&due.ScanProfile.SiteID,
			&due.ScanProfile.Name,
			&due.ScanProfile.Capability,
			&due.ScanProfile.TimeoutMS,
			&due.ScanProfile.RetryCount,
			&due.ScanProfile.Concurrency,
			&due.ScanProfile.RateLimitPerMinute,
			&spCredID,
			&spCreatedRaw,
			&spUpdatedRaw,
			&cpID,
			&cpSiteID,
			&cpName,
			&cpProtocol,
			&cpPayload,
			&cpCreatedRaw,
			&cpUpdatedRaw,
		); err != nil {
			return nil, fmt.Errorf("scan due schedule: %w", err)
		}

		due.Schedule.Enabled = enabledInt != 0
		if due.Schedule.NextRunAt, err = parseTime(sNextRunRaw); err != nil {
			return nil, fmt.Errorf("parse schedule next_run_at: %w", err)
		}
		if due.Schedule.LastRunAt, err = parseOptionalTime(sLastRunRaw); err != nil {
			return nil, fmt.Errorf("parse schedule last_run_at: %w", err)
		}
		if due.Schedule.CreatedAt, err = parseTime(sCreatedRaw); err != nil {
			return nil, fmt.Errorf("parse schedule created_at: %w", err)
		}
		if due.Schedule.UpdatedAt, err = parseTime(sUpdatedRaw); err != nil {
			return nil, fmt.Errorf("parse schedule updated_at: %w", err)
		}

		if len(exclusionsRaw) > 0 {
			if err := json.Unmarshal([]byte(exclusionsRaw), &due.TargetRange.Exclusions); err != nil {
				return nil, fmt.Errorf("decode target range exclusions: %w", err)
			}
		}
		if due.TargetRange.CreatedAt, err = parseTime(trCreatedRaw); err != nil {
			return nil, fmt.Errorf("parse target range created_at: %w", err)
		}
		if due.TargetRange.UpdatedAt, err = parseTime(trUpdatedRaw); err != nil {
			return nil, fmt.Errorf("parse target range updated_at: %w", err)
		}

		if spCredID.Valid {
			v := spCredID.String
			due.ScanProfile.CredentialProfileID = &v
		}
		if due.ScanProfile.CreatedAt, err = parseTime(spCreatedRaw); err != nil {
			return nil, fmt.Errorf("parse scan profile created_at: %w", err)
		}
		if due.ScanProfile.UpdatedAt, err = parseTime(spUpdatedRaw); err != nil {
			return nil, fmt.Errorf("parse scan profile updated_at: %w", err)
		}

		if cpID.Valid {
			profile := credentials.Profile{
				ID:       strings.TrimSpace(cpID.String),
				SiteID:   strings.TrimSpace(cpSiteID.String),
				Name:     strings.TrimSpace(cpName.String),
				Protocol: credentials.NormalizeProtocol(cpProtocol.String),
			}
			if cpCreatedRaw.Valid {
				if profile.CreatedAt, err = parseTime(cpCreatedRaw.String); err != nil {
					return nil, fmt.Errorf("parse credential profile created_at: %w", err)
				}
			}
			if cpUpdatedRaw.Valid {
				if profile.UpdatedAt, err = parseTime(cpUpdatedRaw.String); err != nil {
					return nil, fmt.Errorf("parse credential profile updated_at: %w", err)
				}
			}

			if cpPayload.Valid && len(cpPayload.String) > 0 {
				decrypted, err := r.decryptJSONPayload([]byte(cpPayload.String))
				if err != nil {
					return nil, fmt.Errorf("decrypt credential profile payload: %w", err)
				}

				switch profile.Protocol {
				case credentials.ProtocolSNMP:
					var snmpProfile credentials.SNMPProfile
					if err := json.Unmarshal(decrypted, &snmpProfile); err != nil {
						return nil, fmt.Errorf("decode credential profile payload: %w", err)
					}
					profile.SNMP = &snmpProfile
				case credentials.ProtocolSSH:
					var sshProfile credentials.SSHProfile
					if err := json.Unmarshal(decrypted, &sshProfile); err != nil {
						return nil, fmt.Errorf("decode credential profile payload: %w", err)
					}
					profile.SSH = &sshProfile
				case credentials.ProtocolWinRM:
					var winrmProfile credentials.WinRMProfile
					if err := json.Unmarshal(decrypted, &winrmProfile); err != nil {
						return nil, fmt.Errorf("decode credential profile payload: %w", err)
					}
					profile.WinRM = &winrmProfile
				}
			}

			due.CredentialProfile = &profile
		}

		result = append(result, due)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due schedules: %w", err)
	}

	return result, nil
}

func (r *Repository) ListSchedules(ctx context.Context, limit int) ([]Schedule, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, site_id, name, cron_expression, target_range_id, scan_profile_id, enabled, next_run_at, last_run_at, created_at, updated_at
		FROM schedules
		ORDER BY next_run_at ASC, created_at ASC, id ASC
		LIMIT ?
	`, normalizeScheduleListLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("list schedules: %w", err)
	}
	defer rows.Close()

	result := make([]Schedule, 0)
	for rows.Next() {
		record, err := scanScheduleRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan schedule: %w", err)
		}

		result = append(result, record)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schedules: %w", err)
	}

	return result, nil
}

func (r *Repository) MarkScheduleRun(ctx context.Context, params UpdateScheduleRunParams) (Schedule, error) {
	if r == nil || r.db == nil {
		return Schedule{}, fmt.Errorf("repository database is required")
	}

	scheduleID := strings.TrimSpace(params.ScheduleID)
	if scheduleID == "" {
		return Schedule{}, fmt.Errorf("schedule id is required")
	}

	runAt := params.RunAt.UTC()
	if runAt.IsZero() {
		runAt = time.Now().UTC()
	}

	if params.NextRunAt.IsZero() {
		return Schedule{}, fmt.Errorf("schedule next run at is required")
	}

	runAtStr := formatTime(runAt)
	record, err := scanScheduleRow(r.db.QueryRowContext(ctx, `
		UPDATE schedules
		SET last_run_at = ?,
			next_run_at = ?,
			updated_at = ?
		WHERE id = ?
		RETURNING id, site_id, name, cron_expression, target_range_id, scan_profile_id, enabled, next_run_at, last_run_at, created_at, updated_at
	`, runAtStr, formatTime(params.NextRunAt.UTC()), runAtStr, scheduleID))
	if err != nil {
		return Schedule{}, fmt.Errorf("update schedule run: %w", err)
	}

	return record, nil
}

func scanScheduleRow(row rowScanner) (Schedule, error) {
	var record Schedule
	var enabledInt int
	var nextRunRaw, createdRaw, updatedRaw string
	var lastRunRaw sql.NullString

	err := row.Scan(
		&record.ID,
		&record.SiteID,
		&record.Name,
		&record.CronExpression,
		&record.TargetRangeID,
		&record.ScanProfileID,
		&enabledInt,
		&nextRunRaw,
		&lastRunRaw,
		&createdRaw,
		&updatedRaw,
	)
	if err != nil {
		return Schedule{}, err
	}

	record.Enabled = enabledInt != 0
	if record.NextRunAt, err = parseTime(nextRunRaw); err != nil {
		return Schedule{}, fmt.Errorf("parse schedule next_run_at: %w", err)
	}
	if record.LastRunAt, err = parseOptionalTime(lastRunRaw); err != nil {
		return Schedule{}, fmt.Errorf("parse schedule last_run_at: %w", err)
	}
	if record.CreatedAt, err = parseTime(createdRaw); err != nil {
		return Schedule{}, fmt.Errorf("parse schedule created_at: %w", err)
	}
	if record.UpdatedAt, err = parseTime(updatedRaw); err != nil {
		return Schedule{}, fmt.Errorf("parse schedule updated_at: %w", err)
	}

	return record, nil
}

func normalizeScheduleListLimit(limit int) int {
	if limit <= 0 {
		return 100
	}

	if limit > 500 {
		return 500
	}

	return limit
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func BuildScheduleJobPayload(due DueSchedule) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(due.ScanProfile.Capability)) {
	case "icmp":
		return json.Marshal(jobtypes.ICMPScanPayload{
			Targets: []jobtypes.ICMPScanTarget{{
				CIDR:       due.TargetRange.CIDR,
				Exclusions: append([]string(nil), due.TargetRange.Exclusions...),
			}},
			TimeoutMS: due.ScanProfile.TimeoutMS,
		})
	case "snmp":
		if due.CredentialProfile == nil || due.CredentialProfile.SNMP == nil {
			return nil, fmt.Errorf("snmp schedule credential profile is required")
		}

		payload := jobtypes.SNMPScanPayload{
			Targets: []jobtypes.SNMPScanTarget{{
				CIDR:       due.TargetRange.CIDR,
				Exclusions: append([]string(nil), due.TargetRange.Exclusions...),
			}},
			TimeoutMS:         due.ScanProfile.TimeoutMS,
			RetryCount:        due.ScanProfile.RetryCount,
			CredentialProfile: credentials.CloneProfile(due.CredentialProfile),
		}

		if due.ScanProfile.CredentialProfileID != nil {
			payload.CredentialProfileID = strings.TrimSpace(*due.ScanProfile.CredentialProfileID)
		}

		if payload.CredentialProfile != nil && payload.CredentialProfile.SNMP != nil {
			payload.Port = credentials.DefaultSNMPPort(payload.CredentialProfile.SNMP.Port)
		}

		return json.Marshal(payload)
	case "ssh":
		if due.CredentialProfile == nil || due.CredentialProfile.SSH == nil {
			return nil, fmt.Errorf("ssh schedule credential profile is required")
		}

		payload := jobtypes.SSHScanPayload{
			Targets: []jobtypes.SSHScanTarget{{
				CIDR:       due.TargetRange.CIDR,
				Exclusions: append([]string(nil), due.TargetRange.Exclusions...),
			}},
			TimeoutMS:         due.ScanProfile.TimeoutMS,
			CredentialProfile: credentials.CloneProfile(due.CredentialProfile),
		}

		if due.ScanProfile.CredentialProfileID != nil {
			payload.CredentialProfileID = strings.TrimSpace(*due.ScanProfile.CredentialProfileID)
		}

		if payload.CredentialProfile != nil && payload.CredentialProfile.SSH != nil {
			payload.Port = credentials.DefaultSSHPort(payload.CredentialProfile.SSH.Port)
		}

		return json.Marshal(payload)
	case "winrm":
		if due.CredentialProfile == nil || due.CredentialProfile.WinRM == nil {
			return nil, fmt.Errorf("winrm schedule credential profile is required")
		}

		payload := jobtypes.WinRMScanPayload{
			Targets: []jobtypes.WinRMScanTarget{{
				CIDR:       due.TargetRange.CIDR,
				Exclusions: append([]string(nil), due.TargetRange.Exclusions...),
			}},
			TimeoutMS:         due.ScanProfile.TimeoutMS,
			CredentialProfile: credentials.CloneProfile(due.CredentialProfile),
		}

		if due.ScanProfile.CredentialProfileID != nil {
			payload.CredentialProfileID = strings.TrimSpace(*due.ScanProfile.CredentialProfileID)
		}

		if payload.CredentialProfile != nil && payload.CredentialProfile.WinRM != nil {
			payload.Port = credentials.DefaultWinRMPort(payload.CredentialProfile.WinRM.Port, credentials.WinRMUsesHTTPS(payload.CredentialProfile.WinRM))
		}

		return json.Marshal(payload)
	default:
		return json.Marshal(map[string]any{
			"capability": strings.ToLower(strings.TrimSpace(due.ScanProfile.Capability)),
		})
	}
}
