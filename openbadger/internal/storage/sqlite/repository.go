package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
)

const (
	DefaultSiteID = "default"
	timeFormat    = "2006-01-02T15:04:05.000000000Z"
)

type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type Repository struct {
	db        DBTX
	secretBox *credentials.SecretBox
}

type RepositoryOptions struct {
	SecretBox *credentials.SecretBox
}

func NewRepository(db DBTX) *Repository {
	return NewRepositoryWithOptions(db, RepositoryOptions{})
}

func NewRepositoryWithOptions(db DBTX, options RepositoryOptions) *Repository {
	return &Repository{db: db, secretBox: options.SecretBox}
}

type Site struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type CreateSiteParams struct {
	Slug        string
	Name        string
	Description string
}

type Job = jobtypes.Record

type CreateJobParams struct {
	SiteID       string
	Kind         string
	Capability   string
	Payload      json.RawMessage
	Status       jobtypes.Status
	ErrorSummary string
	StartedAt    *time.Time
	CompletedAt  *time.Time
}

type CompleteJobParams struct {
	JobID        string
	Status       jobtypes.Status
	ErrorSummary string
	Now          time.Time
}

type Observation struct {
	ID         string          `json:"observation_id"`
	SiteID     string          `json:"site_id"`
	JobID      *string         `json:"job_id,omitempty"`
	Type       string          `json:"type"`
	Scope      string          `json:"scope"`
	ObservedAt time.Time       `json:"observed_at"`
	Payload    json.RawMessage `json:"payload"`
	CreatedAt  time.Time       `json:"created_at"`
}

type CreateObservationParams struct {
	ID         string
	SiteID     string
	JobID      *string
	Type       string
	Scope      string
	ObservedAt time.Time
	Payload    json.RawMessage
}

func (r *Repository) CreateSite(ctx context.Context, params CreateSiteParams) (Site, error) {
	if r == nil || r.db == nil {
		return Site{}, fmt.Errorf("repository database is required")
	}

	now := time.Now().UTC()
	site := Site{
		ID:          uuid.NewString(),
		Slug:        strings.TrimSpace(params.Slug),
		Name:        strings.TrimSpace(params.Name),
		Description: strings.TrimSpace(params.Description),
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if site.Slug == "" {
		return Site{}, fmt.Errorf("site slug is required")
	}

	if site.Name == "" {
		return Site{}, fmt.Errorf("site name is required")
	}

	nowStr := formatTime(now)
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO sites (id, slug, name, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, site.ID, site.Slug, site.Name, site.Description, nowStr, nowStr); err != nil {
		return Site{}, fmt.Errorf("insert site: %w", err)
	}

	return site, nil
}

func (r *Repository) ListSites(ctx context.Context) ([]Site, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, slug, name, description, created_at, updated_at
		FROM sites
		ORDER BY name ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	defer rows.Close()

	sites := make([]Site, 0)
	for rows.Next() {
		var site Site
		var createdAtRaw, updatedAtRaw string
		if err := rows.Scan(&site.ID, &site.Slug, &site.Name, &site.Description, &createdAtRaw, &updatedAtRaw); err != nil {
			return nil, fmt.Errorf("scan site: %w", err)
		}

		if site.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse site created_at: %w", err)
		}
		if site.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
			return nil, fmt.Errorf("parse site updated_at: %w", err)
		}

		sites = append(sites, site)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sites: %w", err)
	}

	return sites, nil
}

func (r *Repository) CreateJob(ctx context.Context, params CreateJobParams) (Job, error) {
	if r == nil || r.db == nil {
		return Job{}, fmt.Errorf("repository database is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	kind := strings.TrimSpace(params.Kind)
	if kind == "" {
		return Job{}, fmt.Errorf("job kind is required")
	}

	capability := strings.ToLower(strings.TrimSpace(params.Capability))

	status := params.Status
	if status == "" {
		status = jobtypes.StatusQueued
	}
	status = jobtypes.NormalizeStatus(string(status))
	if !jobtypes.ValidateStatus(status) {
		return Job{}, fmt.Errorf("job status %q is invalid", params.Status)
	}

	payload := append(json.RawMessage(nil), params.Payload...)
	var storedPayload any
	if len(payload) > 0 {
		if !json.Valid(payload) {
			return Job{}, fmt.Errorf("job payload must be valid json")
		}
		encrypted, err := r.encryptJSONPayload(payload)
		if err != nil {
			return Job{}, err
		}
		storedPayload = string(encrypted)
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)

	var startedAt *time.Time
	if params.StartedAt != nil {
		value := params.StartedAt.UTC()
		startedAt = &value
	}

	var completedAt *time.Time
	if params.CompletedAt != nil {
		value := params.CompletedAt.UTC()
		completedAt = &value
	}

	job := Job{
		ID:           uuid.NewString(),
		SiteID:       siteID,
		Kind:         kind,
		Capability:   capability,
		Payload:      payload,
		Status:       status,
		ErrorSummary: strings.TrimSpace(params.ErrorSummary),
		CreatedAt:    now,
		StartedAt:    startedAt,
		CompletedAt:  completedAt,
		UpdatedAt:    now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO jobs (id, site_id, kind, capability, payload, status, error_summary, created_at, started_at, completed_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, job.ID, job.SiteID, job.Kind, job.Capability, storedPayload, string(job.Status), job.ErrorSummary, nowStr, formatOptionalTime(job.StartedAt), formatOptionalTime(job.CompletedAt), nowStr); err != nil {
		return Job{}, fmt.Errorf("insert job: %w", err)
	}

	return job, nil
}

func (r *Repository) ClaimNextJob(ctx context.Context, now time.Time) (Job, error) {
	if r == nil || r.db == nil {
		return Job{}, fmt.Errorf("repository database is required")
	}

	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatTime(now)

	job, err := scanJob(r.db.QueryRowContext(ctx, `
		UPDATE jobs
		SET status = 'running',
			started_at = COALESCE(started_at, ?),
			updated_at = ?
		WHERE id = (
			SELECT id
			FROM jobs
			WHERE status = 'queued'
			ORDER BY created_at ASC, id ASC
			LIMIT 1
		)
		RETURNING id, site_id, kind, capability, payload, status, error_summary, created_at, started_at, completed_at, updated_at
	`, nowStr, nowStr))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, jobtypes.ErrNoQueuedJob
		}

		return Job{}, fmt.Errorf("claim next job: %w", err)
	}

	job.Payload, err = r.decryptJSONPayload(job.Payload)
	if err != nil {
		return Job{}, err
	}

	return job, nil
}

func (r *Repository) CompleteJob(ctx context.Context, params CompleteJobParams) (Job, error) {
	if r == nil || r.db == nil {
		return Job{}, fmt.Errorf("repository database is required")
	}

	jobID := strings.TrimSpace(params.JobID)
	if jobID == "" {
		return Job{}, fmt.Errorf("job id is required")
	}

	status := jobtypes.NormalizeStatus(string(params.Status))
	if status != jobtypes.StatusSuccess && status != jobtypes.StatusFailed {
		return Job{}, fmt.Errorf("job completion status %q is invalid", params.Status)
	}

	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatTime(now)

	var currentStatusRaw string
	err := r.db.QueryRowContext(ctx, `SELECT status FROM jobs WHERE id = ?`, jobID).Scan(&currentStatusRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, jobtypes.ErrNotFound
		}

		return Job{}, fmt.Errorf("select job: %w", err)
	}

	if err := jobtypes.ValidateTransition(jobtypes.NormalizeStatus(currentStatusRaw), status); err != nil {
		return Job{}, err
	}

	errorSummary := strings.TrimSpace(params.ErrorSummary)
	if status == jobtypes.StatusSuccess {
		errorSummary = ""
	}

	job, err := scanJob(r.db.QueryRowContext(ctx, `
		UPDATE jobs
		SET status = ?,
			error_summary = ?,
			completed_at = ?,
			updated_at = ?
		WHERE id = ?
		RETURNING id, site_id, kind, capability, payload, status, error_summary, created_at, started_at, completed_at, updated_at
	`, string(status), errorSummary, nowStr, nowStr, jobID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, jobtypes.ErrNotFound
		}

		return Job{}, fmt.Errorf("complete job: %w", err)
	}

	job.Payload, err = r.decryptJSONPayload(job.Payload)
	if err != nil {
		return Job{}, err
	}

	return job, nil
}

func (r *Repository) ResetRunningJobs(ctx context.Context, now time.Time) (int64, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}

	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatTime(now)

	res, err := r.db.ExecContext(ctx, `
		UPDATE jobs
		SET status = 'failed',
			error_summary = CASE WHEN error_summary = '' THEN 'interrupted by server restart' ELSE error_summary END,
			completed_at = COALESCE(completed_at, ?),
			updated_at = ?
		WHERE status = 'running'
	`, nowStr, nowStr)
	if err != nil {
		return 0, fmt.Errorf("reset running jobs: %w", err)
	}

	return res.RowsAffected()
}

func (r *Repository) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, site_id, kind, capability, payload, status, error_summary, created_at, started_at, completed_at, updated_at
		FROM jobs
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, normalizeJobListLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	jobs := make([]Job, 0)
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}

		job.Payload, err = r.decryptJSONPayload(job.Payload)
		if err != nil {
			return nil, err
		}

		jobs = append(jobs, job)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate jobs: %w", err)
	}

	return jobs, nil
}

func (r *Repository) CreateObservation(ctx context.Context, params CreateObservationParams) (Observation, error) {
	if r == nil || r.db == nil {
		return Observation{}, fmt.Errorf("repository database is required")
	}

	observationID := strings.TrimSpace(params.ID)
	if observationID == "" {
		observationID = uuid.NewString()
	}

	siteID := normalizeSiteID(params.SiteID)

	observationType := strings.TrimSpace(params.Type)
	if observationType == "" {
		return Observation{}, fmt.Errorf("observation type is required")
	}

	scope := strings.ToLower(strings.TrimSpace(params.Scope))
	if scope != "asset" && scope != "sighting" && scope != "relationship" {
		return Observation{}, fmt.Errorf("observation scope %q is invalid", params.Scope)
	}

	if params.ObservedAt.IsZero() {
		return Observation{}, fmt.Errorf("observation observed_at is required")
	}

	payload := append(json.RawMessage(nil), params.Payload...)
	if len(payload) == 0 {
		return Observation{}, fmt.Errorf("observation payload is required")
	}

	jobID := trimOptionalStringPointer(params.JobID)
	now := time.Now().UTC()

	observation := Observation{
		ID:         observationID,
		SiteID:     siteID,
		JobID:      jobID,
		Type:       observationType,
		Scope:      scope,
		ObservedAt: params.ObservedAt.UTC(),
		Payload:    payload,
		CreatedAt:  now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO observations (observation_id, site_id, job_id, type, scope, observed_at, payload, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, observation.ID, observation.SiteID, observation.JobID, observation.Type, observation.Scope, formatTime(observation.ObservedAt), string(observation.Payload), formatTime(observation.CreatedAt)); err != nil {
		return Observation{}, fmt.Errorf("insert observation: %w", err)
	}

	return observation, nil
}

func (r *Repository) ListRecentObservations(ctx context.Context, limit int) ([]Observation, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT observation_id, site_id, job_id, type, scope, observed_at, payload, created_at
		FROM observations
		ORDER BY observed_at DESC, created_at DESC
		LIMIT ?
	`, normalizeObservationLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("list recent observations: %w", err)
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
			return nil, fmt.Errorf("scan observation: %w", err)
		}

		if jobID.Valid {
			value := jobID.String
			observation.JobID = &value
		}
		if observation.ObservedAt, err = parseTime(observedAtRaw); err != nil {
			return nil, fmt.Errorf("parse observation observed_at: %w", err)
		}
		if observation.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse observation created_at: %w", err)
		}
		observation.Payload = json.RawMessage(payloadRaw)

		observations = append(observations, observation)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate observations: %w", err)
	}

	return observations, nil
}

func (r *Repository) DeleteObservationsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}

	if cutoff.IsZero() {
		return 0, fmt.Errorf("observation retention cutoff is required")
	}

	result, err := r.db.ExecContext(ctx, `
		DELETE FROM observations
		WHERE observed_at < ?
	`, formatTime(cutoff.UTC()))
	if err != nil {
		return 0, fmt.Errorf("delete observations before cutoff: %w", err)
	}

	return result.RowsAffected()
}

func (r *Repository) encryptJSONPayload(payload []byte) ([]byte, error) {
	payload = append([]byte(nil), payload...)
	if r == nil || r.secretBox == nil || len(payload) == 0 {
		return payload, nil
	}

	encrypted, err := r.secretBox.EncryptJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("encrypt stored payload: %w", err)
	}

	return encrypted, nil
}

func (r *Repository) decryptJSONPayload(payload []byte) ([]byte, error) {
	payload = append([]byte(nil), payload...)
	if r == nil || len(payload) == 0 {
		return payload, nil
	}

	if r.secretBox == nil {
		return payload, nil
	}

	decrypted, err := r.secretBox.DecryptStoredJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("decrypt stored payload: %w", err)
	}

	return decrypted, nil
}

func normalizeSiteID(siteID string) string {
	trimmed := strings.TrimSpace(siteID)
	if trimmed == "" {
		return DefaultSiteID
	}

	return trimmed
}

func normalizeObservationLimit(limit int) int {
	if limit <= 0 {
		return 20
	}

	if limit > 100 {
		return 100
	}

	return limit
}

func normalizeJobListLimit(limit int) int {
	if limit <= 0 {
		return 100
	}

	if limit > 500 {
		return 500
	}

	return limit
}

func trimOptionalStringPointer(value *string) *string {
	if value == nil {
		return nil
	}

	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}

	return &trimmed
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeFormat)
}

func formatOptionalTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}

	return formatTime(*t)
}

func parseTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}

	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}

	if t, err := time.Parse("2006-01-02 15:04:05", raw); err == nil {
		return t.UTC(), nil
	}

	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

func parseOptionalTime(raw sql.NullString) (*time.Time, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}

	t, err := parseTime(raw.String)
	if err != nil {
		return nil, err
	}

	return &t, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanJob(row rowScanner) (Job, error) {
	var job Job
	var payloadRaw sql.NullString
	var statusRaw string
	var createdAtRaw, updatedAtRaw string
	var startedAtRaw, completedAtRaw sql.NullString

	err := row.Scan(
		&job.ID,
		&job.SiteID,
		&job.Kind,
		&job.Capability,
		&payloadRaw,
		&statusRaw,
		&job.ErrorSummary,
		&createdAtRaw,
		&startedAtRaw,
		&completedAtRaw,
		&updatedAtRaw,
	)
	if err != nil {
		return Job{}, err
	}

	job.Status = jobtypes.NormalizeStatus(statusRaw)
	if payloadRaw.Valid && len(payloadRaw.String) > 0 {
		job.Payload = json.RawMessage(payloadRaw.String)
	}
	if job.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return Job{}, fmt.Errorf("parse job created_at: %w", err)
	}
	if job.StartedAt, err = parseOptionalTime(startedAtRaw); err != nil {
		return Job{}, fmt.Errorf("parse job started_at: %w", err)
	}
	if job.CompletedAt, err = parseOptionalTime(completedAtRaw); err != nil {
		return Job{}, fmt.Errorf("parse job completed_at: %w", err)
	}
	if job.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
		return Job{}, fmt.Errorf("parse job updated_at: %w", err)
	}

	return job, nil
}
