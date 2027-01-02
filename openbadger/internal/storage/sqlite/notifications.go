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
	"github.com/mbaybarsk/openbadger/internal/alerts"
)

var ErrNotificationChannelNotFound = errors.New("notification channel not found")

func (r *Repository) CreateNotificationChannel(ctx context.Context, req alerts.CreateChannelRequest) (alerts.Channel, error) {
	if r == nil || r.db == nil {
		return alerts.Channel{}, fmt.Errorf("repository database is required")
	}
	if r.secretBox == nil {
		return alerts.Channel{}, fmt.Errorf("credential encryption box is required")
	}

	siteID := normalizeSiteID(req.SiteID)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return alerts.Channel{}, fmt.Errorf("channel name is required")
	}

	channelType := alerts.NormalizeChannelType(req.ChannelType)
	if channelType == "" {
		return alerts.Channel{}, fmt.Errorf("channel type is invalid")
	}

	if err := alerts.ValidateChannelConfig(channelType, req.Config); err != nil {
		return alerts.Channel{}, err
	}

	events := req.Events
	if len(events) == 0 {
		events = append([]string(nil), alerts.DefaultEventTypes...)
	}
	eventsJSON, err := json.Marshal(events)
	if err != nil {
		return alerts.Channel{}, fmt.Errorf("marshal channel events: %w", err)
	}

	thresholdHours := req.OfflineThresholdHours
	if thresholdHours <= 0 {
		thresholdHours = 24
	}

	configJSON, err := json.Marshal(req.Config)
	if err != nil {
		return alerts.Channel{}, fmt.Errorf("marshal channel config: %w", err)
	}
	encryptedConfig, err := r.secretBox.EncryptJSON(configJSON)
	if err != nil {
		return alerts.Channel{}, fmt.Errorf("encrypt channel config: %w", err)
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	channel := alerts.Channel{
		ID:                    uuid.NewString(),
		SiteID:                siteID,
		Name:                  name,
		ChannelType:           channelType,
		Enabled:               req.Enabled,
		Events:                events,
		OfflineThresholdHours: thresholdHours,
		Summary:               alerts.SummarizeConfig(channelType, req.Config),
		CreatedAt:             now,
		UpdatedAt:             now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO notification_channels (
			id, site_id, name, channel_type, enabled, events, offline_threshold_hours, config_encrypted, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, channel.ID, channel.SiteID, channel.Name, channel.ChannelType, boolToInt(channel.Enabled), string(eventsJSON), channel.OfflineThresholdHours, string(encryptedConfig), nowStr, nowStr); err != nil {
		return alerts.Channel{}, fmt.Errorf("insert notification channel: %w", err)
	}

	return channel, nil
}

func (r *Repository) ListNotificationChannels(ctx context.Context) ([]alerts.Channel, error) {
	decrypted, err := r.ListDecryptedNotificationChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]alerts.Channel, 0, len(decrypted))
	for _, ch := range decrypted {
		out = append(out, ch.Channel)
	}
	return out, nil
}

func (r *Repository) ListDecryptedNotificationChannels(ctx context.Context) ([]alerts.DecryptedChannel, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, site_id, name, channel_type, enabled, events, offline_threshold_hours, config_encrypted, last_sent_at, last_error, created_at, updated_at
		FROM notification_channels
		ORDER BY created_at DESC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list notification channels: %w", err)
	}
	defer rows.Close()

	out := make([]alerts.DecryptedChannel, 0)
	for rows.Next() {
		ch, err := r.scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate notification channels: %w", err)
	}

	return out, nil
}

func (r *Repository) GetDecryptedNotificationChannel(ctx context.Context, id string) (alerts.DecryptedChannel, error) {
	if r == nil || r.db == nil {
		return alerts.DecryptedChannel{}, fmt.Errorf("repository database is required")
	}

	row := r.db.QueryRowContext(ctx, `
		SELECT id, site_id, name, channel_type, enabled, events, offline_threshold_hours, config_encrypted, last_sent_at, last_error, created_at, updated_at
		FROM notification_channels
		WHERE id = ?
	`, strings.TrimSpace(id))
	ch, err := r.scanNotificationChannel(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return alerts.DecryptedChannel{}, ErrNotificationChannelNotFound
		}
		return alerts.DecryptedChannel{}, err
	}
	return ch, nil
}

func (r *Repository) SetNotificationChannelEnabled(ctx context.Context, id string, enabled bool) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	nowStr := formatTime(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE notification_channels SET enabled = ?, updated_at = ? WHERE id = ?
	`, boolToInt(enabled), nowStr, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("toggle notification channel: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

func (r *Repository) RecordNotificationChannelDelivery(ctx context.Context, id string, sentAt time.Time, lastErr string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	nowStr := formatTime(time.Now().UTC())
	var sentAtVal any
	if !sentAt.IsZero() {
		sentAtVal = formatTime(sentAt.UTC())
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE notification_channels
		SET last_sent_at = COALESCE(?, last_sent_at), last_error = ?, updated_at = ?
		WHERE id = ?
	`, sentAtVal, strings.TrimSpace(lastErr), nowStr, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("record channel delivery: %w", err)
	}
	return nil
}

func (r *Repository) DeleteNotificationChannel(ctx context.Context, id string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	if _, err := r.db.ExecContext(ctx, `DELETE FROM notification_channels WHERE id = ?`, strings.TrimSpace(id)); err != nil {
		return fmt.Errorf("delete notification channel: %w", err)
	}
	return nil
}

func (r *Repository) scanNotificationChannel(row rowScanner) (alerts.DecryptedChannel, error) {
	var ch alerts.DecryptedChannel
	var enabledInt int
	var eventsRaw, configEnc, createdAtRaw, updatedAtRaw string
	var lastSentAtRaw sql.NullString

	if err := row.Scan(
		&ch.ID,
		&ch.SiteID,
		&ch.Name,
		&ch.ChannelType,
		&enabledInt,
		&eventsRaw,
		&ch.OfflineThresholdHours,
		&configEnc,
		&lastSentAtRaw,
		&ch.LastError,
		&createdAtRaw,
		&updatedAtRaw,
	); err != nil {
		return alerts.DecryptedChannel{}, err
	}

	ch.Enabled = enabledInt != 0
	if err := json.Unmarshal([]byte(eventsRaw), &ch.Events); err != nil {
		ch.Events = append([]string(nil), alerts.DefaultEventTypes...)
	}

	var err error
	if ch.LastSentAt, err = parseOptionalTime(lastSentAtRaw); err != nil {
		return alerts.DecryptedChannel{}, fmt.Errorf("parse channel last_sent_at: %w", err)
	}
	if ch.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return alerts.DecryptedChannel{}, fmt.Errorf("parse channel created_at: %w", err)
	}
	if ch.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
		return alerts.DecryptedChannel{}, fmt.Errorf("parse channel updated_at: %w", err)
	}

	if r.secretBox != nil && strings.TrimSpace(configEnc) != "" {
		plain, err := r.secretBox.DecryptStoredJSON([]byte(configEnc))
		if err != nil {
			return alerts.DecryptedChannel{}, fmt.Errorf("decrypt channel config: %w", err)
		}
		if err := json.Unmarshal(plain, &ch.Config); err != nil {
			return alerts.DecryptedChannel{}, fmt.Errorf("unmarshal channel config: %w", err)
		}
		ch.Summary = alerts.SummarizeConfig(ch.ChannelType, ch.Config)
	}

	return ch, nil
}
