package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/alerts"
	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type alertStore interface {
	CreateAssetEvent(ctx context.Context, event sqlite.AssetEvent) (sqlite.AssetEvent, error)
	ListAssetEvents(ctx context.Context, params sqlite.ListAssetEventsParams) ([]sqlite.AssetEvent, error)
	CountUnacknowledgedEvents(ctx context.Context) (int, error)
	AcknowledgeAssetEvent(ctx context.Context, eventID string) error
	AcknowledgeAllAssetEvents(ctx context.Context) error
	FindOfflineCriticalAssets(ctx context.Context, cutoff time.Time) ([]sqlite.Asset, error)

	CreateNotificationChannel(ctx context.Context, req alerts.CreateChannelRequest) (alerts.Channel, error)
	ListNotificationChannels(ctx context.Context) ([]alerts.Channel, error)
	ListDecryptedNotificationChannels(ctx context.Context) ([]alerts.DecryptedChannel, error)
	GetDecryptedNotificationChannel(ctx context.Context, id string) (alerts.DecryptedChannel, error)
	SetNotificationChannelEnabled(ctx context.Context, id string, enabled bool) error
	RecordNotificationChannelDelivery(ctx context.Context, id string, sentAt time.Time, lastErr string) error
	DeleteNotificationChannel(ctx context.Context, id string) error
}

type alertService struct {
	store  alertStore
	sender *alerts.Sender
	logger *slog.Logger
}

func newAlertService(store alertStore, logger *slog.Logger) *alertService {
	if logger == nil {
		logger = slog.Default()
	}
	return &alertService{
		store:  store,
		sender: alerts.NewSender(),
		logger: logger,
	}
}

func (s *alertService) RecordEvent(ctx context.Context, event correlation.AssetEvent) error {
	if s == nil || s.store == nil {
		return nil
	}

	created, err := s.store.CreateAssetEvent(ctx, event)
	if err != nil {
		return err
	}

	go s.dispatchEvent(created)
	return nil
}

func (s *alertService) dispatchEvent(event correlation.AssetEvent) {
	if s == nil || s.store == nil || s.sender == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	channels, err := s.store.ListDecryptedNotificationChannels(ctx)
	if err != nil {
		s.logger.Warn("failed to load notification channels", "error", err)
		return
	}

	for _, ch := range channels {
		if !ch.SubscribesTo(event.EventType) {
			continue
		}
		if ch.SiteID != "" && ch.SiteID != sqlite.DefaultSiteID && event.SiteID != "" && ch.SiteID != event.SiteID {
			continue
		}

		err := s.sender.Send(ctx, ch, event)
		if err != nil {
			s.logger.Warn("notification delivery failed", "channel", ch.Name, "type", ch.ChannelType, "event_type", event.EventType, "error", err)
			_ = s.store.RecordNotificationChannelDelivery(ctx, ch.ID, time.Time{}, err.Error())
		} else {
			_ = s.store.RecordNotificationChannelDelivery(ctx, ch.ID, time.Now().UTC(), "")
		}
	}
}

func (s *alertService) ListEvents(ctx context.Context, params sqlite.ListAssetEventsParams) ([]sqlite.AssetEvent, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("alert")
	}
	return s.store.ListAssetEvents(ctx, params)
}

func (s *alertService) CountUnacknowledged(ctx context.Context) (int, error) {
	if s == nil || s.store == nil {
		return 0, nil
	}
	return s.store.CountUnacknowledgedEvents(ctx)
}

func (s *alertService) AcknowledgeEvent(ctx context.Context, eventID string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("alert")
	}
	return s.store.AcknowledgeAssetEvent(ctx, eventID)
}

func (s *alertService) AcknowledgeAllEvents(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("alert")
	}
	return s.store.AcknowledgeAllAssetEvents(ctx)
}

func (s *alertService) ListChannels(ctx context.Context) ([]alerts.Channel, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("alert")
	}
	return s.store.ListNotificationChannels(ctx)
}

func (s *alertService) CreateChannel(ctx context.Context, req alerts.CreateChannelRequest) (alerts.Channel, error) {
	if s == nil || s.store == nil {
		return alerts.Channel{}, errServiceUnavailable("alert")
	}
	return s.store.CreateNotificationChannel(ctx, req)
}

func (s *alertService) SetChannelEnabled(ctx context.Context, id string, enabled bool) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("alert")
	}
	return s.store.SetNotificationChannelEnabled(ctx, id, enabled)
}

func (s *alertService) DeleteChannel(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("alert")
	}
	return s.store.DeleteNotificationChannel(ctx, id)
}

func (s *alertService) TestChannel(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("alert")
	}
	ch, err := s.store.GetDecryptedNotificationChannel(ctx, id)
	if err != nil {
		return err
	}

	testEvent := correlation.AssetEvent{
		ID:        "test-event",
		SiteID:    ch.SiteID,
		EventType: "test_notification",
		Severity:  correlation.EventSeverityInfo,
		Title:     "OpenBadger Test Notification",
		Summary:   fmt.Sprintf("Channel %q (%s) is configured and delivering alerts properly.", ch.Name, strings.ToUpper(ch.ChannelType)),
		Details:   map[string]any{"channel_id": ch.ID, "channel_name": ch.Name},
		CreatedAt: time.Now().UTC(),
	}

	if err := s.sender.Send(ctx, ch, testEvent); err != nil {
		_ = s.store.RecordNotificationChannelDelivery(ctx, ch.ID, time.Time{}, err.Error())
		return err
	}
	_ = s.store.RecordNotificationChannelDelivery(ctx, ch.ID, time.Now().UTC(), "")
	return nil
}

func (s *alertService) CheckOfflineCriticalAssets(ctx context.Context, now time.Time, logger *slog.Logger) error {
	if s == nil || s.store == nil {
		return nil
	}

	thresholdHours := 24
	if channels, err := s.store.ListNotificationChannels(ctx); err == nil {
		for _, ch := range channels {
			if ch.Enabled && ch.SubscribesTo(correlation.EventTypeCriticalAssetOffline) && ch.OfflineThresholdHours > 0 {
				if ch.OfflineThresholdHours < thresholdHours {
					thresholdHours = ch.OfflineThresholdHours
				}
			}
		}
	}

	cutoff := now.UTC().Add(-time.Duration(thresholdHours) * time.Hour)
	offlineAssets, err := s.store.FindOfflineCriticalAssets(ctx, cutoff)
	if err != nil {
		return err
	}

	for _, asset := range offlineAssets {
		label := asset.ID
		if asset.Vendor != "" || asset.Model != "" {
			label = strings.TrimSpace(asset.Vendor + " " + asset.Model) + " (" + asset.ID[:min(8, len(asset.ID))] + ")"
		}
		offlineFor := now.UTC().Sub(asset.LastSeen.UTC()).Round(time.Minute)
		evt := correlation.AssetEvent{
			SiteID:    asset.SiteID,
			AssetID:   asset.ID,
			EventType: correlation.EventTypeCriticalAssetOffline,
			Severity:  correlation.EventSeverityCritical,
			Title:     fmt.Sprintf("Critical asset offline: %s", label),
			Summary:   fmt.Sprintf("%s criticality asset has not been seen for %s (last seen %s)", strings.ToUpper(asset.Criticality), offlineFor, asset.LastSeen.UTC().Format(time.RFC3339)),
			Details: map[string]any{
				"criticality": asset.Criticality,
				"owner":       asset.Owner,
				"last_seen":   asset.LastSeen.UTC().Format(time.RFC3339),
			},
			CreatedAt: now.UTC(),
		}
		if err := s.RecordEvent(ctx, evt); err != nil {
			if logger != nil {
				logger.Warn("failed to record offline critical asset event", "asset_id", asset.ID, "error", err)
			}
		}
	}

	return nil
}

func eventsAPIHandler(service *alertService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "alert service unavailable")
			return
		}
		events, err := service.ListEvents(r.Context(), sqlite.ListAssetEventsParams{
			SiteID:    r.URL.Query().Get("site_id"),
			AssetID:   r.URL.Query().Get("asset_id"),
			EventType: r.URL.Query().Get("event_type"),
			Severity:  r.URL.Query().Get("severity"),
			Limit:     200,
		})
		if err != nil {
			writeAssetError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	}
}
