package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/ops"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type observationStore interface {
	CreateObservation(ctx context.Context, params sqlite.CreateObservationParams) (sqlite.Observation, error)
	ListRecentObservations(ctx context.Context, limit int) ([]sqlite.Observation, error)
}

type observationService struct {
	store      observationStore
	correlator *correlation.Service
}

func newObservationService(store observationStore) *observationService {
	service := &observationService{store: store}
	if correlatorStore, ok := any(store).(correlation.Store); ok {
		service.correlator = correlation.NewService(correlatorStore)
	}

	return service
}

func (s *observationService) WithEventRecorder(recorder correlation.EventRecorder) *observationService {
	if s != nil && s.correlator != nil {
		s.correlator.WithEventRecorder(recorder)
	}
	return s
}

func (s *observationService) Ingest(ctx context.Context, items []observations.Observation) (int, error) {
	if s == nil || s.store == nil {
		return 0, errServiceUnavailable("observation")
	}

	if len(items) == 0 {
		return 0, nil
	}

	for i, observation := range items {
		if err := observation.Validate(); err != nil {
			return 0, fmt.Errorf("observations[%d]: %w", i, err)
		}

		payload, err := json.Marshal(observation)
		if err != nil {
			return 0, fmt.Errorf("marshal observation payload: %w", err)
		}

		if _, err := s.store.CreateObservation(ctx, sqlite.CreateObservationParams{
			ID:         observation.ObservationID,
			SiteID:     observation.SiteID,
			JobID:      optionalStringPointer(observation.JobID),
			Type:       observation.Type,
			Scope:      observation.Scope,
			ObservedAt: observation.ObservedAt,
			Payload:    payload,
		}); err != nil {
			return 0, err
		}

		if s.correlator != nil {
			if _, err := s.correlator.Correlate(ctx, observation); err != nil {
				return 0, err
			}
		}
	}

	ops.ObservationBatchesTotal.Add(1)
	ops.ObservationsAcceptedTotal.Add(int64(len(items)))

	return len(items), nil
}

func (s *observationService) ListRecent(ctx context.Context, limit int) ([]sqlite.Observation, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("observation")
	}

	return s.store.ListRecentObservations(ctx, limit)
}

func debugObservationsHandler(service *observationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "observation service unavailable")
			return
		}

		limit, err := observationLimit(r)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		records, err := service.ListRecent(r.Context(), limit)
		if err != nil {
			writeAdminError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{"observations": records})
	}
}

func observationLimit(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return 20, nil
	}

	limit, err := strconv.Atoi(raw)
	if err != nil || limit <= 0 {
		return 0, fmt.Errorf("limit is invalid")
	}

	if limit > 100 {
		limit = 100
	}

	return limit, nil
}

func optionalStringPointer(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}

	return &trimmed
}
