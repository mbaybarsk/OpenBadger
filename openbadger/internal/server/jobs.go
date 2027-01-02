package server

import (
	"context"
	"net/http"
	"strings"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type jobStore interface {
	CreateJob(ctx context.Context, params sqlite.CreateJobParams) (jobtypes.Record, error)
	ListJobs(ctx context.Context, limit int) ([]jobtypes.Record, error)
	GetJobDetail(ctx context.Context, jobID string) (sqlite.JobDetail, error)
	JobSummaryCounts(ctx context.Context, jobIDs []string) (map[string]sqlite.JobSummaryCounts, error)
}

type jobService struct {
	store jobStore
}

func newJobService(store jobStore) *jobService {
	return &jobService{store: store}
}

func (s *jobService) CreateDebugJob(ctx context.Context, request jobtypes.DebugCreateRequest) (jobtypes.Record, error) {
	if s == nil || s.store == nil {
		return jobtypes.Record{}, errServiceUnavailable("job")
	}

	kind := strings.TrimSpace(request.Kind)
	if kind == "" {
		kind = "scan"
	}

	return s.store.CreateJob(ctx, sqlite.CreateJobParams{
		SiteID:     strings.TrimSpace(request.SiteID),
		Kind:       kind,
		Capability: strings.ToLower(strings.TrimSpace(request.Capability)),
		Payload:    append([]byte(nil), request.Payload...),
		Status:     jobtypes.StatusQueued,
	})
}

func (s *jobService) List(ctx context.Context, limit int) ([]jobtypes.Record, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("job")
	}

	return s.store.ListJobs(ctx, limit)
}

func (s *jobService) Detail(ctx context.Context, jobID string) (sqlite.JobDetail, error) {
	if s == nil || s.store == nil {
		return sqlite.JobDetail{}, errServiceUnavailable("job")
	}

	return s.store.GetJobDetail(ctx, jobID)
}

func (s *jobService) SummaryCounts(ctx context.Context, jobIDs []string) (map[string]sqlite.JobSummaryCounts, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("job")
	}

	return s.store.JobSummaryCounts(ctx, jobIDs)
}

func debugJobsHandler(service *jobService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "job service unavailable")
			return
		}

		var request jobtypes.DebugCreateRequest
		if err := decodeJSON(r, &request); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		job, err := service.CreateDebugJob(r.Context(), request)
		if err != nil {
			writeAdminError(w, err)
			return
		}

		writeJSON(w, http.StatusCreated, jobtypes.DebugCreateResponse{Job: job})
	}
}
