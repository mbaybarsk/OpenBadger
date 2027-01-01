package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/mbaybarsk/openbadger/internal/collector"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/version"
)

type workerStore interface {
	ClaimNextJob(ctx context.Context, now time.Time) (jobtypes.Record, error)
	CompleteJob(ctx context.Context, params sqlite.CompleteJobParams) (jobtypes.Record, error)
	ResetRunningJobs(ctx context.Context, now time.Time) (int64, error)
}

type observationIngester interface {
	Ingest(ctx context.Context, items []observations.Observation) (int, error)
}

type workerService struct {
	store    workerStore
	ingester observationIngester
	runners  collector.Registry
	now      func() time.Time
}

func newWorkerService(store workerStore, ingester observationIngester, runners collector.Registry, now func() time.Time) *workerService {
	if now == nil {
		now = time.Now
	}

	return &workerService{
		store:    store,
		ingester: ingester,
		runners:  runners,
		now:      now,
	}
}

func (w *workerService) Run(ctx context.Context, interval time.Duration, concurrency int, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	if w == nil || w.store == nil {
		return errServiceUnavailable("worker")
	}

	if interval <= 0 {
		interval = time.Second
	}

	if concurrency <= 0 {
		concurrency = 1
	}

	if resetCount, err := w.store.ResetRunningJobs(ctx, w.now().UTC()); err != nil {
		return fmt.Errorf("reset stale running jobs: %w", err)
	} else if resetCount > 0 {
		logger.Warn("reset interrupted running jobs on startup", "count", resetCount)
	}

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		workerLogger := logger.With("worker_id", i+1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.loop(ctx, interval, workerLogger)
		}()
	}

	wg.Wait()
	return nil
}

func (w *workerService) loop(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	for {
		if ctx.Err() != nil {
			return
		}

		worked, err := w.RunOnce(ctx, logger)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn("worker iteration failed", "error", err)
		}

		if worked {
			continue
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (w *workerService) RunOnce(ctx context.Context, logger *slog.Logger) (bool, error) {
	if logger == nil {
		logger = slog.Default()
	}

	if w == nil || w.store == nil {
		return false, errServiceUnavailable("worker")
	}

	job, err := w.store.ClaimNextJob(ctx, w.now().UTC())
	if err != nil {
		if errors.Is(err, jobtypes.ErrNoQueuedJob) {
			return false, nil
		}
		return false, fmt.Errorf("claim next job: %w", err)
	}

	logger.Info("claimed job", "job_id", job.ID, "capability", job.Capability, "kind", job.Kind, "site_id", job.SiteID)

	runner := w.runners.Select(job)
	if runner == nil {
		return true, w.failJob(ctx, job.ID, fmt.Errorf("unsupported job capability %q", job.Capability), logger)
	}

	results, err := runner.Run(ctx, collector.RunRequest{
		Job:     job,
		SiteID:  job.SiteID,
		Version: version.Version,
	})
	if err != nil {
		return true, w.failJob(ctx, job.ID, fmt.Errorf("run scan job: %w", err), logger)
	}

	if len(results) > 0 && w.ingester != nil {
		accepted, err := w.ingester.Ingest(ctx, results)
		if err != nil {
			return true, w.failJob(ctx, job.ID, fmt.Errorf("ingest observations: %w", err), logger)
		}
		logger.Info("ingested observations", "job_id", job.ID, "count", accepted)
	}

	if _, err := w.store.CompleteJob(ctx, sqlite.CompleteJobParams{
		JobID:  job.ID,
		Status: jobtypes.StatusSuccess,
		Now:    w.now().UTC(),
	}); err != nil {
		return true, fmt.Errorf("complete job %q: %w", job.ID, err)
	}

	logger.Info("completed job", "job_id", job.ID, "status", jobtypes.StatusSuccess)
	return true, nil
}

func (w *workerService) failJob(ctx context.Context, jobID string, runErr error, logger *slog.Logger) error {
	summary := strings.TrimSpace(runErr.Error())
	if len(summary) > 240 {
		summary = summary[:240]
	}

	if _, err := w.store.CompleteJob(ctx, sqlite.CompleteJobParams{
		JobID:        jobID,
		Status:       jobtypes.StatusFailed,
		ErrorSummary: summary,
		Now:          w.now().UTC(),
	}); err != nil {
		return fmt.Errorf("%w: mark job failed: %v", runErr, err)
	}

	logger.Warn("job failed", "job_id", jobID, "error", summary)
	return nil
}
