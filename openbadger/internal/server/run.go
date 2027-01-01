package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/mbaybarsk/openbadger/internal/collector"
	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func Run(ctx context.Context, cfg config.ServerConfig, workerCfg config.WorkerConfig, database config.DatabaseConfig, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	db, err := sqlite.Open(ctx, database.Path)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()

	if _, err := sqlite.ApplyMigrations(ctx, db, logger); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	secretBox, err := credentials.NewSecretBox(cfg.CredentialEncryptionKey)
	if err != nil {
		return fmt.Errorf("create credential secret box: %w", err)
	}

	repository := sqlite.NewRepositoryWithOptions(db, sqlite.RepositoryOptions{SecretBox: secretBox})
	scheduler := newSchedulerService(repository, nil).WithObservationRetention(cfg.ObservationRetention)
	observationSvc := newObservationService(repository)
	worker := newWorkerService(repository, observationSvc, collector.NewDefaultRegistry(), nil)

	httpServer := &http.Server{
		Addr: cfg.Address,
		Handler: newHandler(HandlerOptions{
			JobService:               newJobService(repository),
			ObservationService:       observationSvc,
			AssetService:             newAssetService(repository),
			TargetRangeService:       newTargetRangeService(repository),
			CredentialProfileService: newCredentialProfileService(repository),
			ScanProfileService:       newScanProfileService(repository),
			ScheduleService:          newScheduleService(repository),
			AdminAuthService:         newAdminAuthService(cfg.AdminUsername, cfg.AdminPassword, cfg.AdminSessionSecret, cfg.AdminSessionTTL, nil),
		}),
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	httpErrCh := make(chan error, 1)
	schedulerErrCh := make(chan error, 1)
	workerErrCh := make(chan error, 1)

	go func() {
		logger.Info("starting monolith server", "address", cfg.Address, "database_path", database.Path)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErrCh <- fmt.Errorf("listen and serve: %w", err)
			return
		}

		httpErrCh <- nil
	}()

	go func() {
		schedulerErrCh <- scheduler.Run(runCtx, cfg.SchedulerInterval, logger.With("component", "scheduler"))
	}()

	go func() {
		workerErrCh <- worker.Run(runCtx, workerCfg.PollInterval, workerCfg.Concurrency, logger.With("component", "worker"))
	}()

	shutdownHTTP := func() error {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout(cfg.ShutdownTimeout))
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}

	select {
	case <-ctx.Done():
		logger.Info("stopping monolith server", "reason", ctx.Err())
		cancelRun()

		if err := shutdownHTTP(); err != nil {
			return fmt.Errorf("shutdown server: %w", err)
		}

		httpErr := <-httpErrCh
		schedulerErr := <-schedulerErrCh
		workerErr := <-workerErrCh
		if httpErr != nil {
			return httpErr
		}
		if schedulerErr != nil {
			return schedulerErr
		}
		return workerErr
	case err := <-httpErrCh:
		cancelRun()
		<-schedulerErrCh
		<-workerErrCh
		return err
	case err := <-schedulerErrCh:
		cancelRun()
		if shutdownErr := shutdownHTTP(); shutdownErr != nil {
			return fmt.Errorf("shutdown server after scheduler error: %w", shutdownErr)
		}
		<-httpErrCh
		<-workerErrCh
		return err
	case err := <-workerErrCh:
		cancelRun()
		if shutdownErr := shutdownHTTP(); shutdownErr != nil {
			return fmt.Errorf("shutdown server after worker error: %w", shutdownErr)
		}
		<-httpErrCh
		<-schedulerErrCh
		return err
	}
}

func shutdownTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 5 * time.Second
	}

	return timeout
}
