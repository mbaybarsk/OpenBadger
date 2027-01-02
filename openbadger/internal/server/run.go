package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/collector"
	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

func Run(ctx context.Context, cfg config.ServerConfig, ssoCfg config.SSOConfig, workerCfg config.WorkerConfig, database config.DatabaseConfig, logger *slog.Logger) error {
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
	alertSvc := newAlertService(repository, logger.With("component", "alerts"))
	scheduler := newSchedulerService(repository, nil).
		WithObservationRetention(cfg.ObservationRetention).
		WithOfflineChecker(alertSvc)
	observationSvc := newObservationService(repository).WithEventRecorder(alertSvc)
	worker := newWorkerService(repository, observationSvc, collector.NewDefaultRegistry(), nil)

	warnInsecureStartupConfig(cfg, logger)

	assetSvc := newAssetService(repository)
	adminAuthSvc := newAdminAuthService(cfg.AdminUsername, cfg.AdminPassword, cfg.AdminSessionSecret, cfg.AdminSessionTTL, nil).
		WithTrustProxyHeaders(cfg.TrustProxyHeaders)
	localUserSvc := newLocalUserService(repository, nil)
	if err := localUserSvc.EnsureBootstrapAdmin(ctx, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		return fmt.Errorf("bootstrap local admin user: %w", err)
	}
	ssoSvc := newSSOService(repository, ssoCfg, adminAuthSvc, cfg.PublicURL, cfg.DisableLocalLogin, nil).
		WithTrustProxyHeaders(cfg.TrustProxyHeaders)
	httpServer := &http.Server{
		Addr:              cfg.Address,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		Handler: newHandler(HandlerOptions{
			JobService:               newJobService(repository),
			ObservationService:       observationSvc,
			AssetService:             assetSvc,
			AlertService:             alertSvc,
			SiteService:              newSiteService(repository),
			TargetRangeService:       newTargetRangeService(repository),
			CredentialProfileService: newCredentialProfileService(repository),
			ScanProfileService:       newScanProfileService(repository),
			ScheduleService:          newScheduleService(repository),
			AdminAuthService:         adminAuthSvc,
			LocalUserService:         localUserSvc,
			SSOService:               ssoSvc,
			APITokenService:          newAPITokenService(repository),
			TopologyService:          newTopologyService(assetSvc, repository),
			BackupService:            newBackupService(repository, database.Path),
			MetricsStore:             repository,
			ReadinessCheck:           db.PingContext,
			PublicURL:                cfg.PublicURL,
			TrustProxyHeaders:        cfg.TrustProxyHeaders,
			EnableDebugEndpoints:     cfg.EnableDebugEndpoints,
			MetricsPublic:            cfg.MetricsPublic,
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

func warnInsecureStartupConfig(cfg config.ServerConfig, logger *slog.Logger) {
	if logger == nil {
		return
	}

	const exampleEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if strings.TrimSpace(cfg.CredentialEncryptionKey) == exampleEncryptionKey {
		logger.Warn("OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY is set to the example placeholder value; generate a unique key with 'openssl rand -base64 32'")
	}

	sessionSecret := strings.TrimSpace(cfg.AdminSessionSecret)
	switch strings.ToLower(sessionSecret) {
	case "change-me", "change-me-session-secret", "dev-local-session-secret-change-me":
		logger.Warn("OPENBADGER_SERVER_ADMIN_SESSION_SECRET is set to a placeholder value; configure a strong random secret before production use")
	default:
		if len(sessionSecret) < 16 {
			logger.Warn("OPENBADGER_SERVER_ADMIN_SESSION_SECRET is shorter than 16 characters; use a stronger random secret")
		}
	}

	switch strings.ToLower(strings.TrimSpace(cfg.AdminPassword)) {
	case "change-me", "change-me-admin-password", "admin", "password":
		logger.Warn("OPENBADGER_SERVER_ADMIN_PASSWORD is set to a common/placeholder value; change the administrator password immediately")
	}
}
