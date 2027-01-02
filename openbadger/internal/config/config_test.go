package config

import "testing"

func TestLoadFromEnvironmentDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := LoadFromEnvironment(map[string]string{})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}

	if cfg.Log.Level != "info" {
		t.Fatalf("Log.Level = %q, want %q", cfg.Log.Level, "info")
	}

	if cfg.Log.Format != "json" {
		t.Fatalf("Log.Format = %q, want %q", cfg.Log.Format, "json")
	}

	if cfg.Server.Address != ":8080" {
		t.Fatalf("Server.Address = %q, want %q", cfg.Server.Address, ":8080")
	}

	if cfg.Server.ShutdownTimeout.String() != "5s" {
		t.Fatalf("Server.ShutdownTimeout = %q, want %q", cfg.Server.ShutdownTimeout, "5s")
	}

	if cfg.Server.SchedulerInterval.String() != "1s" {
		t.Fatalf("Server.SchedulerInterval = %q, want %q", cfg.Server.SchedulerInterval, "1s")
	}

	if cfg.Server.AdminSessionTTL.String() != "12h0m0s" {
		t.Fatalf("Server.AdminSessionTTL = %q, want %q", cfg.Server.AdminSessionTTL, "12h0m0s")
	}

	if cfg.Server.ObservationRetention.String() != "720h0m0s" {
		t.Fatalf("Server.ObservationRetention = %q, want %q", cfg.Server.ObservationRetention, "720h0m0s")
	}

	if cfg.Worker.Concurrency != 2 {
		t.Fatalf("Worker.Concurrency = %d, want 2", cfg.Worker.Concurrency)
	}

	if cfg.Worker.PollInterval.String() != "1s" {
		t.Fatalf("Worker.PollInterval = %q, want %q", cfg.Worker.PollInterval, "1s")
	}

	if cfg.Database.Path != "./data/openbadger.db" {
		t.Fatalf("Database.Path = %q, want %q", cfg.Database.Path, "./data/openbadger.db")
	}
}

func TestLoadFromEnvironmentValues(t *testing.T) {
	t.Parallel()

	cfg, err := LoadFromEnvironment(map[string]string{
		"OPENBADGER_LOG_LEVEL":                        "debug",
		"OPENBADGER_LOG_FORMAT":                       "text",
		"OPENBADGER_SERVER_ADDRESS":                   ":9090",
		"OPENBADGER_SERVER_SHUTDOWN_TIMEOUT":          "12s",
		"OPENBADGER_SERVER_SCHEDULER_INTERVAL":        "2s",
		"OPENBADGER_SERVER_ADMIN_USERNAME":            "admin",
		"OPENBADGER_SERVER_ADMIN_PASSWORD":            "admin-password",
		"OPENBADGER_SERVER_ADMIN_SESSION_SECRET":      "session-secret",
		"OPENBADGER_SERVER_ADMIN_SESSION_TTL":         "8h",
		"OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"OPENBADGER_SERVER_OBSERVATION_RETENTION":     "168h",
		"OPENBADGER_WORKER_CONCURRENCY":               "4",
		"OPENBADGER_WORKER_POLL_INTERVAL":             "500ms",
		"OPENBADGER_DATABASE_PATH":                    "/var/lib/openbadger/openbadger.db",
	})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}

	if cfg.Server.Address != ":9090" {
		t.Fatalf("Server.Address = %q, want %q", cfg.Server.Address, ":9090")
	}
	if cfg.Worker.Concurrency != 4 {
		t.Fatalf("Worker.Concurrency = %d, want 4", cfg.Worker.Concurrency)
	}
	if cfg.Worker.PollInterval.String() != "500ms" {
		t.Fatalf("Worker.PollInterval = %q, want 500ms", cfg.Worker.PollInterval)
	}
	if cfg.Database.Path != "/var/lib/openbadger/openbadger.db" {
		t.Fatalf("Database.Path = %q, want /var/lib/openbadger/openbadger.db", cfg.Database.Path)
	}
}

func TestValidateServer(t *testing.T) {
	t.Parallel()

	emptyCfg, err := LoadFromEnvironment(map[string]string{})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}
	if err := emptyCfg.Validate("server"); err == nil {
		t.Fatal("Validate(server) returned nil error, want error for missing admin/encryption settings")
	}

	validCfg, err := LoadFromEnvironment(map[string]string{
		"OPENBADGER_DATABASE_PATH":                    "/tmp/openbadger.db",
		"OPENBADGER_SERVER_ADMIN_USERNAME":            "admin",
		"OPENBADGER_SERVER_ADMIN_PASSWORD":            "admin-password",
		"OPENBADGER_SERVER_ADMIN_SESSION_SECRET":      "session-secret",
		"OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}
	if err := validCfg.Validate("server"); err != nil {
		t.Fatalf("Validate(server) returned error: %v", err)
	}
}

func TestValidateMigrate(t *testing.T) {
	t.Parallel()

	cfg, err := LoadFromEnvironment(map[string]string{"OPENBADGER_DATABASE_PATH": " "})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}
	if err := cfg.Validate("migrate"); err == nil {
		t.Fatal("Validate(migrate) returned nil error, want error for empty database path")
	}

	defaultCfg, err := LoadFromEnvironment(map[string]string{})
	if err != nil {
		t.Fatalf("LoadFromEnvironment returned error: %v", err)
	}
	if err := defaultCfg.Validate("migrate"); err != nil {
		t.Fatalf("Validate(migrate) returned error: %v", err)
	}
}

func TestSSOConfigLoadAndValidate(t *testing.T) {
	t.Parallel()

	baseEnv := map[string]string{
		"OPENBADGER_DATABASE_PATH":                    "/tmp/openbadger.db",
		"OPENBADGER_SERVER_ADMIN_USERNAME":            "admin",
		"OPENBADGER_SERVER_ADMIN_PASSWORD":            "admin-password",
		"OPENBADGER_SERVER_ADMIN_SESSION_SECRET":      "session-secret",
		"OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"OPENBADGER_SERVER_PUBLIC_URL":                "https://openbadger.example.com",
		"OPENBADGER_SERVER_DISABLE_LOCAL_LOGIN":       "true",
		"OPENBADGER_SSO_ENABLED":                      "true",
		"OPENBADGER_SSO_PROVIDER":                     "entra",
		"OPENBADGER_SSO_SLUG":                         "entra",
		"OPENBADGER_SSO_TENANT_ID":                    "11111111-2222-3333-4444-555555555555",
		"OPENBADGER_SSO_CLIENT_ID":                    "client-123",
		"OPENBADGER_SSO_CLIENT_SECRET":                "secret-xyz",
		"OPENBADGER_SSO_ALLOWED_DOMAINS":              "example.com,corp.example.com",
		"OPENBADGER_SSO_ADMIN_GROUPS":                 "grp-admin",
		"OPENBADGER_SSO_DEFAULT_ROLE":                 "viewer",
	}

	cfg, err := LoadFromEnvironment(baseEnv)
	if err != nil {
		t.Fatalf("LoadFromEnvironment error: %v", err)
	}
	if err := cfg.Validate("server"); err != nil {
		t.Fatalf("Validate(server) error: %v", err)
	}
	if !cfg.Server.DisableLocalLogin || cfg.Server.PublicURL != "https://openbadger.example.com" {
		t.Fatalf("unexpected server SSO config: %+v", cfg.Server)
	}
	resolved, err := cfg.SSO.ToResolvedProvider()
	if err != nil {
		t.Fatalf("ToResolvedProvider error: %v", err)
	}
	if !resolved.ManagedByEnv || len(resolved.AllowedDomains) != 2 || resolved.DefaultRole != "viewer" {
		t.Fatalf("unexpected resolved provider: %+v", resolved.Provider)
	}

	// Invalid public URL
	badURL := map[string]string{}
	for k, v := range baseEnv {
		badURL[k] = v
	}
	badURL["OPENBADGER_SERVER_PUBLIC_URL"] = "ftp://invalid"
	cfgBadURL, _ := LoadFromEnvironment(badURL)
	if err := cfgBadURL.Validate("server"); err == nil {
		t.Fatal("expected error for invalid public URL")
	}

	// Invalid SSO config (missing client ID)
	badSSO := map[string]string{}
	for k, v := range baseEnv {
		badSSO[k] = v
	}
	badSSO["OPENBADGER_SSO_CLIENT_ID"] = ""
	cfgBadSSO, _ := LoadFromEnvironment(badSSO)
	if err := cfgBadSSO.Validate("server"); err == nil {
		t.Fatal("expected error for missing SSO client ID")
	}
}
