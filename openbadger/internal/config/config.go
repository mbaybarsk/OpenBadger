package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

type Config struct {
	Log      LoggingConfig  `envPrefix:"OPENBADGER_LOG_"`
	Server   ServerConfig   `envPrefix:"OPENBADGER_SERVER_"`
	Worker   WorkerConfig   `envPrefix:"OPENBADGER_WORKER_"`
	Database DatabaseConfig `envPrefix:"OPENBADGER_DATABASE_"`
}

type LoggingConfig struct {
	Level  string `env:"LEVEL" envDefault:"info"`
	Format string `env:"FORMAT" envDefault:"json"`
}

type ServerConfig struct {
	Address                 string        `env:"ADDRESS" envDefault:":8080"`
	ShutdownTimeout         time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"5s"`
	SchedulerInterval       time.Duration `env:"SCHEDULER_INTERVAL" envDefault:"1s"`
	AdminUsername           string        `env:"ADMIN_USERNAME"`
	AdminPassword           string        `env:"ADMIN_PASSWORD"`
	AdminSessionSecret      string        `env:"ADMIN_SESSION_SECRET"`
	AdminSessionTTL         time.Duration `env:"ADMIN_SESSION_TTL" envDefault:"12h"`
	CredentialEncryptionKey string        `env:"CREDENTIAL_ENCRYPTION_KEY"`
	ObservationRetention    time.Duration `env:"OBSERVATION_RETENTION" envDefault:"720h"`
}

type WorkerConfig struct {
	Concurrency  int           `env:"CONCURRENCY" envDefault:"2"`
	PollInterval time.Duration `env:"POLL_INTERVAL" envDefault:"1s"`
}

type DatabaseConfig struct {
	Path string `env:"PATH" envDefault:"./data/openbadger.db"`
}

func Load() (Config, error) {
	return LoadFromEnvironment(nil)
}

func LoadFromEnvironment(environment map[string]string) (Config, error) {
	var cfg Config

	options := env.Options{}
	if environment != nil {
		options.Environment = environment
	}

	if err := env.ParseWithOptions(&cfg, options); err != nil {
		return Config{}, fmt.Errorf("parse environment config: %w", err)
	}

	return cfg, nil
}

func (c Config) Validate(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "server":
		if strings.TrimSpace(c.Database.Path) == "" {
			return fmt.Errorf("database path is required for mode %q", mode)
		}

		if strings.TrimSpace(c.Server.AdminUsername) == "" {
			return fmt.Errorf("server admin username is required for mode %q", mode)
		}

		if c.Server.AdminPassword == "" {
			return fmt.Errorf("server admin password is required for mode %q", mode)
		}

		if strings.TrimSpace(c.Server.AdminSessionSecret) == "" {
			return fmt.Errorf("server admin session secret is required for mode %q", mode)
		}

		if strings.TrimSpace(c.Server.CredentialEncryptionKey) == "" {
			return fmt.Errorf("server credential encryption key is required for mode %q", mode)
		}

		if c.Server.ObservationRetention < 0 {
			return fmt.Errorf("server observation retention is invalid for mode %q", mode)
		}

		if c.Worker.Concurrency <= 0 {
			return fmt.Errorf("worker concurrency must be positive for mode %q", mode)
		}

		if c.Worker.PollInterval <= 0 {
			return fmt.Errorf("worker poll interval must be positive for mode %q", mode)
		}
	case "migrate":
		if strings.TrimSpace(c.Database.Path) == "" {
			return fmt.Errorf("database path is required for mode %q", mode)
		}
	}

	return nil
}
