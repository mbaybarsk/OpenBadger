package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/mbaybarsk/openbadger/internal/auth/sso"
)

type Config struct {
	Log      LoggingConfig  `envPrefix:"OPENBADGER_LOG_"`
	Server   ServerConfig   `envPrefix:"OPENBADGER_SERVER_"`
	SSO      SSOConfig      `envPrefix:"OPENBADGER_SSO_"`
	Worker   WorkerConfig   `envPrefix:"OPENBADGER_WORKER_"`
	Database DatabaseConfig `envPrefix:"OPENBADGER_DATABASE_"`
	MCP      MCPConfig      `envPrefix:"OPENBADGER_MCP_"`
}

type MCPConfig struct {
	URL         string `env:"URL"`
	Token       string `env:"TOKEN"`
	ReadOnly    bool   `env:"READ_ONLY" envDefault:"false"`
	InsecureTLS bool   `env:"INSECURE_TLS" envDefault:"false"`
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
	EnableDebugEndpoints    bool          `env:"DEBUG_ENDPOINTS" envDefault:"false"`
	MetricsPublic           bool          `env:"METRICS_PUBLIC" envDefault:"false"`
	PublicURL               string        `env:"PUBLIC_URL"`
	TrustProxyHeaders       bool          `env:"TRUST_PROXY_HEADERS" envDefault:"false"`
	DisableLocalLogin       bool          `env:"DISABLE_LOCAL_LOGIN" envDefault:"false"`
}

type SSOConfig struct {
	Enabled        bool     `env:"ENABLED" envDefault:"false"`
	Provider       string   `env:"PROVIDER" envDefault:"oidc"`
	Slug           string   `env:"SLUG" envDefault:"sso"`
	Name           string   `env:"NAME"`
	IssuerURL      string   `env:"ISSUER_URL"`
	TenantID       string   `env:"TENANT_ID"`
	ClientID       string   `env:"CLIENT_ID"`
	ClientSecret   string   `env:"CLIENT_SECRET"`
	Scopes         []string `env:"SCOPES" envSeparator:","`
	GroupsClaim    string   `env:"GROUPS_CLAIM" envDefault:"groups"`
	AllowedDomains []string `env:"ALLOWED_DOMAINS" envSeparator:","`
	AllowedEmails  []string `env:"ALLOWED_EMAILS" envSeparator:","`
	AllowedGroups  []string `env:"ALLOWED_GROUPS" envSeparator:","`
	AdminGroups    []string `env:"ADMIN_GROUPS" envSeparator:","`
	DefaultRole    string   `env:"DEFAULT_ROLE" envDefault:"admin"`
}

func (s SSOConfig) ToResolvedProvider() (sso.ResolvedProvider, error) {
	providerType := sso.NormalizeProviderType(s.Provider)
	if providerType == "" {
		return sso.ResolvedProvider{}, fmt.Errorf("sso provider %q is invalid", s.Provider)
	}
	name := strings.TrimSpace(s.Name)
	if name == "" {
		name = sso.ProviderTypeLabel(providerType)
	}
	req := sso.CreateProviderRequest{
		Slug:           s.Slug,
		ProviderType:   providerType,
		Name:           name,
		Enabled:        s.Enabled,
		IssuerURL:      s.IssuerURL,
		TenantID:       s.TenantID,
		ClientID:       s.ClientID,
		ClientSecret:   s.ClientSecret,
		Scopes:         s.Scopes,
		GroupsClaim:    s.GroupsClaim,
		AllowedDomains: s.AllowedDomains,
		AllowedEmails:  s.AllowedEmails,
		AllowedGroups:  s.AllowedGroups,
		AdminGroups:    s.AdminGroups,
		DefaultRole:    s.DefaultRole,
	}
	if err := sso.ValidateCreateRequest(req); err != nil {
		return sso.ResolvedProvider{}, err
	}
	groupsClaim := strings.TrimSpace(s.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = sso.DefaultGroupsClaim
	}
	return sso.ResolvedProvider{
		Provider: sso.Provider{
			ID:              "env:" + sso.NormalizeSlug(s.Slug, providerType),
			Slug:            sso.NormalizeSlug(s.Slug, providerType),
			ProviderType:    providerType,
			Name:            name,
			Enabled:         s.Enabled,
			IssuerURL:       sso.EffectiveIssuerURL(providerType, s.IssuerURL, s.TenantID),
			TenantID:        strings.TrimSpace(s.TenantID),
			ClientID:        strings.TrimSpace(s.ClientID),
			HasClientSecret: strings.TrimSpace(s.ClientSecret) != "",
			Scopes:          sso.NormalizeScopes(providerType, s.Scopes),
			GroupsClaim:     groupsClaim,
			AllowedDomains:  sso.NormalizeStringList(s.AllowedDomains),
			AllowedEmails:   sso.NormalizeStringList(s.AllowedEmails),
			AllowedGroups:   sso.NormalizeStringList(s.AllowedGroups),
			AdminGroups:     sso.NormalizeStringList(s.AdminGroups),
			DefaultRole:     sso.NormalizeRole(s.DefaultRole),
			ManagedByEnv:    true,
		},
		ClientSecret: s.ClientSecret,
	}, nil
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

		if pubURL := strings.TrimSpace(c.Server.PublicURL); pubURL != "" {
			parsed, err := url.Parse(pubURL)
			if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				return fmt.Errorf("server public URL %q is invalid (must be http:// or https://)", pubURL)
			}
		}

		if c.SSO.Enabled {
			if _, err := c.SSO.ToResolvedProvider(); err != nil {
				return fmt.Errorf("sso config is invalid for mode %q: %w", mode, err)
			}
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
	case "mcp":
		if strings.TrimSpace(c.MCP.URL) == "" && strings.TrimSpace(c.Database.Path) == "" {
			return fmt.Errorf("database path or mcp url is required for mode %q", mode)
		}
	}

	return nil
}
