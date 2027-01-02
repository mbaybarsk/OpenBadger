package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/logging"
	"github.com/mbaybarsk/openbadger/internal/mcp"
	"github.com/mbaybarsk/openbadger/internal/server"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/version"
)

const (
	modeServer  = "server"
	modeMigrate = "migrate"
	modeMCP     = "mcp"
)

type mcpCLIOptions struct {
	url            string
	urlSet         bool
	token          string
	tokenSet       bool
	database       string
	databaseSet    bool
	readOnly       bool
	readOnlySet    bool
	insecureTLS    bool
	insecureTLSSet bool
}

type command struct {
	mode        string
	showUsage   bool
	showVersion bool
	mcp         mcpCLIOptions
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runWithIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return runWithIO(ctx, args, strings.NewReader(""), stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd, err := parseArgs(args)
	if err != nil {
		return err
	}

	if cmd.showUsage {
		_, err := fmt.Fprintln(stdout, usage())
		return err
	}

	if cmd.showVersion {
		_, err := fmt.Fprintf(stdout, "%s %s\n", version.Name, version.Version)
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	if cmd.mode == modeMCP {
		if cmd.mcp.urlSet {
			cfg.MCP.URL = cmd.mcp.url
		}
		if cmd.mcp.tokenSet {
			cfg.MCP.Token = cmd.mcp.token
		}
		if cmd.mcp.databaseSet {
			cfg.Database.Path = cmd.mcp.database
		}
		if cmd.mcp.readOnlySet {
			cfg.MCP.ReadOnly = cmd.mcp.readOnly
		}
		if cmd.mcp.insecureTLSSet {
			cfg.MCP.InsecureTLS = cmd.mcp.insecureTLS
		}
	}

	if err := cfg.Validate(cmd.mode); err != nil {
		return fmt.Errorf("validate config: %w", err)
	}

	logger, err := logging.New(cfg.Log, stderr)
	if err != nil {
		return fmt.Errorf("create logger: %w", err)
	}

	logger = logger.With("service", version.Name, "version", version.Version, "mode", cmd.mode)
	slog.SetDefault(logger)

	switch cmd.mode {
	case modeServer:
		return server.Run(ctx, cfg.Server, cfg.SSO, cfg.Worker, cfg.Database, logger)
	case modeMigrate:
		return runMigrate(ctx, cfg.Database, logger)
	case modeMCP:
		if strings.TrimSpace(cfg.MCP.URL) != "" {
			return mcp.ServeStdioBridge(ctx, stdin, stdout, mcp.BridgeConfig{
				BaseURL:     cfg.MCP.URL,
				Token:       cfg.MCP.Token,
				InsecureTLS: cfg.MCP.InsecureTLS,
			})
		}
		return server.RunMCPStdio(ctx, cfg.Database, cfg.Server.CredentialEncryptionKey, cfg.MCP.ReadOnly, stdin, stdout, logger)
	default:
		return fmt.Errorf("unsupported mode %q", cmd.mode)
	}
}

func parseArgs(args []string) (command, error) {
	fs := flag.NewFlagSet(version.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return command{showUsage: true}, nil
		}

		return command{}, fmt.Errorf("%w\n\n%s", err, usage())
	}

	if *showVersion {
		return command{showVersion: true}, nil
	}

	if fs.NArg() == 0 {
		return command{mode: modeServer}, nil
	}

	mode := strings.ToLower(fs.Arg(0))
	if mode == modeMCP {
		opts, showHelp, err := parseMCPArgs(fs.Args()[1:])
		if err != nil {
			return command{}, fmt.Errorf("%w\n\n%s", err, usage())
		}
		if showHelp {
			return command{showUsage: true}, nil
		}
		return command{mode: modeMCP, mcp: opts}, nil
	}

	if fs.NArg() != 1 {
		return command{}, fmt.Errorf("expected at most one mode\n\n%s", usage())
	}

	switch mode {
	case modeServer, modeMigrate:
		return command{mode: mode}, nil
	default:
		return command{}, fmt.Errorf("unknown mode %q\n\n%s", mode, usage())
	}
}

func parseMCPArgs(args []string) (mcpCLIOptions, bool, error) {
	var opts mcpCLIOptions
	fs := flag.NewFlagSet(version.Name+" mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&opts.url, "url", "", "remote OpenBadger base URL or /mcp endpoint (stdio bridge mode)")
	fs.StringVar(&opts.token, "token", "", "API Bearer token for remote /mcp endpoint")
	fs.StringVar(&opts.database, "database", "", "SQLite database path for direct local stdio mode")
	fs.BoolVar(&opts.readOnly, "read-only", false, "disable admin/write MCP tools in direct local stdio mode")
	fs.BoolVar(&opts.insecureTLS, "insecure-tls", false, "skip TLS verification when connecting to a remote HTTPS /mcp endpoint")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return mcpCLIOptions{}, true, nil
		}
		return mcpCLIOptions{}, false, err
	}

	if fs.NArg() > 0 {
		return mcpCLIOptions{}, false, fmt.Errorf("unexpected arguments for mcp mode: %s", strings.Join(fs.Args(), " "))
	}

	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			opts.urlSet = true
		case "token":
			opts.tokenSet = true
		case "database":
			opts.databaseSet = true
		case "read-only":
			opts.readOnlySet = true
		case "insecure-tls":
			opts.insecureTLSSet = true
		}
	})

	return opts, false, nil
}

func runMigrate(ctx context.Context, cfg config.DatabaseConfig, logger *slog.Logger) error {
	logger.Info("starting mode", "database_path", cfg.Path)

	db, err := sqlite.Open(ctx, cfg.Path)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()

	applied, err := sqlite.ApplyMigrations(ctx, db, logger)
	if err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	logger.Info("migrate completed", "applied", applied)
	return nil
}

func usage() string {
	return `Usage: openbadger [--version] [mode] [options]

Modes:
  server     start the monolithic server, scheduler, and scan worker (default)
  migrate    run database migrations
  mcp        run an MCP server over stdio (direct local SQLite or remote /mcp bridge)

MCP Options:
  --url URL          remote OpenBadger URL or /mcp endpoint (env: OPENBADGER_MCP_URL)
  --token TOKEN      Bearer API token for remote /mcp (env: OPENBADGER_MCP_TOKEN)
  --database PATH    SQLite DB path for direct local mode (env: OPENBADGER_DATABASE_PATH)
  --read-only        expose only read-only MCP tools in direct mode (env: OPENBADGER_MCP_READ_ONLY)
  --insecure-tls     skip TLS verification for remote HTTPS (env: OPENBADGER_MCP_INSECURE_TLS)`
}
