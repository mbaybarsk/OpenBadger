package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbaybarsk/openbadger/internal/config"
)

func TestParseArgsDefaultsToServerMode(t *testing.T) {
	t.Parallel()

	cmd, err := parseArgs(nil)
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}

	if cmd.mode != modeServer {
		t.Fatalf("mode = %q, want %q", cmd.mode, modeServer)
	}
}

func TestParseArgsAcceptsKnownMode(t *testing.T) {
	t.Parallel()

	cmd, err := parseArgs([]string{"server"})
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}

	if cmd.mode != modeServer {
		t.Fatalf("mode = %q, want %q", cmd.mode, modeServer)
	}
}

func TestParseArgsAcceptsMigrateMode(t *testing.T) {
	t.Parallel()

	cmd, err := parseArgs([]string{"migrate"})
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}

	if cmd.mode != modeMigrate {
		t.Fatalf("mode = %q, want %q", cmd.mode, modeMigrate)
	}
}

func TestParseArgsSupportsVersionFlag(t *testing.T) {
	t.Parallel()

	cmd, err := parseArgs([]string{"--version"})
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}

	if !cmd.showVersion {
		t.Fatal("showVersion = false, want true")
	}
}

func TestParseArgsRejectsUnknownMode(t *testing.T) {
	t.Parallel()

	_, err := parseArgs([]string{"unknown"})
	if err == nil {
		t.Fatal("parseArgs returned nil error, want error")
	}

	if !strings.Contains(err.Error(), "unknown mode") {
		t.Fatalf("error = %q, want to contain %q", err.Error(), "unknown mode")
	}
}

func TestRunPrintsVersion(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := run(context.Background(), []string{"--version"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run returned error: %v", err)
	}

	if got := stdout.String(); !strings.Contains(got, "openbadger dev") {
		t.Fatalf("stdout = %q, want version output", got)
	}

	if got := stderr.String(); got != "" {
		t.Fatalf("stderr = %q, want empty", got)
	}
}

func TestParseArgsMCPMode(t *testing.T) {
	t.Parallel()

	cmd, err := parseArgs([]string{
		"mcp",
		"--url", "http://127.0.0.1:8080",
		"--token", "ob_live_test",
		"--database", "/tmp/test.db",
		"--read-only",
		"--insecure-tls",
	})
	if err != nil {
		t.Fatalf("parseArgs(mcp) returned error: %v", err)
	}
	if cmd.mode != modeMCP {
		t.Fatalf("mode = %q, want %q", cmd.mode, modeMCP)
	}
	if !cmd.mcp.urlSet || cmd.mcp.url != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected url option: %+v", cmd.mcp)
	}
	if !cmd.mcp.tokenSet || cmd.mcp.token != "ob_live_test" {
		t.Fatalf("unexpected token option: %+v", cmd.mcp)
	}
	if !cmd.mcp.databaseSet || cmd.mcp.database != "/tmp/test.db" {
		t.Fatalf("unexpected database option: %+v", cmd.mcp)
	}
	if !cmd.mcp.readOnlySet || !cmd.mcp.readOnly {
		t.Fatalf("expected read-only=true: %+v", cmd.mcp)
	}
	if !cmd.mcp.insecureTLSSet || !cmd.mcp.insecureTLS {
		t.Fatalf("expected insecure-tls=true: %+v", cmd.mcp)
	}

	helpCmd, err := parseArgs([]string{"mcp", "--help"})
	if err != nil || !helpCmd.showUsage {
		t.Fatalf("parseArgs(mcp --help) = (%+v, %v), want showUsage=true", helpCmd, err)
	}
}

func TestConfigValidateMCPDoesNotRequireAdminSecrets(t *testing.T) {
	t.Parallel()

	cfg := config.Config{
		Database: config.DatabaseConfig{Path: "./data/openbadger.db"},
	}
	if err := cfg.Validate(modeMCP); err != nil {
		t.Fatalf("Validate(mcp) with database failed: %v", err)
	}

	remoteCfg := config.Config{
		MCP: config.MCPConfig{URL: "http://127.0.0.1:8080"},
	}
	if err := remoteCfg.Validate(modeMCP); err != nil {
		t.Fatalf("Validate(mcp) with URL failed: %v", err)
	}
}

func TestRunMCPStdioDirectSQLite(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "cli-mcp.db")
	stdin := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n")
	var stdout, stderr bytes.Buffer

	if err := runWithIO(context.Background(), []string{"mcp", "--database", dbPath, "--read-only"}, stdin, &stdout, &stderr); err != nil {
		t.Fatalf("runWithIO(mcp) error: %v", err)
	}
	if !strings.Contains(stdout.String(), `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}
}
