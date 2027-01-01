package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"sort"
	"strings"

	"github.com/mbaybarsk/openbadger/migrations"
)

type Migration struct {
	Version string
	SQL     string
}

func ApplyMigrations(ctx context.Context, db *sql.DB, logger *slog.Logger) (int, error) {
	return ApplyMigrationsFromFS(ctx, db, migrations.Files, logger)
}

func ApplyMigrationsFromFS(ctx context.Context, db *sql.DB, files fs.FS, logger *slog.Logger) (int, error) {
	if db == nil {
		return 0, fmt.Errorf("database handle is required")
	}

	if logger == nil {
		logger = slog.Default()
	}

	items, err := LoadMigrations(files)
	if err != nil {
		return 0, err
	}

	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
		)
	`); err != nil {
		return 0, fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	appliedSet, err := listAppliedMigrations(ctx, db)
	if err != nil {
		return 0, err
	}

	appliedCount := 0
	for _, migration := range items {
		if appliedSet[migration.Version] {
			continue
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return appliedCount, fmt.Errorf("begin migration %q: %w", migration.Version, err)
		}

		if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
			_ = tx.Rollback()
			return appliedCount, fmt.Errorf("execute migration %q: %w", migration.Version, err)
		}

		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES (?)`, migration.Version); err != nil {
			_ = tx.Rollback()
			return appliedCount, fmt.Errorf("record migration %q: %w", migration.Version, err)
		}

		if err := tx.Commit(); err != nil {
			return appliedCount, fmt.Errorf("commit migration %q: %w", migration.Version, err)
		}

		logger.Info("applied migration", "version", migration.Version)
		appliedCount++
	}

	return appliedCount, nil
}

func LoadMigrations(files fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations directory: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		names = append(names, entry.Name())
	}

	sort.Strings(names)

	result := make([]Migration, 0, len(names))
	for _, name := range names {
		content, err := fs.ReadFile(files, path.Join(".", name))
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", name, err)
		}

		result = append(result, Migration{
			Version: strings.TrimSuffix(name, ".sql"),
			SQL:     string(content),
		})
	}

	return result, nil
}

func listAppliedMigrations(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[string]bool)
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("scan migration version: %w", err)
		}
		applied[version] = true
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate applied migrations: %w", err)
	}

	return applied, nil
}
