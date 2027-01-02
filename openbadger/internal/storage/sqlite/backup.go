package sqlite

import (
	"context"
	"fmt"
	"strings"
)

func (r *Repository) BackupToFile(ctx context.Context, destPath string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	trimmed := strings.TrimSpace(destPath)
	if trimmed == "" {
		return fmt.Errorf("backup destination path is required")
	}

	if _, err := r.db.ExecContext(ctx, `VACUUM INTO ?`, trimmed); err != nil {
		return fmt.Errorf("vacuum sqlite backup: %w", err)
	}

	return nil
}
