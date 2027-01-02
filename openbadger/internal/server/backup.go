package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type backupStore interface {
	BackupToFile(ctx context.Context, destPath string) error
}

type DatabaseInfo struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SizeHuman string `json:"size_human"`
	IsMemory  bool   `json:"is_memory"`
}

type backupService struct {
	store        backupStore
	databasePath string
}

func newBackupService(store backupStore, databasePath string) *backupService {
	return &backupService{
		store:        store,
		databasePath: strings.TrimSpace(databasePath),
	}
}

func (s *backupService) DatabaseInfo() DatabaseInfo {
	if s == nil {
		return DatabaseInfo{}
	}
	info := DatabaseInfo{
		Path:     s.databasePath,
		IsMemory: s.databasePath == "" || s.databasePath == ":memory:" || strings.HasPrefix(s.databasePath, "file::memory:"),
	}
	if !info.IsMemory {
		var total int64
		if st, err := os.Stat(s.databasePath); err == nil {
			total += st.Size()
		}
		if st, err := os.Stat(s.databasePath + "-wal"); err == nil {
			total += st.Size()
		}
		info.SizeBytes = total
		info.SizeHuman = formatByteSize(total)
	} else {
		info.SizeHuman = "In-memory"
	}
	return info
}

func (s *backupService) WriteBackupResponse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s == nil || s.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "backup service unavailable")
		return
	}

	tmpDir, err := os.MkdirTemp("", "openbadger-backup-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create backup temp directory")
		return
	}
	defer os.RemoveAll(tmpDir)

	backupPath := filepath.Join(tmpDir, "backup.db")
	if err := s.store.BackupToFile(r.Context(), backupPath); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("backup failed: %v", err))
		return
	}

	f, err := os.Open(backupPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read backup file")
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to inspect backup file")
		return
	}

	filename := fmt.Sprintf("openbadger-backup-%s.db", time.Now().UTC().Format("2006-01-02-150405"))
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", st.Size()))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func formatByteSize(bytes int64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}
