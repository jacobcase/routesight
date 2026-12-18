// Package eventlog implements rotating 0600 JSONL log writers and the
// gotail/v2-backed VictoriaLogs JSON-lines forwarder (docs/design.md §Event log).
package eventlog

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// RotatingWriter is a goroutine-safe 0600 JSONL rotating file writer using
// lumberjack-compatible backup naming (<stem>-YYYY-MM-DDTHH-MM-SS.mmm<ext>)
// so gotail/v2 tail.Lumberjack enumerates backups oldest-first cleanly.
type RotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	f          *os.File
	size       int64
	closed     bool
	now        func() time.Time
}

// RotatingOptions configures a RotatingWriter.
type RotatingOptions struct {
	Path       string
	MaxSizeMB  int // defaults to 64 MiB
	MaxBackups int // defaults to 5
}

// NewRotatingWriter opens or creates the active JSONL file with mode 0600.
func NewRotatingWriter(opts RotatingOptions) (*RotatingWriter, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("eventlog path is required")
	}
	maxMB := opts.MaxSizeMB
	if maxMB <= 0 {
		maxMB = 64
	}
	maxBackups := opts.MaxBackups
	if maxBackups <= 0 {
		maxBackups = 4
	}
	if err := os.MkdirAll(filepath.Dir(opts.Path), 0o700); err != nil {
		return nil, err
	}
	w := &RotatingWriter{
		path:       opts.Path,
		maxBytes:   int64(maxMB) * 1024 * 1024,
		maxBackups: maxBackups,
		now:        time.Now,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *RotatingWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f = f
	w.size = st.Size()
	return nil
}

// Write appends p, rotating before writing if the active file would exceed maxBytes.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// Sync flushes the active file descriptor to disk.
func (w *RotatingWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	return w.f.Sync()
}

// Rotate forces a rotation of the current file.
func (w *RotatingWriter) Rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	return w.rotateLocked()
}

func (w *RotatingWriter) rotateLocked() error {
	if w.f != nil {
		_ = w.f.Sync()
		_ = w.f.Close()
		w.f = nil
	}
	dir := filepath.Dir(w.path)
	base := filepath.Base(w.path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	ts := w.now().UTC().Format("2006-01-02T15-04-05")
	backupPath := filepath.Join(dir, fmt.Sprintf("%s-%s%s", stem, ts, ext))
	// Avoid collisions on rapid rotation in tests by advancing timestamp seconds.
	for i := 1; i < 100; i++ {
		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			break
		}
		ts = w.now().UTC().Add(time.Duration(i) * time.Second).Format("2006-01-02T15-04-05")
		backupPath = filepath.Join(dir, fmt.Sprintf("%s-%s%s", stem, ts, ext))
	}
	if err := os.Rename(w.path, backupPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	w.pruneBackupsLocked(dir, stem, ext)
	return w.openLocked()
}

func (w *RotatingWriter) pruneBackupsLocked(dir, stem, ext string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := stem + "-"
	var backups []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && isValidRotatingBackup(name, prefix, ext) {
			backups = append(backups, filepath.Join(dir, name))
		}
	}
	slices.Sort(backups)
	for len(backups) > w.maxBackups {
		_ = os.Remove(backups[0])
		backups = backups[1:]
	}
}

func isValidRotatingBackup(name, prefix, ext string) bool {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ext) {
		return false
	}
	ts := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
	if len(ts) != 19 {
		return false
	}
	_, err := time.Parse("2006-01-02T15-04-05", ts)
	return err == nil
}

// Close syncs and closes the active log file.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.f == nil {
		return nil
	}
	_ = w.f.Sync()
	err := w.f.Close()
	w.f = nil
	return err
}
