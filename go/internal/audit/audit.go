// Package audit implements the CP group-commit fsync JSONL audit log, monotonic
// sequence counter, audit.history rotation ledger, unshipped-file retention gate,
// ENOSPC floor, crash-window recovery, and isolated 4,096-key deny/allow coalescers
// (docs/security-spec.md §Audit log).
// IMPORTANT: internal/audit MUST NOT import internal/events.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit/canonical"
	"github.com/jacobcase/routesight/go/internal/eventlog"
	"github.com/jacobcase/routesight/go/internal/platform"
)

const (
	MaxCoalescerKeys    = 4096
	groupCommitWindow   = 5 * time.Millisecond
	groupCommitMaxBatch = 64
	activeFileName      = "audit.jsonl"
	historyFileName     = "audit.history"
	defaultMinFreeBytes = 128 * 1024 * 1024 // 128 MiB ENOSPC floor (security-spec.md §769)
	defaultCoalesceCap  = 10                // emit up to 10 lines per 60s window before coalescing
)

// Record is one immutable CP audit log entry matching docs/security-spec.md §Envelope.
type Record struct {
	Seq              uint64         `json:"seq"`
	Time             string         `json:"time"`
	Level            string         `json:"level,omitempty"`
	Service          string         `json:"service"`
	Node             string         `json:"node"`
	RPC              string         `json:"rpc"`
	Action           string         `json:"action,omitempty"`
	PrincipalType    string         `json:"principal_type,omitempty"`
	Subject          string         `json:"subject,omitempty"`
	Principal        string         `json:"principal"`
	Role             string         `json:"role"`
	AuthType         string         `json:"auth_type"`
	CertSAN          string         `json:"cert_san,omitempty"`
	CertFingerprint  string         `json:"cert_fingerprint,omitempty"`
	SourceIP         string         `json:"source_ip,omitempty"`
	Listener         string         `json:"listener,omitempty"`
	Allowed          bool           `json:"allowed"`
	Outcome          string         `json:"outcome"`
	MutationSeq      uint64         `json:"mutation_seq,omitempty"`
	RequestHash      string         `json:"request_hash,omitempty"`
	AuditRequestHash string         `json:"audit_request_hash,omitempty"`
	GenerationBefore uint64         `json:"generation_before,omitempty"`
	GenerationAfter  uint64         `json:"generation_after,omitempty"`
	CoalescedCount   uint64         `json:"coalesced_count,omitempty"`
	Diff             map[string]any `json:"diff,omitempty"`
	Attrs            map[string]any `json:"attrs,omitempty"`
	Msg              string         `json:"msg"`
}

// Config configures the CP audit Logger.
type Config struct {
	Dir                string
	NodeID             string
	MaxSizeMB          int
	MaxBackups         int
	MinFreeBytes       uint64 // defaults to 128 MiB when 0; set SkipFreeSpaceCheck=true in tests if needed
	SkipFreeSpaceCheck bool
	CoalesceWindow     time.Duration // default 60s
	CoalesceLimit      uint64        // lines emitted per window before coalescing (default 10)
	HasForwarder       bool
	IsFileShipped      func(path string) bool
	OnRetentionBlocked func(blocked bool)
	OnSinkFailure      func(reason string) // "write" | "fsync"
	OnFsyncDuration    func(d time.Duration)
	OnRotateRecovered  func(action string) // "tmp_renamed" | "tmp_removed"
	OnTailRepaired     func()
}

type writeReq struct {
	rec  Record
	done chan error
}

type coalesceKey struct {
	rpc       string
	principal string
	outcome   string
}

type coalesceEntry struct {
	windowStart time.Time
	emitted     uint64
	suppressed  uint64
	sample      Record
}

// Logger writes fsynced, monotonically sequenced audit records via group commit.
type Logger struct {
	cfg Config

	writeMu     sync.Mutex
	seq         uint64
	activePath  string
	historyPath string
	f           *os.File
	size        int64
	maxBytes    int64

	retentionBlocked atomic.Bool
	sinkFailed       atomic.Bool

	closeMu   sync.RWMutex
	closed    bool
	closeOnce sync.Once
	closeErr  error

	coalMu     sync.Mutex
	denyCoal   map[coalesceKey]*coalesceEntry
	allowCoal  map[coalesceKey]*coalesceEntry
	coalCancel context.CancelFunc

	ch   chan writeReq
	done chan struct{}
}

// Open initializes or recovers the CP audit log directory, repairing any interrupted
// rotation or truncated tail, hardening permissions, and restoring monotonic seq.
func Open(cfg Config) (*Logger, error) {
	if cfg.Dir == "" {
		return nil, errors.New("audit dir is required")
	}
	if cfg.MaxSizeMB <= 0 {
		cfg.MaxSizeMB = 64
	}
	if cfg.MaxBackups <= 0 {
		cfg.MaxBackups = 8
	}
	if cfg.CoalesceWindow <= 0 {
		cfg.CoalesceWindow = 60 * time.Second
	}
	if cfg.CoalesceLimit == 0 {
		cfg.CoalesceLimit = defaultCoalesceCap
	}
	if cfg.MinFreeBytes == 0 && !cfg.SkipFreeSpaceCheck {
		cfg.MinFreeBytes = defaultMinFreeBytes
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}

	activePath := filepath.Join(cfg.Dir, activeFileName)
	historyPath := filepath.Join(cfg.Dir, historyFileName)

	// Repair interrupted rotations from a prior crash (security-spec.md §771).
	recoverInterruptedRotation(cfg.Dir, activePath, cfg.OnRotateRecovered)

	// Harden existing files against symlinks / loose permissions (security-spec.md §772).
	for _, p := range []string{activePath, historyPath} {
		if _, err := platform.HardenStateFile(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("harden audit file %s: %w", p, err)
		}
	}

	// Repair any partial/unflushed trailing line in audit.jsonl (security-spec.md §757).
	if repaired, err := repairTruncatedTail(activePath); err != nil {
		return nil, fmt.Errorf("audit tail repair: %w", err)
	} else if repaired && cfg.OnTailRepaired != nil {
		cfg.OnTailRepaired()
	}

	lastSeq, err := recoverLastSeq(cfg.Dir, historyPath)
	if err != nil {
		return nil, fmt.Errorf("audit recovery scan: %w", err)
	}
	f, err := os.OpenFile(activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o600)
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	coalCtx, coalCancel := context.WithCancel(context.Background())
	l := &Logger{
		cfg:         cfg,
		seq:         lastSeq,
		activePath:  activePath,
		historyPath: historyPath,
		f:           f,
		size:        st.Size(),
		maxBytes:    int64(cfg.MaxSizeMB) * 1024 * 1024,
		denyCoal:    make(map[coalesceKey]*coalesceEntry),
		allowCoal:   make(map[coalesceKey]*coalesceEntry),
		coalCancel:  coalCancel,
		ch:          make(chan writeReq, 512),
		done:        make(chan struct{}),
	}
	go l.groupCommitLoop()
	go l.coalescerFlushLoop(coalCtx)
	return l, nil
}

// ActivePath returns the path to audit.jsonl.
func (l *Logger) ActivePath() string { return l.activePath }

// RetentionBlocked reports whether unshipped backups exceed MaxBackups.
func (l *Logger) RetentionBlocked() bool { return l.retentionBlocked.Load() }

// SinkFailed reports whether the last audit write/fsync failed.
func (l *Logger) SinkFailed() bool { return l.sinkFailed.Load() }

// SetSinkFailed updates sink-failure state (e.g. on HWM write failure or recovery).
func (l *Logger) SetSinkFailed(v bool) { l.sinkFailed.Store(v) }

// TryPruneShipped re-evaluates retention pruning (called periodically or after shipping).
func (l *Logger) TryPruneShipped() {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	l.pruneBackupsLocked()
}

// LogMutation synchronously persists a mutating RPC audit record via group-commit
// fsync (never coalesced). Returns only after the record is fsynced on disk.
func (l *Logger) LogMutation(ctx context.Context, rec Record) error {
	rec.Diff = canonical.RedactDiff(rec.Diff)
	err := l.enqueueSync(ctx, rec)
	if err != nil {
		l.sinkFailed.Store(true)
	}
	return err
}

// LogAccess logs a read-only allow or an authz denial through isolated 4,096-key
// coalescer tables (up to CoalesceLimit lines per CoalesceWindow before coalescing).
func (l *Logger) LogAccess(ctx context.Context, rec Record) error {
	now := time.Now().UTC()
	key := coalesceKey{rpc: rec.RPC, principal: rec.Principal, outcome: rec.Outcome}

	l.coalMu.Lock()
	tbl := l.denyCoal
	if rec.Allowed {
		tbl = l.allowCoal
	}
	ent, exists := tbl[key]
	if !exists && len(tbl) >= MaxCoalescerKeys {
		key = coalesceKey{rpc: "<overflow>", principal: "<overflow>", outcome: rec.Outcome}
		ent, exists = tbl[key]
	}
	if exists {
		if now.Sub(ent.windowStart) < l.cfg.CoalesceWindow {
			if ent.emitted < l.cfg.CoalesceLimit {
				ent.emitted++
				ent.sample = rec
				l.coalMu.Unlock()
				return l.enqueueSync(ctx, rec)
			}
			ent.suppressed++
			ent.sample = rec
			l.coalMu.Unlock()
			return nil
		}
		// Window expired: emit prior suppressed count if any, then reset window.
		prior := ent.suppressed
		ent.windowStart = now
		ent.emitted = 1
		ent.suppressed = 0
		ent.sample = rec
		l.coalMu.Unlock()
		rec.CoalescedCount = prior
		return l.enqueueSync(ctx, rec)
	}
	tbl[key] = &coalesceEntry{windowStart: now, emitted: 1, sample: rec}
	l.coalMu.Unlock()

	return l.enqueueSync(ctx, rec)
}

func (l *Logger) coalescerFlushLoop(ctx context.Context) {
	interval := l.cfg.CoalesceWindow / 2
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			var summaries []Record
			l.coalMu.Lock()
			for _, tbl := range []map[coalesceKey]*coalesceEntry{l.denyCoal, l.allowCoal} {
				for k, ent := range tbl {
					if now.Sub(ent.windowStart) >= l.cfg.CoalesceWindow {
						if ent.suppressed > 0 {
							rec := ent.sample
							rec.CoalescedCount = ent.suppressed
							rec.Time = ""
							summaries = append(summaries, rec)
						}
						delete(tbl, k)
					}
				}
			}
			l.coalMu.Unlock()
			for _, rec := range summaries {
				_ = l.enqueueSync(ctx, rec)
			}
		}
	}
}

func (l *Logger) enqueueSync(ctx context.Context, rec Record) error {
	req := writeReq{rec: rec, done: make(chan error, 1)}
	l.closeMu.RLock()
	if l.closed {
		l.closeMu.RUnlock()
		return os.ErrClosed
	}
	select {
	case l.ch <- req:
		l.closeMu.RUnlock()
	case <-ctx.Done():
		l.closeMu.RUnlock()
		return ctx.Err()
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Logger) groupCommitLoop() {
	defer close(l.done)
	batch := make([]writeReq, 0, groupCommitMaxBatch)

	for first, ok := <-l.ch; ok; first, ok = <-l.ch {
		batch = batch[:0]
		batch = append(batch, first)

		timer := time.NewTimer(groupCommitWindow)
	collect:
		for len(batch) < groupCommitMaxBatch {
			select {
			case nxt, more := <-l.ch:
				if !more {
					break collect
				}
				batch = append(batch, nxt)
			case <-timer.C:
				break collect
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		err := l.flushBatch(batch)
		for _, r := range batch {
			r.done <- err
		}
	}
}

func (l *Logger) checkFreeSpace() error {
	if l.cfg.SkipFreeSpaceCheck || l.cfg.MinFreeBytes == 0 {
		return nil
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(l.cfg.Dir, &st); err != nil {
		return nil // fail-open only on unsupported statfs; actual Write/Sync still catches real ENOSPC
	}
	avail := uint64(st.Bavail) * uint64(st.Bsize)
	if avail < l.cfg.MinFreeBytes {
		return fmt.Errorf("audit directory %s free space %d < min_free_bytes %d (ENOSPC guard)", l.cfg.Dir, avail, l.cfg.MinFreeBytes)
	}
	return nil
}

func (l *Logger) ensureOpenLocked() error {
	if l.f != nil {
		return nil
	}
	f, err := os.OpenFile(l.activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
	l.f = f
	return nil
}

func (l *Logger) flushBatch(batch []writeReq) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	if err := l.ensureOpenLocked(); err != nil {
		if l.cfg.OnSinkFailure != nil {
			l.cfg.OnSinkFailure("write")
		}
		return err
	}
	if err := l.checkFreeSpace(); err != nil {
		if l.cfg.OnSinkFailure != nil {
			l.cfg.OnSinkFailure("write")
		}
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var buf bytes.Buffer
	nextSeq := l.seq
	for i := range batch {
		nextSeq++
		rec := batch[i].rec
		rec.Seq = nextSeq
		if rec.Time == "" {
			rec.Time = now
		}
		if rec.Level == "" {
			rec.Level = "INFO"
			if !rec.Allowed {
				rec.Level = "WARN"
			}
		}
		rec.Service = "audit"
		rec.Node = l.cfg.NodeID
		if rec.PrincipalType == "" {
			rec.PrincipalType = rec.Role
			if rec.AuthType == "local_uid" {
				rec.PrincipalType = "local_uid"
			}
		}
		if rec.Subject == "" && rec.Principal != "" {
			rec.Subject = rec.Principal
		}
		if rec.RequestHash == "" && rec.AuditRequestHash != "" {
			rec.RequestHash = rec.AuditRequestHash
		}
		if rec.AuditRequestHash == "" && rec.RequestHash != "" {
			rec.AuditRequestHash = rec.RequestHash
		}
		if len(rec.Diff) > 0 {
			rec.Diff = canonical.RedactDiff(rec.Diff)
		}
		if rec.Msg == "" {
			rec.Msg = fmt.Sprintf("%s %s (%s)", rec.RPC, rec.Outcome, rec.Principal)
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	startSize := l.size
	payload := buf.Bytes()
	n, err := l.f.Write(payload)
	if err != nil || n != len(payload) {
		_ = l.f.Truncate(startSize)
		if l.cfg.OnSinkFailure != nil {
			l.cfg.OnSinkFailure("write")
		}
		if err == nil {
			return io.ErrShortWrite
		}
		return err
	}
	fsyncStart := time.Now()
	if err := l.f.Sync(); err != nil {
		_ = l.f.Truncate(startSize)
		if l.cfg.OnSinkFailure != nil {
			l.cfg.OnSinkFailure("fsync")
		}
		return err
	}
	if l.cfg.OnFsyncDuration != nil {
		l.cfg.OnFsyncDuration(time.Since(fsyncStart))
	}
	l.seq = nextSeq
	l.size += int64(n)
	if l.size >= l.maxBytes {
		// Records in this batch are ALREADY durable & fsynced; never poison caller
		// responses with a post-fsync rotation error (C10).
		_ = l.rotateLocked()
	}
	return nil
}

func (l *Logger) rotateLocked() error {
	// Pre-create and fsync the next active file via os.CreateTemp (0600) so audit.jsonl
	// is never missing across rename (security-spec.md §771).
	nextF, err := os.CreateTemp(l.cfg.Dir, ".audit-next-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := nextF.Name()
	if err := nextF.Chmod(0o600); err != nil {
		_ = nextF.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := nextF.Sync(); err != nil {
		_ = nextF.Close()
		_ = os.Remove(tmpPath)
		return err
	}

	_ = l.f.Sync()
	_ = l.f.Close()
	l.f = nil

	ts := time.Now().UTC().Format("2006-01-02T15-04-05")
	backupName := fmt.Sprintf("audit-%s.jsonl", ts)
	backupPath := filepath.Join(l.cfg.Dir, backupName)
	for i := 1; i < 100; i++ {
		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			break
		}
		ts = time.Now().UTC().Add(time.Duration(i) * time.Second).Format("2006-01-02T15-04-05")
		backupName = fmt.Sprintf("audit-%s.jsonl", ts)
		backupPath = filepath.Join(l.cfg.Dir, backupName)
	}
	if err := os.Rename(l.activePath, backupPath); err != nil && !os.IsNotExist(err) {
		_ = nextF.Close()
		_ = os.Remove(tmpPath)
		_ = l.ensureOpenLocked()
		return err
	}
	if err := os.Rename(tmpPath, l.activePath); err != nil {
		_ = nextF.Close()
		_ = os.Remove(tmpPath)
		_ = l.ensureOpenLocked()
		return err
	}
	if df, derr := os.Open(l.cfg.Dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	// Record rotation in audit.history.
	histLine := fmt.Sprintf("%s rotated=%s last_seq=%d\n", time.Now().UTC().Format(time.RFC3339Nano), backupName, l.seq)
	if hf, err := os.OpenFile(l.historyPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600); err == nil {
		_, _ = hf.WriteString(histLine)
		_ = hf.Sync()
		_ = hf.Close()
	}

	l.f = nextF
	l.size = 0
	l.pruneBackupsLocked()
	return nil
}

func (l *Logger) pruneBackupsLocked() {
	entries, err := os.ReadDir(l.cfg.Dir)
	if err != nil {
		return
	}
	var backups []string
	for _, e := range entries {
		if !e.IsDir() && isValidAuditBackupName(e.Name()) {
			backups = append(backups, filepath.Join(l.cfg.Dir, e.Name()))
		}
	}
	slices.Sort(backups)
	blocked := false
	for len(backups) > l.cfg.MaxBackups {
		oldest := backups[0]
		if l.cfg.HasForwarder && (l.cfg.IsFileShipped == nil || !l.cfg.IsFileShipped(oldest)) {
			// NEVER delete an unshipped rotated audit file (security-spec.md §769-770).
			blocked = true
			break
		}
		if err := os.Remove(oldest); err != nil {
			blocked = true
			break
		}
		backups = backups[1:]
	}
	prev := l.retentionBlocked.Swap(blocked)
	if prev != blocked && l.cfg.OnRetentionBlocked != nil {
		l.cfg.OnRetentionBlocked(blocked)
	}
}

// Close flushes pending coalesced summaries and group-commit records, then closes audit.jsonl.
func (l *Logger) Close() error {
	l.closeOnce.Do(func() {
		if l.coalCancel != nil {
			l.coalCancel()
		}
		// Flush non-zero coalescer summaries before shutting down the queue.
		var summaries []Record
		l.coalMu.Lock()
		for _, tbl := range []map[coalesceKey]*coalesceEntry{l.denyCoal, l.allowCoal} {
			for k, ent := range tbl {
				if ent.suppressed > 0 {
					rec := ent.sample
					rec.CoalescedCount = ent.suppressed
					rec.Time = ""
					summaries = append(summaries, rec)
					ent.suppressed = 0
				}
				delete(tbl, k)
			}
		}
		l.coalMu.Unlock()
		for _, rec := range summaries {
			_ = l.enqueueSync(context.Background(), rec)
		}

		l.closeMu.Lock()
		if !l.closed {
			l.closed = true
			close(l.ch)
		}
		l.closeMu.Unlock()

		<-l.done

		l.writeMu.Lock()
		defer l.writeMu.Unlock()
		if l.f != nil {
			_ = l.f.Sync()
			l.closeErr = l.f.Close()
			l.f = nil
		}
	})
	return l.closeErr
}

// HasMutationSeq scans local audit files to check whether mutationSeq already
// has a full audit line on this node (prevents duplicate synthesis on leader change).
func HasMutationSeq(dir string, mutationSeq uint64) bool {
	if mutationSeq == 0 {
		return false
	}
	files, err := listAuditFiles(dir)
	if err != nil {
		return false
	}
	for i := len(files) - 1; i >= 0; i-- {
		f, err := os.Open(files[i])
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var r struct {
				MutationSeq uint64 `json:"mutation_seq"`
				Action      string `json:"action"`
			}
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.MutationSeq == mutationSeq && r.Action != "cp:applied" {
				_ = f.Close()
				return true
			}
		}
		_ = f.Close()
	}
	return false
}

// InspectFilter filters audit records returned by Inspect.
type InspectFilter struct {
	SinceSeq  uint64
	RPC       string
	Principal string
	Limit     int
}

// Inspect reads audit records across rotated backups + active audit.jsonl in order.
func Inspect(dir string, f InspectFilter) ([]Record, error) {
	if f.Limit <= 0 || f.Limit > 10000 {
		f.Limit = 200
	}
	files, err := listAuditFiles(dir)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, p := range files {
		file, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(file)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var rec Record
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				continue
			}
			if rec.Seq <= f.SinceSeq {
				continue
			}
			if f.RPC != "" && rec.RPC != f.RPC {
				continue
			}
			if f.Principal != "" && rec.Principal != f.Principal {
				continue
			}
			out = append(out, rec)
			if len(out) >= f.Limit {
				_ = file.Close()
				return out, nil
			}
		}
		_ = file.Close()
	}
	return out, nil
}

// VerifySeqGaps scans all audit files in dir and returns any missing seq gaps.
func VerifySeqGaps(dir string) (checked int, gaps []string, err error) {
	files, err := listAuditFiles(dir)
	if err != nil {
		return 0, nil, err
	}
	var prev uint64
	for _, p := range files {
		file, err := os.Open(p)
		if err != nil {
			return checked, gaps, err
		}
		sc := bufio.NewScanner(file)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var r struct {
				Seq uint64 `json:"seq"`
			}
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			checked++
			if prev > 0 && r.Seq != prev+1 {
				gaps = append(gaps, fmt.Sprintf("%d..%d", prev+1, r.Seq-1))
			}
			prev = r.Seq
		}
		_ = file.Close()
	}
	return checked, gaps, nil
}

// Archive copies all audit JSONL files and audit.history from dir into dstDir.
// When advanceCursor is true, rotated backup files are removed after verified copy
// to relieve disk pressure under audit_mutations_blocked{reason="retention"}.
func Archive(dir, dstDir string) (int, error) {
	return ArchiveWithOptions(dir, dstDir, false)
}

// ArchiveWithOptions archives audit files and optionally prunes archived rotated backups.
func ArchiveWithOptions(dir, dstDir string, advanceCursor bool) (int, error) {
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return 0, err
	}
	files, err := listAuditFiles(dir)
	if err != nil {
		return 0, err
	}
	hist := filepath.Join(dir, historyFileName)
	if _, err := os.Stat(hist); err == nil {
		files = append(files, hist)
	}
	copied := 0
	for _, src := range files {
		dst := filepath.Join(dstDir, filepath.Base(src))
		if err := copyFile0600(src, dst); err != nil {
			return copied, err
		}
		copied++
		if advanceCursor && isValidAuditBackupName(filepath.Base(src)) {
			_ = os.Remove(src)
		}
	}
	return copied, nil
}

// WriteCursorInPlace overwrites a preallocated fixed-size 4096-byte cursor file via
// pwrite + fsync (never temp-file rename) so cursor updates succeed even at 100% disk full.
func WriteCursorInPlace(cursorPath string, data []byte) error {
	const fixedSize = 4096
	if len(data) > fixedSize-8 {
		return fmt.Errorf("cursor payload %d exceeds fixed slot", len(data))
	}
	f, err := os.OpenFile(cursorPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	buf := make([]byte, fixedSize)
	copy(buf, data)
	if _, err := f.WriteAt(buf, 0); err != nil {
		return err
	}
	return f.Sync()
}

func copyFile0600(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func recoverInterruptedRotation(dir, activePath string, onRecovered func(action string)) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	_, activeErr := os.Stat(activePath)
	activeExists := activeErr == nil
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), ".audit-next-") || !strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		tmp := filepath.Join(dir, e.Name())
		if !activeExists {
			if err := os.Rename(tmp, activePath); err == nil {
				activeExists = true
				if onRecovered != nil {
					onRecovered("tmp_renamed")
				}
				continue
			}
		}
		if os.Remove(tmp) == nil && onRecovered != nil {
			onRecovered("tmp_removed")
		}
	}
}

func repairTruncatedTail(activePath string) (bool, error) {
	f, err := os.OpenFile(activePath, os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return false, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return false, err
	}
	if data[len(data)-1] == '\n' {
		return false, nil
	}
	lastNL := bytes.LastIndexByte(data, '\n')
	newSize := int64(0)
	if lastNL >= 0 {
		newSize = int64(lastNL + 1)
	}
	if err := f.Truncate(newSize); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	return true, nil
}

func isValidAuditBackupName(name string) bool {
	if !strings.HasPrefix(name, "audit-") || !strings.HasSuffix(name, ".jsonl") {
		return false
	}
	ts := strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".jsonl")
	if len(ts) != 19 {
		return false
	}
	_, err := time.Parse("2006-01-02T15-04-05", ts)
	return err == nil
}

func listAuditFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var backups []string
	var active string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == activeFileName {
			active = filepath.Join(dir, name)
		} else if isValidAuditBackupName(name) {
			backups = append(backups, filepath.Join(dir, name))
		}
	}
	slices.Sort(backups)
	if active != "" {
		backups = append(backups, active)
	}
	return backups, nil
}

func recoverLastSeq(dir, historyPath string) (uint64, error) {
	var maxSeq uint64
	if files, err := listAuditFiles(dir); err == nil {
		for i := len(files) - 1; i >= 0; i-- {
			seq, err := scanLastSeq(files[i])
			if err != nil {
				return 0, err
			}
			if seq > maxSeq {
				maxSeq = seq
				break
			}
		}
	}
	if histSeq, err := scanHistoryLastSeq(historyPath); err == nil && histSeq > maxSeq {
		maxSeq = histSeq
	}
	return maxSeq, nil
}

func scanHistoryLastSeq(path string) (uint64, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var maxSeq uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		for _, field := range strings.Fields(sc.Text()) {
			if strings.HasPrefix(field, "last_seq=") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(field, "last_seq="), 10, 64); err == nil && v > maxSeq {
					maxSeq = v
				}
			}
		}
	}
	return maxSeq, sc.Err()
}

func scanLastSeq(path string) (uint64, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var last uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var r struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Seq > last {
			last = r.Seq
		}
	}
	return last, sc.Err()
}

// StartForwarder starts a gotail/v2 VictoriaLogs forwarder over the CP audit log
// using isolated stream fields `service,node` (docs/security-spec.md §773).
func StartForwarder(ctx context.Context, cfg eventlog.ForwarderConfig) (*eventlog.Forwarder, error) {
	if cfg.StreamFields == "" {
		cfg.StreamFields = "service,node"
	}
	return eventlog.StartForwarder(ctx, cfg)
}
