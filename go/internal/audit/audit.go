// Package audit implements the CP group-commit fsync JSONL audit log, monotonic
// sequence counter, audit.history rotation ledger, and isolated 4,096-key
// deny/allow coalescers (docs/security-spec.md §Audit log).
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
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit/canonical"
	"github.com/jacobcase/routesight/go/internal/eventlog"
)

const (
	MaxCoalescerKeys    = 4096
	groupCommitWindow   = 5 * time.Millisecond
	groupCommitMaxBatch = 64
	activeFileName      = "audit.jsonl"
	historyFileName     = "audit.history"
)

// Record is one immutable CP audit log entry.
type Record struct {
	Seq              uint64         `json:"seq"`
	Time             string         `json:"time"`
	Service          string         `json:"service"`
	Stream           string         `json:"stream"`
	Node             string         `json:"node"`
	RPC              string         `json:"rpc"`
	Principal        string         `json:"principal"`
	Role             string         `json:"role"`
	AuthType         string         `json:"auth_type"`
	Listener         string         `json:"listener,omitempty"`
	Allowed          bool           `json:"allowed"`
	Outcome          string         `json:"outcome"`
	MutationSeq      uint64         `json:"mutation_seq,omitempty"`
	AuditRequestHash string         `json:"audit_request_hash,omitempty"`
	CoalescedCount   uint64         `json:"coalesced_count,omitempty"`
	Diff             map[string]any `json:"diff,omitempty"`
	Msg              string         `json:"msg"`
}

// Config configures the CP audit Logger.
type Config struct {
	Dir             string
	NodeID          string
	MaxSizeMB       int
	MaxBackups      int
	CoalesceWindow  time.Duration // default 10s for read/deny coalescing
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
	firstSeen time.Time
	count     uint64
	sample    Record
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

	closeMu   sync.RWMutex
	closed    bool
	closeOnce sync.Once
	closeErr  error

	coalMu    sync.Mutex
	denyCoal  map[coalesceKey]*coalesceEntry
	allowCoal map[coalesceKey]*coalesceEntry

	ch   chan writeReq
	done chan struct{}
}

// Open initializes or recovers the CP audit log directory, scanning rotated
// backups, audit.jsonl, and audit.history to continue the monotonic sequence counter.
func Open(cfg Config) (*Logger, error) {
	if cfg.Dir == "" {
		return nil, errors.New("audit dir is required")
	}
	if cfg.MaxSizeMB <= 0 {
		cfg.MaxSizeMB = 64
	}
	if cfg.MaxBackups <= 0 {
		cfg.MaxBackups = 10
	}
	if cfg.CoalesceWindow <= 0 {
		cfg.CoalesceWindow = 10 * time.Second
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}

	activePath := filepath.Join(cfg.Dir, activeFileName)
	historyPath := filepath.Join(cfg.Dir, historyFileName)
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
		ch:          make(chan writeReq, 512),
		done:        make(chan struct{}),
	}
	go l.groupCommitLoop()
	return l, nil
}

// ActivePath returns the path to audit.jsonl.
func (l *Logger) ActivePath() string { return l.activePath }

// LogMutation synchronously persists a mutating RPC audit record via group-commit
// fsync (never coalesced). Returns only after the record is fsynced on disk.
func (l *Logger) LogMutation(ctx context.Context, rec Record) error {
	rec.Diff = canonical.RedactDiff(rec.Diff)
	return l.enqueueSync(ctx, rec)
}

// LogAccess logs a read-only allow or an authz denial through isolated 4,096-key
// coalescer tables so bursts of denials or polls cannot exhaust audit disk I/O
// or cross-evict each other.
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
		// Fall back to a bounded overflow key rather than silently discarding counts.
		key = coalesceKey{rpc: "<overflow>", principal: "<overflow>", outcome: rec.Outcome}
		ent, exists = tbl[key]
	}
	if exists && now.Sub(ent.firstSeen) < l.cfg.CoalesceWindow {
		ent.count++
		l.coalMu.Unlock()
		return nil
	}
	var prior uint64
	if exists {
		prior = ent.count
		ent.firstSeen = now
		ent.count = 0
		ent.sample = rec
	} else {
		tbl[key] = &coalesceEntry{firstSeen: now, sample: rec}
	}
	l.coalMu.Unlock()

	rec.CoalescedCount = prior
	return l.enqueueSync(ctx, rec)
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

func (l *Logger) flushBatch(batch []writeReq) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.f == nil {
		return os.ErrClosed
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
		rec.Service = "routesight-cp"
		rec.Stream = "audit"
		rec.Node = l.cfg.NodeID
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
		if err == nil {
			return io.ErrShortWrite
		}
		return err
	}
	if err := l.f.Sync(); err != nil {
		_ = l.f.Truncate(startSize)
		return err
	}
	l.seq = nextSeq
	l.size += int64(n)
	if l.size >= l.maxBytes {
		return l.rotateLocked()
	}
	return nil
}

func (l *Logger) rotateLocked() error {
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
		// Reopen the active file so subsequent audit writes do not permanently fail with ErrClosed.
		if rf, rerr := os.OpenFile(l.activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600); rerr == nil {
			l.f = rf
		}
		return err
	}
	// Record rotation in audit.history.
	histLine := fmt.Sprintf("%s rotated=%s last_seq=%d\n", time.Now().UTC().Format(time.RFC3339Nano), backupName, l.seq)
	if hf, err := os.OpenFile(l.historyPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600); err == nil {
		_, _ = hf.WriteString(histLine)
		_ = hf.Sync()
		_ = hf.Close()
	}

	// Prune old backups beyond MaxBackups.
	if entries, err := os.ReadDir(l.cfg.Dir); err == nil {
		var backups []string
		for _, e := range entries {
			if !e.IsDir() && isValidAuditBackupName(e.Name()) {
				backups = append(backups, filepath.Join(l.cfg.Dir, e.Name()))
			}
		}
		slices.Sort(backups)
		for len(backups) > l.cfg.MaxBackups {
			_ = os.Remove(backups[0])
			backups = backups[1:]
		}
	}

	f, err := os.OpenFile(l.activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	l.f = f
	l.size = 0
	return nil
}

// Close flushes pending coalesced summaries and group-commit records, then closes audit.jsonl.
func (l *Logger) Close() error {
	l.closeOnce.Do(func() {
		// Flush non-zero coalescer summaries before shutting down the queue.
		var summaries []Record
		l.coalMu.Lock()
		for _, tbl := range []map[coalesceKey]*coalesceEntry{l.denyCoal, l.allowCoal} {
			for k, ent := range tbl {
				if ent.count > 0 {
					rec := ent.sample
					rec.CoalescedCount = ent.count
					rec.Time = ""
					summaries = append(summaries, rec)
					ent.count = 0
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

// Archive copies all audit JSONL files and audit.history from dir into dstDir.
func Archive(dir, dstDir string) (int, error) {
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
	}
	return copied, nil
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
		// Scan newest-to-oldest (active file first, then latest backups).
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

// StartForwarder starts a gotail/v2 VictoriaLogs forwarder over the CP audit log.
func StartForwarder(ctx context.Context, cfg eventlog.ForwarderConfig) (*eventlog.Forwarder, error) {
	if cfg.StreamFields == "" {
		cfg.StreamFields = "service,node,stream"
	}
	return eventlog.StartForwarder(ctx, cfg)
}
