// Package audit implements the CP group-commit fsync JSONL audit log, monotonic
// sequence counter, audit.history rotation ledger, and isolated 4,096-key
// deny/allow coalescers (docs/security-spec.md §Audit log).
// IMPORTANT: internal/audit MUST NOT import internal/events.
package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
}

// Logger writes fsynced, monotonically sequenced audit records via group commit.
type Logger struct {
	cfg Config

	mu          sync.Mutex
	seq         uint64
	activePath  string
	historyPath string
	f           *os.File
	size        int64
	maxBytes    int64
	closed      bool

	denyCoal  map[coalesceKey]*coalesceEntry
	allowCoal map[coalesceKey]*coalesceEntry

	ch   chan writeReq
	done chan struct{}
}

// Open initializes or recovers the CP audit log directory, scanning the tail
// of audit.jsonl to continue the monotonic sequence counter.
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
	lastSeq, err := scanLastSeq(activePath)
	if err != nil {
		return nil, fmt.Errorf("audit recovery scan: %w", err)
	}
	f, err := os.OpenFile(activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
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
		historyPath: filepath.Join(cfg.Dir, historyFileName),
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

	l.mu.Lock()
	tbl := l.denyCoal
	if rec.Allowed {
		tbl = l.allowCoal
	}
	ent, exists := tbl[key]
	if exists && now.Sub(ent.firstSeen) < l.cfg.CoalesceWindow {
		ent.count++
		l.mu.Unlock()
		return nil
	}
	var prior uint64
	if exists {
		prior = ent.count
		ent.firstSeen = now
		ent.count = 0
	} else {
		if len(tbl) >= MaxCoalescerKeys {
			// Evict oldest key in this isolated table only.
			evictOldest(tbl)
		}
		tbl[key] = &coalesceEntry{firstSeen: now}
	}
	l.mu.Unlock()

	rec.CoalescedCount = prior
	return l.enqueueSync(ctx, rec)
}

func evictOldest(tbl map[coalesceKey]*coalesceEntry) {
	var oldestKey coalesceKey
	var oldestTime time.Time
	first := true
	for k, v := range tbl {
		if first || v.firstSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.firstSeen
			first = false
		}
	}
	if !first {
		delete(tbl, oldestKey)
	}
}

func (l *Logger) enqueueSync(ctx context.Context, rec Record) error {
	req := writeReq{rec: rec, done: make(chan error, 1)}
	select {
	case l.ch <- req:
	case <-ctx.Done():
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.f == nil {
		return os.ErrClosed
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var totalBytes int64
	for i := range batch {
		l.seq++
		rec := batch[i].rec
		rec.Seq = l.seq
		if rec.Time == "" {
			rec.Time = now
		}
		rec.Service = "routesight-cp"
		rec.Stream = "audit"
		rec.Node = l.cfg.NodeID
		if rec.Msg == "" {
			rec.Msg = fmt.Sprintf("%s %s (%s)", rec.RPC, rec.Outcome, rec.Principal)
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		line = append(line, '\n')
		n, err := l.f.Write(line)
		totalBytes += int64(n)
		if err != nil {
			return err
		}
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.size += totalBytes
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
		return err
	}
	// Record rotation in audit.history.
	histLine := fmt.Sprintf("%s rotated=%s last_seq=%d\n", time.Now().UTC().Format(time.RFC3339Nano), backupName, l.seq)
	if hf, err := os.OpenFile(l.historyPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = hf.WriteString(histLine)
		_ = hf.Sync()
		_ = hf.Close()
	}

	// Prune old backups beyond MaxBackups.
	if entries, err := os.ReadDir(l.cfg.Dir); err == nil {
		var backups []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "audit-") && strings.HasSuffix(e.Name(), ".jsonl") {
				backups = append(backups, filepath.Join(l.cfg.Dir, e.Name()))
			}
		}
		slices.Sort(backups)
		for len(backups) > l.cfg.MaxBackups {
			_ = os.Remove(backups[0])
			backups = backups[1:]
		}
	}

	f, err := os.OpenFile(l.activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	l.f = f
	l.size = 0
	return nil
}

// Close flushes pending group-commit records and closes audit.jsonl.
func (l *Logger) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.mu.Unlock()

	close(l.ch)
	<-l.done

	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.f != nil {
		_ = l.f.Sync()
		err := l.f.Close()
		l.f = nil
		return err
	}
	return nil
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
		} else if strings.HasPrefix(name, "audit-") && strings.HasSuffix(name, ".jsonl") {
			backups = append(backups, filepath.Join(dir, name))
		}
	}
	slices.Sort(backups)
	if active != "" {
		backups = append(backups, active)
	}
	return backups, nil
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
