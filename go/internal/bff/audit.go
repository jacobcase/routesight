package bff

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEvent is one structured JSONL audit line emitted by routesight-ui.
// Tokens, cookies, OIDC secrets, and private keys MUST NEVER appear in these fields.
type AuditEvent struct {
	Time             string `json:"time"`
	Event            string `json:"event"` // login | logout | auth_denied | rbac_denied | csrf_denied | mutation
	Actor            string `json:"actor,omitempty"`
	Role             string `json:"role,omitempty"`
	AuthMode         string `json:"auth_mode"`
	RemoteIP         string `json:"remote_ip,omitempty"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	Status           int    `json:"status"`
	CPMutationSeq    uint64 `json:"cp_mutation_seq,omitempty"`
	AuditRequestHash string `json:"audit_request_hash,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

type auditLogger struct {
	mu   sync.Mutex
	w    io.Writer
	file *os.File
}

func newAuditLogger(path string, fallback io.Writer) (*auditLogger, error) {
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		return &auditLogger{w: f, file: f}, nil
	}
	if fallback == nil {
		fallback = os.Stderr
	}
	return &auditLogger{w: fallback}, nil
}

func (l *auditLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

func (l *auditLogger) Emit(ev AuditEvent) {
	if l == nil || l.w == nil {
		return
	}
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')
	l.mu.Lock()
	_, _ = l.w.Write(line)
	l.mu.Unlock()
}

func remoteIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
