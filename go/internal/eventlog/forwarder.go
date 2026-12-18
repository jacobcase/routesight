package eventlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jacobcase/gotail/v2/forward"
	"github.com/jacobcase/gotail/v2/tail"
)

// ForwarderConfig configures a VictoriaLogs JSON-lines forwarder built on gotail/v2.
type ForwarderConfig struct {
	LogPath               string
	CursorPath            string
	LockPath              string
	Endpoint              string // VictoriaLogs /insert/jsonline endpoint
	StreamFields          string // e.g. "service,agent" or "service,node"
	AllowInsecureLoopback bool
	AuthHeader            func() string
	Client                *http.Client
	PollInterval          time.Duration
	MaxBatchRecords       int
	MaxBatchAge           time.Duration
	Logger                *slog.Logger
}

// ValidateForwardEndpoint enforces HTTPS unless AllowInsecureLoopback on 127.0.0.1 / ::1.
func ValidateForwardEndpoint(endpoint string, allowInsecureLoopback bool) error {
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid forward endpoint: %w", err)
	}
	switch u.Scheme {
	case "https":
		if u.Hostname() == "" {
			return errors.New("https log forward endpoint requires a hostname")
		}
		return nil
	case "http":
		h := u.Hostname()
		if allowInsecureLoopback && (h == "127.0.0.1" || h == "::1") {
			return nil
		}
		return errors.New("plain http log forward endpoint requires allow_insecure_loopback on 127.0.0.1 or ::1")
	default:
		return fmt.Errorf("unsupported log forward scheme %q", u.Scheme)
	}
}

// Forwarder tails a rotating JSONL log file using gotail/v2 and batches lines
// to VictoriaLogs with persisted cursor + flock protection.
type Forwarder struct {
	cfg     ForwarderConfig
	tailer  *tail.Tailer
	cursor  tail.Cursor
	fwd     *forward.Forwarder[[]byte]
	cancel  context.CancelFunc
	done    chan struct{}
	closeMu sync.Mutex
	closed  bool
}

// StartForwarder opens the cursor (with sibling flock), starts the tailer and
// batch forwarder, and returns a handle supporting CloseWithFlush.
func StartForwarder(parent context.Context, cfg ForwarderConfig) (*Forwarder, error) {
	if err := ValidateForwardEndpoint(cfg.Endpoint, cfg.AllowInsecureLoopback); err != nil {
		return nil, err
	}
	if cfg.LogPath == "" || cfg.Endpoint == "" {
		return nil, errors.New("eventlog forwarder requires LogPath and Endpoint")
	}
	if cfg.CursorPath == "" {
		cfg.CursorPath = cfg.LogPath + ".cursor"
	}
	if cfg.LockPath == "" {
		cfg.LockPath = cfg.CursorPath + ".lock"
	}
	if cfg.StreamFields == "" {
		cfg.StreamFields = "service,agent,node"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 250 * time.Millisecond
	}
	if cfg.MaxBatchRecords <= 0 {
		cfg.MaxBatchRecords = 256
	}
	if cfg.MaxBatchAge <= 0 {
		cfg.MaxBatchAge = 2 * time.Second
	}
	if cfg.Client == nil {
		if strings.HasPrefix(strings.ToLower(cfg.Endpoint), "https://") {
			return nil, errors.New("eventlog forwarder HTTPS endpoint requires dedicated TLS http.Client")
		}
		cfg.Client = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	cur, err := tail.NewFileCursor(cfg.CursorPath,
		tail.WithFlock(cfg.LockPath),
		tail.WithFileMode(0o600),
		tail.WithSyncMode(tail.SyncAlways),
	)
	if err != nil {
		return nil, fmt.Errorf("eventlog cursor: %w", err)
	}

	ctx, cancel := context.WithCancel(parent)
	t, err := tail.New(ctx, tail.Options{
		Source:              tail.Lumberjack(cfg.LogPath),
		Cursor:              cur,
		Interval:            cfg.PollInterval,
		ForcePolling:        true,
		OnMissingCheckpoint: tail.FallbackOldest,
		Logger:              cfg.Logger,
	})
	if err != nil {
		cancel()
		_ = cur.Close()
		return nil, fmt.Errorf("eventlog tailer: %w", err)
	}

	targetURL := buildVictoriaLogsURL(cfg.Endpoint, cfg.StreamFields)
	sink := forward.SinkFunc[[]byte](func(sctx context.Context, batch [][]byte) error {
		return postJSONLines(sctx, cfg.Client, targetURL, cfg.AuthHeader, batch)
	})

	fwd, err := forward.New(forward.Options[[]byte]{
		Source:          t,
		Decoder:         forward.IdentityDecoderCopy,
		Sink:            sink,
		MaxBatchRecords: cfg.MaxBatchRecords,
		MaxBatchAge:     cfg.MaxBatchAge,
		InitialBackoff:  100 * time.Millisecond,
		MaxBackoff:      15 * time.Second,
		BackoffJitter:   0.2,
		Logger:          cfg.Logger,
	})
	if err != nil {
		cancel()
		_ = t.Close()
		_ = cur.Close()
		return nil, fmt.Errorf("eventlog forwarder: %w", err)
	}

	f := &Forwarder{
		cfg:    cfg,
		tailer: t,
		cursor: cur,
		fwd:    fwd,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(f.done)
		_ = fwd.Run(ctx)
	}()
	return f, nil
}

// CloseWithFlush closes the tailer while the forwarder context is live so
// pending batches flush to VictoriaLogs, waits up to timeout, then cancels and
// closes the cursor lock.
func (f *Forwarder) CloseWithFlush(timeout time.Duration) error {
	f.closeMu.Lock()
	if f.closed {
		f.closeMu.Unlock()
		return nil
	}
	f.closed = true
	f.closeMu.Unlock()

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	// Close the tailer first while fwd.Run's context is still active so gotail
	// drains and flushes any buffered partial batch cleanly.
	_ = f.tailer.Close()
	select {
	case <-f.done:
	case <-time.After(timeout):
		f.cancel()
		<-f.done
	}
	f.cancel()
	return f.cursor.Close()
}

func buildVictoriaLogsURL(endpoint, streamFields string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	if !strings.HasSuffix(u.Path, "/insert/jsonline") {
		u.Path = strings.TrimRight(u.Path, "/") + "/insert/jsonline"
	}
	q := u.Query()
	if q.Get("_stream_fields") == "" && streamFields != "" {
		q.Set("_stream_fields", streamFields)
	}
	if q.Get("_time_field") == "" {
		q.Set("_time_field", "time")
	}
	if q.Get("_msg_field") == "" {
		q.Set("_msg_field", "msg")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func postJSONLines(ctx context.Context, client *http.Client, targetURL string, authHeader func() string, batch [][]byte) error {
	if len(batch) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, line := range batch {
		body.Write(line)
		if len(line) == 0 || line[len(line)-1] != '\n' {
			body.WriteByte('\n')
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, &body)
	if err != nil {
		return fmt.Errorf("%w: %v", forward.ErrPermanent, err)
	}
	req.Header.Set("Content-Type", "application/stream+json")
	if authHeader != nil {
		if h := strings.TrimSpace(authHeader()); h != "" {
			req.Header.Set("Authorization", h)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusUnauthorized &&
		resp.StatusCode != http.StatusForbidden &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%w: HTTP %d", forward.ErrPermanent, resp.StatusCode)
	}
	return fmt.Errorf("victoria logs HTTP %d", resp.StatusCode)
}
