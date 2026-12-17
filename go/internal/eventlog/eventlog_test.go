package eventlog_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/eventlog"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRotatingWriterAndForwarder(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "events.jsonl")

	w, err := eventlog.NewRotatingWriter(eventlog.RotatingOptions{
		Path:       logPath,
		MaxSizeMB:  1,
		MaxBackups: 3,
	})
	if err != nil {
		t.Fatalf("NewRotatingWriter: %v", err)
	}
	if _, err := w.Write([]byte(`{"time":"2026-06-01T00:00:00Z","msg":"hello"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	_ = w.Sync()
	defer w.Close()

	st, err := os.Stat(logPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 log file, got %v err=%v", st.Mode().Perm(), err)
	}

	var mu sync.Mutex
	var gotLines []string
	firstCh := make(chan struct{})
	doneCh := make(chan struct{})
	client := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.Contains(r.URL.RawQuery, "_stream_fields=service%2Cagent") {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if ln != "" {
					gotLines = append(gotLines, ln)
				}
			}
			if len(gotLines) >= 1 {
				select {
				case <-firstCh:
				default:
					close(firstCh)
				}
			}
			if len(gotLines) >= 2 {
				select {
				case <-doneCh:
				default:
					close(doneCh)
				}
			}
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	fwd, err := eventlog.StartForwarder(context.Background(), eventlog.ForwarderConfig{
		LogPath:         logPath,
		Endpoint:        "https://vlogs.example.internal/insert/jsonline",
		StreamFields:    "service,agent",
		Client:          client,
		PollInterval:    20 * time.Millisecond,
		MaxBatchRecords: 10,
		MaxBatchAge:     50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartForwarder: %v", err)
	}
	select {
	case <-firstCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first line")
	}
	// Rotate live while forwarder is tailing, then write second line.
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"time":"2026-06-01T00:00:01Z","msg":"world"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	_ = w.Sync()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		mu.Lock()
		n := len(gotLines)
		linesCopy := append([]string(nil), gotLines...)
		mu.Unlock()
		t.Fatalf("timed out waiting for forwarded lines (got %d: %v)", n, linesCopy)
	}
	if err := fwd.CloseWithFlush(2 * time.Second); err != nil {
		t.Fatalf("CloseWithFlush: %v", err)
	}
}
