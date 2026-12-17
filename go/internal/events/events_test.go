package events_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jacobcase/routesight/go/internal/events"
)

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestEmitterRegistryAndRateLimit(t *testing.T) {
	var out syncBuf
	var suppressed atomic.Int64
	e := events.NewEmitter("agent", "edge-1", &out, events.Hooks{
		OnSuppressed: func(events.Type) { suppressed.Add(1) },
	})

	// EgressDenied burst is 8; emit 10 immediately -> 8 written, 2 suppressed.
	for i := 0; i < 10; i++ {
		e.Emit(context.Background(), events.EgressDenied, map[string]any{
			"probe_instance": "p1:t1",
			"dst":            "169.254.169.254",
		})
	}
	e.Close()

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 emitted lines, got %d", len(lines))
	}
	if suppressed.Load() != 2 {
		t.Fatalf("expected 2 suppressed, got %d", suppressed.Load())
	}
}
