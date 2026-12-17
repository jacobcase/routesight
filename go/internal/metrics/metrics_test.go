package metrics_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/metrics"
	"github.com/klauspost/compress/s2"
	"github.com/prometheus/client_golang/prometheus"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPusherRemoteWriteSnappy(t *testing.T) {
	var received atomic.Int32
	var bodyBytes atomic.Int64
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Content-Encoding") != "snappy" {
				t.Errorf("expected snappy Content-Encoding, got %q", r.Header.Get("Content-Encoding"))
			}
			if r.Header.Get("X-Prometheus-Remote-Write-Version") != "0.1.0" {
				t.Errorf("unexpected remote-write version header: %q", r.Header.Get("X-Prometheus-Remote-Write-Version"))
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
			}
			decoded, err := s2.Decode(nil, raw)
			if err != nil {
				t.Errorf("snappy decode: %v", err)
			}
			bodyBytes.Add(int64(len(decoded)))
			received.Add(1)
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	if err := metrics.ValidateEndpoint("http://example.com/write", true); err == nil {
		t.Fatal("expected non-loopback plain http to be rejected")
	}
	if err := metrics.ValidateEndpoint("http://127.0.0.1:9090/write", true); err != nil {
		t.Fatalf("loopback http with flag should pass: %v", err)
	}

	reg := metrics.NewRegistry()
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "routesight_test_gauge", Help: "test"})
	reg.MustRegister(g)
	g.Set(42.5)

	p := metrics.NewPusher(reg, metrics.PushConfig{
		Endpoint:      "https://metrics.example.internal/api/v1/write",
		ExtLabelName:  "agent",
		ExtLabelValue: "edge-1",
		FlushInterval: time.Second,
		BufferCap:     4,
		Client:        client,
	})
	if err := p.PushOnce(context.Background()); err != nil {
		t.Fatalf("PushOnce: %v", err)
	}
	if received.Load() != 1 || bodyBytes.Load() == 0 {
		t.Fatalf("expected 1 non-empty batch, got count=%d bytes=%d", received.Load(), bodyBytes.Load())
	}
}
