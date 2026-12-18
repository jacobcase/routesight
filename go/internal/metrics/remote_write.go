package metrics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/s2"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/encoding/protowire"
)

// NewRegistry returns an isolated Prometheus registry (never DefaultRegisterer).
func NewRegistry() *prometheus.Registry {
	return prometheus.NewRegistry()
}

// ValidateEndpoint enforces HTTPS unless allowInsecureLoopback is true on 127.0.0.1 / ::1.
func ValidateEndpoint(endpoint string, allowInsecureLoopback bool) error {
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid metrics_push.endpoint: %w", err)
	}
	switch u.Scheme {
	case "https":
		if u.Hostname() == "" {
			return errors.New("https metrics_push.endpoint requires a hostname")
		}
		return nil
	case "http":
		h := u.Hostname()
		if allowInsecureLoopback && (h == "127.0.0.1" || h == "::1") {
			return nil
		}
		return errors.New("plain http metrics_push.endpoint requires allow_insecure_loopback: true on 127.0.0.1 or ::1")
	default:
		return fmt.Errorf("unsupported metrics_push.endpoint scheme %q", u.Scheme)
	}
}

const (
	maxChunkSamples = 5000
	maxChunkRawSize = 512 * 1024 // ~250 KiB after Snappy compression
)

// EncodeRemoteWrite encodes gathered MetricFamilies into a single Snappy-compressed
// Prometheus Remote-Write 1.0 WriteRequest, injecting extLabelName=extLabelVal.
func EncodeRemoteWrite(mfs []*dto.MetricFamily, extLabelName, extLabelVal string, tsMillis int64) []byte {
	chunks := EncodeRemoteWriteChunks(mfs, extLabelName, extLabelVal, tsMillis, 0, 0)
	if len(chunks) == 0 {
		return s2.EncodeSnappy(nil, nil)
	}
	return chunks[0]
}

// EncodeRemoteWriteChunks encodes gathered MetricFamilies into one or more
// Snappy-compressed WriteRequests bounded by maxSamples and maxRawBytes.
// When maxSamples <= 0 and maxRawBytes <= 0, emits a single blob.
func EncodeRemoteWriteChunks(mfs []*dto.MetricFamily, extLabelName, extLabelVal string, tsMillis int64, maxSamples, maxRawBytes int) [][]byte {
	var chunks [][]byte
	var buf []byte
	samplesInChunk := 0

	flush := func() {
		if len(buf) == 0 {
			return
		}
		chunks = append(chunks, s2.EncodeSnappy(nil, buf))
		buf = buf[:0]
		samplesInChunk = 0
	}
	emit := func(metricName string, extra []kv, val float64) {
		buf = appendTimeSeries(buf, metricName, extra, val, tsMillis)
		samplesInChunk++
		if (maxSamples > 0 && samplesInChunk >= maxSamples) || (maxRawBytes > 0 && len(buf) >= maxRawBytes) {
			flush()
		}
	}

	for _, mf := range mfs {
		name := mf.GetName()
		typ := mf.GetType()
		for _, m := range mf.GetMetric() {
			baseLabels := collectLabels(m.GetLabel(), extLabelName, extLabelVal)
			switch typ {
			case dto.MetricType_COUNTER:
				emit(name, baseLabels, m.GetCounter().GetValue())
			case dto.MetricType_GAUGE:
				emit(name, baseLabels, m.GetGauge().GetValue())
			case dto.MetricType_UNTYPED:
				emit(name, baseLabels, m.GetUntyped().GetValue())
			case dto.MetricType_HISTOGRAM:
				h := m.GetHistogram()
				emit(name+"_sum", baseLabels, h.GetSampleSum())
				emit(name+"_count", baseLabels, float64(h.GetSampleCount()))
				// Histograms with 0 buckets (histograms: mean) emit _sum/_count only
				// without a synthetic le="+Inf" bucket (docs/design.md §Histogram buckets).
				buckets := h.GetBucket()
				if len(buckets) > 0 {
					hasInf := false
					for _, b := range buckets {
						if math.IsInf(b.GetUpperBound(), 1) {
							hasInf = true
						}
						bLabels := setLabel(baseLabels, "le", formatFloat(b.GetUpperBound()))
						emit(name+"_bucket", bLabels, float64(b.GetCumulativeCount()))
					}
					if !hasInf {
						infLabels := setLabel(baseLabels, "le", "+Inf")
						emit(name+"_bucket", infLabels, float64(h.GetSampleCount()))
					}
				}
			}
		}
	}
	flush()
	if len(chunks) == 0 {
		chunks = append(chunks, s2.EncodeSnappy(nil, nil))
	}
	return chunks
}

// EncodeShutdownSentinel builds a minimal (<2 KiB) WriteRequest setting routesight_shutting_down = 1.
func EncodeShutdownSentinel(extLabelName, extLabelVal string, tsMillis int64) []byte {
	var labels []kv
	if extLabelName != "" && extLabelVal != "" {
		labels = []kv{{k: extLabelName, v: extLabelVal}}
	}
	raw := appendTimeSeries(nil, "routesight_shutting_down", labels, 1, tsMillis)
	return s2.EncodeSnappy(nil, raw)
}

type kv struct{ k, v string }

func collectLabels(pairs []*dto.LabelPair, extK, extV string) []kv {
	out := make([]kv, 0, len(pairs)+2)
	for _, lp := range pairs {
		k, v := lp.GetName(), lp.GetValue()
		if k == "" || v == "" || k == "__name__" || k == extK {
			continue
		}
		out = append(out, kv{k: k, v: v})
	}
	if extK != "" && extV != "" {
		out = append(out, kv{k: extK, v: extV})
	}
	return out
}

func setLabel(base []kv, k, v string) []kv {
	out := make([]kv, 0, len(base)+1)
	replaced := false
	for _, item := range base {
		if item.k == k {
			out = append(out, kv{k: k, v: v})
			replaced = true
			continue
		}
		out = append(out, item)
	}
	if !replaced {
		out = append(out, kv{k: k, v: v})
	}
	return out
}

func formatFloat(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// Prometheus WriteRequest wire format:
//
//	WriteRequest { repeated TimeSeries timeseries = 1; }
//	TimeSeries { repeated Label labels = 1; repeated Sample samples = 2; }
//	Label { string name = 1; string value = 2; }
//	Sample { double value = 1; int64 timestamp = 2; }
func appendTimeSeries(dst []byte, metricName string, extra []kv, val float64, tsMillis int64) []byte {
	labels := make([]kv, 0, len(extra)+1)
	labels = append(labels, kv{k: "__name__", v: metricName})
	labels = append(labels, extra...)
	slices.SortFunc(labels, func(a, b kv) int { return strings.Compare(a.k, b.k) })

	var tsBuf []byte
	for _, l := range labels {
		var lBuf []byte
		lBuf = protowire.AppendTag(lBuf, 1, protowire.BytesType)
		lBuf = protowire.AppendString(lBuf, l.k)
		lBuf = protowire.AppendTag(lBuf, 2, protowire.BytesType)
		lBuf = protowire.AppendString(lBuf, l.v)
		tsBuf = protowire.AppendTag(tsBuf, 1, protowire.BytesType)
		tsBuf = protowire.AppendBytes(tsBuf, lBuf)
	}
	var sBuf []byte
	sBuf = protowire.AppendTag(sBuf, 1, protowire.Fixed64Type)
	sBuf = protowire.AppendFixed64(sBuf, math.Float64bits(val))
	sBuf = protowire.AppendTag(sBuf, 2, protowire.VarintType)
	sBuf = protowire.AppendVarint(sBuf, uint64(tsMillis))
	tsBuf = protowire.AppendTag(tsBuf, 2, protowire.BytesType)
	tsBuf = protowire.AppendBytes(tsBuf, sBuf)

	dst = protowire.AppendTag(dst, 1, protowire.BytesType)
	dst = protowire.AppendBytes(dst, tsBuf)
	return dst
}

// PushConfig configures the single-flight remote-write 1.0 push loop.
type PushConfig struct {
	Endpoint      string
	ExtLabelName  string // "agent" or "node"
	ExtLabelValue string
	FlushInterval time.Duration
	BufferCap     int
	Client        *http.Client
	AuthHeader    func() string
	Logger        *slog.Logger
	FailuresTotal *prometheus.CounterVec // optional pre-registered routesight_metrics_push_failures_total
}

// Pusher snapshots a Registry and pushes Snappy-compressed remote-write 1.0 blobs
// with an in-memory ring buffer and paced oldest-first drain.
type Pusher struct {
	reg    prometheus.Gatherer
	cfg    PushConfig
	pushMu sync.Mutex
	mu     sync.Mutex
	ring   [][]byte

	BufferedGauge prometheus.Gauge
	DroppedTotal  prometheus.Counter
	FailuresTotal *prometheus.CounterVec
}

// NewPusher constructs a Pusher and registers its own push metrics on reg.
func NewPusher(reg *prometheus.Registry, cfg PushConfig) *Pusher {
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 15 * time.Second
	}
	if cfg.BufferCap <= 0 {
		cfg.BufferCap = 8
	}
	if cfg.Client == nil {
		// Only construct a plain loopback HTTP client for http://; fail closed on https://
		// so system root CAs are never silently used.
		if strings.HasPrefix(strings.ToLower(cfg.Endpoint), "http://") {
			cfg.Client = &http.Client{
				Transport: &http.Transport{
					MaxIdleConnsPerHost:   2,
					IdleConnTimeout:       30 * time.Second,
					TLSHandshakeTimeout:   10 * time.Second,
					ResponseHeaderTimeout: 30 * time.Second,
				},
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
	}
	failures := cfg.FailuresTotal
	if failures == nil {
		failures = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_metrics_push_failures_total",
			Help: "Failed metrics push attempts by reason.",
		}, []string{"reason"})
		reg.MustRegister(failures)
	}
	p := &Pusher{
		reg: reg,
		cfg: cfg,
		BufferedGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "routesight_metrics_push_buffered_blobs",
			Help: "Blobs waiting in the push ring buffer.",
		}),
		DroppedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "routesight_metrics_push_dropped_total",
			Help: "Blobs evicted from the push ring buffer.",
		}),
		FailuresTotal: failures,
	}
	reg.MustRegister(p.BufferedGauge, p.DroppedTotal)
	return p
}

// SetExtLabelValue updates the external label value (e.g., agent mesh_name).
func (p *Pusher) SetExtLabelValue(v string) {
	p.mu.Lock()
	p.cfg.ExtLabelValue = v
	p.mu.Unlock()
}

var errPermanent4xx = errors.New("permanent remote write 4xx")

// PushOnce drains up to 2 buffered blobs oldest-first and pushes the current snapshot.
func (p *Pusher) PushOnce(ctx context.Context) error {
	if p.cfg.Endpoint == "" {
		return nil
	}
	p.pushMu.Lock()
	defer p.pushMu.Unlock()

	reqTimeout := min(10*time.Second, time.Duration(float64(p.cfg.FlushInterval)*0.67))
	if reqTimeout < time.Second {
		reqTimeout = time.Second
	}

	// Capture chunked current snapshot up front so even if draining older ring
	// blobs fails transiently, the current scrape interval is preserved in the ring.
	curBlobs, snapErr := p.snapshotBlobs()

	// Drain up to 2 buffered blobs oldest-first.
	for drained := 0; drained < 2; drained++ {
		p.mu.Lock()
		if len(p.ring) == 0 {
			p.mu.Unlock()
			break
		}
		blob := p.ring[0]
		p.mu.Unlock()

		pctx, cancel := context.WithTimeout(ctx, reqTimeout)
		err := p.postBlob(pctx, blob)
		cancel()
		if err != nil {
			if errors.Is(err, errPermanent4xx) {
				// Drop non-retryable poison pill so it never blocks subsequent metrics forever.
				p.mu.Lock()
				if len(p.ring) > 0 {
					p.ring[0] = nil
					p.ring = p.ring[1:]
				}
				p.DroppedTotal.Inc()
				p.BufferedGauge.Set(float64(len(p.ring)))
				p.mu.Unlock()
				continue
			}
			if snapErr == nil {
				for _, b := range curBlobs {
					p.enqueueRing(b)
				}
			}
			return err
		}
		p.mu.Lock()
		if len(p.ring) > 0 {
			p.ring[0] = nil
			p.ring = p.ring[1:]
		}
		p.BufferedGauge.Set(float64(len(p.ring)))
		p.mu.Unlock()
	}

	if snapErr != nil {
		return snapErr
	}
	for i, blob := range curBlobs {
		pctx, cancel := context.WithTimeout(ctx, reqTimeout)
		err := p.postBlob(pctx, blob)
		cancel()
		if err != nil {
			if !errors.Is(err, errPermanent4xx) {
				for _, rem := range curBlobs[i:] {
					p.enqueueRing(rem)
				}
			}
			return err
		}
	}
	return nil
}

// PushFinalShutdown sends the fast shutdown sentinel first, then current snapshot + ring within ctx.
func (p *Pusher) PushFinalShutdown(ctx context.Context) {
	if p.cfg.Endpoint == "" {
		return
	}
	p.pushMu.Lock()
	defer p.pushMu.Unlock()

	p.mu.Lock()
	extK, extV := p.cfg.ExtLabelName, p.cfg.ExtLabelValue
	p.mu.Unlock()
	sentinel := EncodeShutdownSentinel(extK, extV, time.Now().UnixMilli())
	_ = p.postBlob(ctx, sentinel)
	if blobs, err := p.snapshotBlobs(); err == nil {
		for _, blob := range blobs {
			if ctx.Err() != nil {
				return
			}
			_ = p.postBlob(ctx, blob)
		}
	}
	p.mu.Lock()
	rem := append([][]byte(nil), p.ring...)
	p.mu.Unlock()
	for _, b := range rem {
		if ctx.Err() != nil {
			return
		}
		if err := p.postBlob(ctx, b); err != nil {
			return
		}
	}
}

func (p *Pusher) snapshotBlobs() ([][]byte, error) {
	mfs, err := p.reg.Gather()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	extK, extV := p.cfg.ExtLabelName, p.cfg.ExtLabelValue
	p.mu.Unlock()
	return EncodeRemoteWriteChunks(mfs, extK, extV, time.Now().UnixMilli(), maxChunkSamples, maxChunkRawSize), nil
}

func (p *Pusher) enqueueRing(blob []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ring) >= p.cfg.BufferCap {
		p.ring[0] = nil
		p.ring = p.ring[1:]
		p.DroppedTotal.Inc()
	}
	p.ring = append(p.ring, blob)
	p.BufferedGauge.Set(float64(len(p.ring)))
}

func (p *Pusher) postBlob(ctx context.Context, blob []byte) error {
	if p.cfg.Client == nil {
		p.FailuresTotal.WithLabelValues("config_load").Inc()
		return errors.New("metrics push client not configured (HTTPS requires dedicated TLS trust bundle)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint, bytes.NewReader(blob))
	if err != nil {
		p.FailuresTotal.WithLabelValues("other").Inc()
		return err
	}
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	if p.cfg.AuthHeader != nil {
		if h := p.cfg.AuthHeader(); h != "" {
			req.Header.Set("Authorization", h)
		}
	}
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		reason := classifyNetErr(err)
		p.FailuresTotal.WithLabelValues(reason).Inc()
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	reason := "http_5xx"
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		reason = "auth"
	} else if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		reason = "http_4xx"
	}
	p.FailuresTotal.WithLabelValues(reason).Inc()
	if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusUnauthorized &&
		resp.StatusCode != http.StatusForbidden &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%w: HTTP %d", errPermanent4xx, resp.StatusCode)
	}
	return fmt.Errorf("remote write HTTP %d", resp.StatusCode)
}

func classifyNetErr(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "tls") || strings.Contains(s, "x509"):
		return "tls"
	case strings.Contains(s, "connect") || strings.Contains(s, "dial") || strings.Contains(s, "no such host"):
		return "dial"
	default:
		return "other"
	}
}
