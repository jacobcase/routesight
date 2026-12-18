// Package agent implements the RouteSight Agent daemon runtime: long-poll
// FetchConfig, cached last_reconciled.bundle persistence, keep-previous
// listener reconciliation, live DNS + egress enforcement, probes 1/2/3/6/7,
// cross-probe triggers, metrics push, and AgentAdmin (docs/design.md §Agent).
// MUST NOT import internal/cp.
package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent/admin"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/dns"
	"github.com/jacobcase/routesight/go/internal/eventlog"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/health"
	"github.com/jacobcase/routesight/go/internal/icmperr"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/metrics"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/jacobcase/routesight/go/internal/triggers"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

var (
	VersionString = "1.0.0"
	GitCommit     = "dev"
)

const (
	cachedBundleFile = "last_reconciled.bundle"
	lifecycleFile    = "lifecycle"
)

// FetchClient abstracts ControlPlane.FetchConfig so tests can inject an in-memory client.
type FetchClient interface {
	FetchConfig(ctx context.Context, in *v1.FetchConfigRequest, opts ...grpc.CallOption) (*v1.FetchConfigResponse, error)
}

// Options configures an Agent runtime.
type Options struct {
	Config             *config.AgentConfig
	FetchClient        FetchClient // optional override for tests
	Logger             *slog.Logger
	SkipAdminSock      bool
	SkipWatchdog       bool
	SkipPrivilegeCheck bool // test-only override for unprivileged go test runners; never exposed via CLI/config
}

type runningListener struct {
	specHash string
	bindKey  string
	spec     *v1.ListenerSpec
	udp      *listeners.UDPListener
	tcp      *listeners.TCPListener
}

type outboundTLSRel struct {
	trust *tlsutil.ReloadingTrustBundle
	cert  *tlsutil.ReloadingCert
}

type probeSeriesKey struct {
	src, dst, srcSite, dstSite, probe, family, dscp, pktSize, triggeredBy string
}

// Runtime is the complete RouteSight Agent daemon.
type Runtime struct {
	cfg             *config.AgentConfig
	skipAdminSock   bool
	skipWatchdog    bool
	logger          *slog.Logger
	stateDir        string
	runDir          string
	prevExit        string
	senderSt        *probes.SenderState
	ledger          *triggers.LedgerStore
	dnsCache        *dns.Cache
	demuxer         *icmperr.Demuxer
	stopICMPReaders func()
	keyRing         *listeners.KeyRing
	listenerMetrics *listeners.Metrics
	registry        *prometheus.Registry
	emitter         *events.Emitter
	logWriter       *eventlog.RotatingWriter
	logFwd          *eventlog.Forwarder
	pusher          *metrics.Pusher
	health          *health.State
	adminSrv        *admin.Server

	certRel           *tlsutil.ReloadingCert
	trustRel          *tlsutil.ReloadingTrustBundle
	outboundReloaders []outboundTLSRel
	cpClient          FetchClient
	cpConn            *grpc.ClientConn
	cpReconnectCh     chan struct{}

	// Spec §Metric catalog Prometheus metrics (Decision 1).
	packetsSentTotal         *prometheus.CounterVec
	repliesReceivedTotal     *prometheus.CounterVec
	rttHist                  *prometheus.HistogramVec
	pmtudPathMTUGauge        *prometheus.GaugeVec
	pmtudNextHopMTUGauge     *prometheus.GaugeVec
	pmtudSweepSkippedTotal   *prometheus.CounterVec
	pskKeysInWindowGauge     *prometheus.GaugeVec
	cpConnectedGauge         prometheus.Gauge
	usingCachedGauge         prometheus.Gauge
	startTimeGauge           *prometheus.GaugeVec
	shuttingDownGauge        prometheus.Gauge
	lastReconcileGauge       prometheus.Gauge
	reconcileIntervalGauge   prometheus.Gauge
	reconcileFailuresTotal   *prometheus.CounterVec
	metricsPushFailuresTotal *prometheus.CounterVec
	eventFwdFailuresTotal    *prometheus.CounterVec
	eventsSuppressedTotal    *prometheus.CounterVec
	eventsEmitDroppedTotal   *prometheus.CounterVec
	triggerFiresTotal        *prometheus.CounterVec
	triggerBudgetTotal       *prometheus.CounterVec
	dnsUnresolvedTotal       prometheus.Counter
	egressDeniedTotal        prometheus.Counter
	tlsCertNotAfterGauge     *prometheus.GaugeVec
	tlsCertNotBeforeGauge    *prometheus.GaugeVec

	totalSent      atomic.Uint64
	totalTrigs     atomic.Uint64
	reconcileCount atomic.Uint64
	dnsRR          atomic.Uint64
	cpConnected    atomic.Bool
	usingCached    atomic.Bool

	reconcileMu      sync.Mutex
	mu               sync.RWMutex
	lastCPErr        string
	activeBundle     *v1.AgentBundle
	egressEval       *config.EgressEvaluator
	dispatcher       *triggers.Dispatcher
	activeListens    map[string]*runningListener
	failedListens    map[string]string
	activeSeriesKeys map[probeSeriesKey]struct{}
	rejectedVersion  string
	pmtudInflightMu  sync.Mutex
	pmtudInflight    map[string]bool
	probeCancel      context.CancelFunc
	probeWG          sync.WaitGroup
	cancel           context.CancelFunc
	pollWG           sync.WaitGroup
}

// New initializes the Agent runtime (privilege checks, sender.state, trigger
// ledger, isolated outbound TLS clients, event emitter, metrics registry, DNS cache).
func New(opts Options) (*Runtime, error) {
	if opts.Config == nil {
		return nil, errors.New("agent.New requires Config")
	}
	cfg := opts.Config
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	_, defState, defRun := platform.DefaultDirs(platform.RoleAgent)
	stateDir := cfg.StateDir
	if stateDir == "" {
		stateDir = defState
	}
	runDir := cfg.RuntimeDir
	if runDir == "" {
		runDir = defRun
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}

	// Read lifecycle marker early so startup failures report previous_exit.
	prevExit := readAgentLifecycle(stateDir)

	reg := metrics.NewRegistry()
	rt := &Runtime{
		cfg:              cfg,
		skipAdminSock:    opts.SkipAdminSock,
		skipWatchdog:     opts.SkipWatchdog,
		logger:           logger,
		stateDir:         stateDir,
		runDir:           runDir,
		prevExit:         prevExit,
		registry:         reg,
		health:           health.New(),
		cpClient:         opts.FetchClient,
		cpReconnectCh:    make(chan struct{}, 1),
		activeListens:    make(map[string]*runningListener),
		failedListens:    make(map[string]string),
		activeSeriesKeys: make(map[probeSeriesKey]struct{}),
		pmtudInflight:    make(map[string]bool),
	}
	rt.registerMetrics(prevExit)

	// Initialize isolated metrics_push BEFORE privilege/state checks so startup
	// failures push once before exiting (design.md §Agent start step 1).
	if cfg.MetricsPush.Endpoint != "" {
		allowInsec := cfg.MetricsPush.AllowInsecureLoopback != nil && bool(*cfg.MetricsPush.AllowInsecureLoopback)
		if err := metrics.ValidateEndpoint(cfg.MetricsPush.Endpoint, allowInsec); err != nil {
			return nil, err
		}
		httpCli, rel, cerr := rt.buildOutboundHTTPClient(
			cfg.MetricsPush.Endpoint,
			allowInsec,
			cfg.MetricsPush.TrustBundlePath,
			cfg.MetricsPush.CertPath,
			cfg.MetricsPush.KeyPath,
			30*time.Second,
			"metrics_push",
		)
		if cerr != nil {
			logger.Error("agent metrics_push outbound TLS load failed; degrading gracefully", "err", cerr)
			rt.metricsPushFailuresTotal.WithLabelValues("config_load").Inc()
		} else {
			if rel.trust != nil || rel.cert != nil {
				rt.outboundReloaders = append(rt.outboundReloaders, rel)
			}
			authPath := cfg.MetricsPush.AuthorizationFile
			if authPath == "" {
				authPath = cfg.MetricsPush.BearerTokenPath
			}
			rt.pusher = metrics.NewPusher(reg, metrics.PushConfig{
				Endpoint:      cfg.MetricsPush.Endpoint,
				ExtLabelName:  "agent",
				ExtLabelValue: cfg.AgentID,
				FlushInterval: cfg.MetricsPush.FlushInterval.Duration,
				BufferCap:     cfg.MetricsPush.BufferCapacity,
				Client:        httpCli,
				AuthHeader:    platform.BearerAuthHeaderFunc(authPath),
				Logger:        logger,
				FailuresTotal: rt.metricsPushFailuresTotal,
			})
		}
	}

	pushOnFatal := func() {
		if rt.pusher != nil {
			pctx, pcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = rt.pusher.PushOnce(pctx)
			pcancel()
		}
	}

	// Fail closed on Linux privilege-drop, role-separation, and StateDirectory checks (C4).
	if err := platform.CheckStateDirNotWorldWritable(stateDir); err != nil {
		pushOnFatal()
		return nil, err
	}
	if err := platform.CheckAgentRoleSeparation(); err != nil {
		pushOnFatal()
		return nil, err
	}
	if !opts.SkipPrivilegeCheck {
		if err := platform.CheckLinuxAgentPrivilegeDrop(); err != nil {
			pushOnFatal()
			return nil, fmt.Errorf("linux privilege drop check failed: %w", err)
		}
	}
	platform.MacOSRootAdvisory(logger)
	if ifaces, err := platform.CheckAcceptRedirects(); err == nil && len(ifaces) > 0 {
		logger.Warn("kernel accept_redirects enabled on interfaces", "interfaces", ifaces)
	}

	ss, reset, err := probes.LoadOrInitSenderState(stateDir)
	if err != nil {
		pushOnFatal()
		return nil, fmt.Errorf("sender.state: %w", err)
	}
	rt.senderSt = ss
	rt.ledger = triggers.NewLedgerStore(stateDir)

	var logWriter *eventlog.RotatingWriter
	evOut := io.Discard
	if cfg.EventLog.Path != "" {
		lw, err := eventlog.NewRotatingWriter(eventlog.RotatingOptions{
			Path:       cfg.EventLog.Path,
			MaxSizeMB:  cfg.EventLog.MaxSizeMB,
			MaxBackups: cfg.EventLog.MaxBackups,
		})
		if err != nil {
			pushOnFatal()
			return nil, fmt.Errorf("eventlog writer: %w", err)
		}
		logWriter = lw
		evOut = lw
	}
	rt.logWriter = logWriter
	rt.emitter = events.NewEmitter("agent", cfg.AgentID, evOut, events.Hooks{
		OnSuppressed: func(t events.Type) {
			rt.eventsSuppressedTotal.WithLabelValues(string(t)).Inc()
		},
		OnEmitDropped: func(t events.Type) {
			rt.eventsEmitDroppedTotal.WithLabelValues(string(t)).Inc()
		},
	})
	if reset {
		rt.emitter.Emit(context.Background(), events.SenderStateReset, map[string]any{"agent": cfg.AgentID, "reason": "missing"})
	}

	rt.dnsCache = dns.NewCache(platform.NewDNSResolver(), platform.DNSQueryOpts{})
	rt.demuxer = icmperr.NewDemuxer(rt.emitter, reg, icmperr.DefaultQueueDepth)
	rt.keyRing = listeners.NewKeyRing(nil)
	rt.listenerMetrics = listeners.NewMetrics(reg)

	cleanupOnErr := func() {
		pushOnFatal()
		rt.emitter.Close()
		if logWriter != nil {
			_ = logWriter.Close()
		}
	}

	// Agent cp_client mTLS cert & trust bundle with reconnect-on-reload (H5).
	if cfg.CertPath != "" && cfg.KeyPath != "" {
		rt.certRel, err = tlsutil.NewReloadingCert(cfg.CertPath, cfg.KeyPath, "", logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				rt.tlsCertNotAfterGauge.WithLabelValues("cp_client").Set(float64(leaf.NotAfter.Unix()))
				rt.tlsCertNotBeforeGauge.WithLabelValues("cp_client").Set(float64(leaf.NotBefore.Unix()))
			}
			rt.signalCPReconnect()
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load agent cert: %w", err)
		}
		if leaf := rt.certRel.Leaf(); leaf != nil {
			rt.tlsCertNotAfterGauge.WithLabelValues("cp_client").Set(float64(leaf.NotAfter.Unix()))
			rt.tlsCertNotBeforeGauge.WithLabelValues("cp_client").Set(float64(leaf.NotBefore.Unix()))
		}
	}
	if cfg.TrustBundlePath != "" {
		rt.trustRel, err = tlsutil.NewReloadingTrustBundle(cfg.TrustBundlePath, logger, func(_ time.Time) {
			rt.signalCPReconnect()
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load agent trust bundle: %w", err)
		}
	}

	return rt, nil
}

func (r *Runtime) registerMetrics(prevExit string) {
	reg := r.registry
	r.packetsSentTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_packets_sent_total",
		Help: "Total probe packets/attempts transmitted.",
	}, []string{"src", "dst", "src_site", "dst_site", "probe", "family", "dscp", "packet_size", "triggered_by"})
	r.repliesReceivedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_replies_received_total",
		Help: "Total valid probe replies received.",
	}, []string{"src", "dst", "src_site", "dst_site", "probe", "family", "dscp", "packet_size", "triggered_by"})
	r.rttHist = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_rtt_seconds",
		Help:    "Observed probe RTT in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"src", "dst", "src_site", "dst_site", "probe", "family", "dscp", "packet_size", "triggered_by"})
	r.pmtudPathMTUGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_pmtud_path_mtu_bytes",
		Help: "Discovered path MTU in bytes from discrete DF sweep.",
	}, []string{"src", "dst", "family"})
	r.pmtudNextHopMTUGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_pmtud_next_hop_mtu_bytes",
		Help: "Reported next-hop MTU in bytes from ICMP Packet Too Big.",
	}, []string{"src", "dst", "family"})
	r.pmtudSweepSkippedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_pmtud_sweep_skipped_total",
		Help: "PMTUD sweeps skipped due to single-flight overlap.",
	}, []string{"src", "dst", "family"})
	r.pskKeysInWindowGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_psk_keys_in_window",
		Help: "Count of PSK generations currently valid in monotonic window by role.",
	}, []string{"role"})
	r.cpConnectedGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_cp_connected",
		Help: "1 if the agent currently has a healthy CP FetchConfig session.",
	})
	r.usingCachedGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_using_cached_bundle",
		Help: "1 if the agent is running on last_reconciled.bundle without live CP sync.",
	})
	r.startTimeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_start_time_seconds",
		Help: "Unix timestamp when the RouteSight agent process started.",
	}, []string{"previous_exit"})
	r.startTimeGauge.WithLabelValues(prevExit).Set(float64(time.Now().Unix()))
	r.shuttingDownGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_shutting_down",
		Help: "0 while running, 1 during graceful stop.",
	})
	r.lastReconcileGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_last_reconcile_timestamp_seconds",
		Help: "Unix timestamp of the most recent successful bundle reconciliation.",
	})
	r.reconcileIntervalGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_reconcile_interval_seconds",
		Help: "Effective agent reconcile interval in seconds.",
	})
	r.reconcileIntervalGauge.Set(60)
	r.reconcileFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_agent_reconcile_failures_total",
		Help: "Total failed FetchConfig reconcile attempts by reason.",
	}, []string{"reason"})
	r.metricsPushFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_metrics_push_failures_total",
		Help: "Total metrics_push failures.",
	}, []string{"reason"})
	r.eventFwdFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_eventlog_forwarder_failures_total",
		Help: "Total event_log_forwarder failures.",
	}, []string{"reason"})
	r.eventsSuppressedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_events_suppressed_total",
		Help: "Total events suppressed by rate-limit buckets.",
	}, []string{"event_type"})
	r.eventsEmitDroppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_events_emit_dropped_total",
		Help: "Total events dropped due to full emitter channel.",
	}, []string{"event_type"})
	r.triggerFiresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_trigger_fires_total",
		Help: "Total cross-probe trigger fires by trigger_id.",
	}, []string{"trigger_id"})
	r.triggerBudgetTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_trigger_budget_exhausted_total",
		Help: "Total cross-probe trigger fires suppressed by hourly budget.",
	}, []string{"trigger_id"})
	r.dnsUnresolvedTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_dns_unresolved_total",
		Help: "Total target DNS resolution failures.",
	})
	r.egressDeniedTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_egress_denied_total",
		Help: "Total live probe destinations denied by egress policy.",
	})
	r.tlsCertNotAfterGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_after_seconds",
		Help: "Unix timestamp when the active TLS leaf certificate expires.",
	}, []string{"purpose"})
	r.tlsCertNotBeforeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_before_seconds",
		Help: "Unix timestamp when the active TLS leaf certificate became valid.",
	}, []string{"purpose"})

	reg.MustRegister(
		r.packetsSentTotal, r.repliesReceivedTotal, r.rttHist,
		r.pmtudPathMTUGauge, r.pmtudNextHopMTUGauge, r.pmtudSweepSkippedTotal,
		r.pskKeysInWindowGauge, r.cpConnectedGauge, r.usingCachedGauge,
		r.startTimeGauge, r.shuttingDownGauge, r.lastReconcileGauge,
		r.reconcileIntervalGauge, r.reconcileFailuresTotal,
		r.metricsPushFailuresTotal, r.eventFwdFailuresTotal, r.eventsSuppressedTotal, r.eventsEmitDroppedTotal,
		r.triggerFiresTotal, r.triggerBudgetTotal, r.dnsUnresolvedTotal,
		r.egressDeniedTotal, r.tlsCertNotAfterGauge, r.tlsCertNotBeforeGauge,
	)
}

// buildOutboundHTTPClient builds an isolated HTTP client strictly from the
// telemetry sink's own trust_bundle/cert_path/key_path (C3, H10).
func (r *Runtime) buildOutboundHTTPClient(endpoint string, allowInsecure bool, trustPath, certPath, keyPath string, timeout time.Duration, purpose string) (*http.Client, outboundTLSRel, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, outboundTLSRel{}, err
	}
	if u.Scheme == "http" {
		if !allowInsecure {
			return nil, outboundTLSRel{}, fmt.Errorf("%s endpoint %q uses http without allow_insecure_loopback", purpose, endpoint)
		}
		return &http.Client{Timeout: timeout}, outboundTLSRel{}, nil
	}
	if trustPath == "" {
		return nil, outboundTLSRel{}, fmt.Errorf("%s HTTPS endpoint requires dedicated trust_bundle", purpose)
	}
	trustRel, err := tlsutil.NewReloadingTrustBundle(trustPath, r.logger, nil)
	if err != nil {
		return nil, outboundTLSRel{}, fmt.Errorf("%s trust_bundle: %w", purpose, err)
	}
	var certRel *tlsutil.ReloadingCert
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, outboundTLSRel{}, fmt.Errorf("%s requires both cert_path and key_path", purpose)
		}
		certRel, err = tlsutil.NewReloadingCert(certPath, keyPath, "", r.logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				r.tlsCertNotAfterGauge.WithLabelValues(purpose).Set(float64(leaf.NotAfter.Unix()))
				r.tlsCertNotBeforeGauge.WithLabelValues(purpose).Set(float64(leaf.NotBefore.Unix()))
			}
		})
		if err != nil {
			return nil, outboundTLSRel{}, fmt.Errorf("%s client cert: %w", purpose, err)
		}
		if leaf := certRel.Leaf(); leaf != nil {
			r.tlsCertNotAfterGauge.WithLabelValues(purpose).Set(float64(leaf.NotAfter.Unix()))
			r.tlsCertNotBeforeGauge.WithLabelValues(purpose).Set(float64(leaf.NotBefore.Unix()))
		}
	}
	return tlsutil.HTTPClient(trustRel, certRel, timeout), outboundTLSRel{trust: trustRel, cert: certRel}, nil
}

func (r *Runtime) signalCPReconnect() {
	select {
	case r.cpReconnectCh <- struct{}{}:
	default:
	}
}

func (r *Runtime) forbiddenTLSKeyPaths() []string {
	var paths []string
	for _, p := range []string{r.cfg.KeyPath, r.cfg.MetricsPush.KeyPath, r.cfg.EventLog.KeyPath} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

// Start boots cached bundle fallback, AgentAdmin socket, metrics pusher,
// eventlog forwarder (with 30s retry), and the CP long-poll FetchConfig loop.
func (r *Runtime) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel

	if r.certRel != nil {
		r.certRel.StartPoll(runCtx)
	}
	if r.trustRel != nil {
		r.trustRel.StartPoll(runCtx)
	}
	for _, rel := range r.outboundReloaders {
		if rel.trust != nil {
			rel.trust.StartPoll(runCtx)
		}
		if rel.cert != nil {
			rel.cert.StartPoll(runCtx)
		}
	}
	r.stopICMPReaders = r.demuxer.StartReaders(runCtx)
	if !r.skipWatchdog {
		r.health.StartWatchdog(runCtx, 15*time.Second)
	}

	// Hydrate cached last_reconciled.bundle unless predecessor crashed during "loading".
	if rawMarker, _ := os.ReadFile(filepath.Join(r.stateDir, lifecycleFile)); strings.TrimSpace(string(rawMarker)) != "loading" {
		_ = platform.WriteFileAtomic(filepath.Join(r.stateDir, lifecycleFile), []byte("loading\n"), 0o600)
		if cached, err := r.loadCachedBundle(); err == nil && cached != nil {
			r.usingCached.Store(true)
			r.usingCachedGauge.Set(1)
			if rerr := r.ReconcileBundle(runCtx, cached); rerr != nil {
				r.logger.Warn("cached bundle reconciliation failed", "err", rerr)
			}
		}
	}
	_ = platform.WriteFileAtomic(filepath.Join(r.stateDir, lifecycleFile), []byte("running\n"), 0o600)

	// Start AgentAdmin read-only Unix socket unless SkipAdminSock or disabled.
	if !r.skipAdminSock {
		sockPath := r.cfg.AdminSocket
		if sockPath == "" {
			sockPath = filepath.Join(r.runDir, "admin.sock")
		}
		if sockPath != "disabled" {
			srv, err := admin.Start(sockPath, VersionString, GitCommit, r.StatusSnapshot)
			if err != nil {
				r.logger.Warn("agent admin socket unavailable", "path", sockPath, "err", err)
			} else {
				r.adminSrv = srv
			}
		}
	}

	// Optional VictoriaLogs forwarder (retrying every 30s on failure).
	r.tryStartEventForwarder(runCtx)

	// Periodic 30s maintenance: retry failed listeners, retry event forwarder, update PSK window gauges.
	r.pollWG.Add(1)
	go func() {
		defer r.pollWG.Done()
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-tk.C:
				r.tryStartEventForwarder(runCtx)
				r.retryFailedListeners(runCtx)
				r.syncPSKWindowMetrics()
			}
		}
	}()

	if r.pusher != nil {
		flushInt := r.cfg.MetricsPush.FlushInterval.Duration
		if flushInt <= 0 {
			flushInt = 15 * time.Second
		}
		r.pollWG.Add(1)
		go func() {
			defer r.pollWG.Done()
			t := time.NewTicker(flushInt)
			defer t.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
					r.syncPSKWindowMetrics()
					_ = r.pusher.PushOnce(runCtx)
				}
			}
		}()
	}

	// Start CP long-poll loop if CP client or endpoints are configured.
	if r.cpClient != nil || len(r.cfg.CPEndpoints) > 0 {
		r.pollWG.Add(1)
		go r.pollLoop(runCtx)
	}

	_ = platform.NotifySystemd("READY=1")
	return nil
}

func (r *Runtime) tryStartEventForwarder(runCtx context.Context) {
	if r.logFwd != nil || r.cfg.EventLog.Path == "" || r.cfg.EventLog.ForwardEndpoint == "" {
		return
	}
	allowInsec := r.cfg.EventLog.AllowInsecure != nil && bool(*r.cfg.EventLog.AllowInsecure)
	httpCli, rel, err := r.buildOutboundHTTPClient(
		r.cfg.EventLog.ForwardEndpoint,
		allowInsec,
		r.cfg.EventLog.TrustBundlePath,
		r.cfg.EventLog.CertPath,
		r.cfg.EventLog.KeyPath,
		15*time.Second,
		"event_forwarder",
	)
	if err != nil {
		r.logger.Error("eventlog forwarder TLS load failed; will retry on 30s poll", "err", err)
		r.eventFwdFailuresTotal.WithLabelValues("config_load").Inc()
		return
	}
	if rel.trust != nil {
		rel.trust.StartPoll(runCtx)
	}
	if rel.cert != nil {
		rel.cert.StartPoll(runCtx)
	}
	authPath := r.cfg.EventLog.AuthorizationFile
	if authPath == "" {
		authPath = r.cfg.EventLog.BearerTokenPath
	}
	fwd, ferr := eventlog.StartForwarder(runCtx, eventlog.ForwarderConfig{
		LogPath:               r.cfg.EventLog.Path,
		Endpoint:              r.cfg.EventLog.ForwardEndpoint,
		StreamFields:          "service,agent,node",
		AllowInsecureLoopback: allowInsec,
		AuthHeader:            platform.BearerAuthHeaderFunc(authPath),
		Client:                httpCli,
		Logger:                r.logger,
	})
	if ferr != nil {
		r.logger.Warn("eventlog forwarder start failed; will retry", "err", ferr)
		r.eventFwdFailuresTotal.WithLabelValues("other").Inc()
		return
	}
	r.logFwd = fwd
}

func (r *Runtime) syncPSKWindowMetrics() {
	if r.keyRing == nil {
		return
	}
	r.pskKeysInWindowGauge.WithLabelValues("sender").Set(float64(r.keyRing.KeysInWindow("sender")))
	r.pskKeysInWindowGauge.WithLabelValues("receiver").Set(float64(r.keyRing.KeysInWindow("receiver")))
}

// Stop gracefully stops probes, listeners, long-poll loop, AgentAdmin, flushes
// metrics & event log BEFORE canceling watchdog, saves trigger ledger, and marks "clean".
func (r *Runtime) Stop() error {
	r.shuttingDownGauge.Set(1)
	_ = platform.NotifySystemd("STOPPING=1")

	if r.adminSrv != nil {
		r.adminSrv.Stop()
	}

	r.mu.Lock()
	if r.probeCancel != nil {
		r.probeCancel()
	}
	listens := r.activeListens
	r.activeListens = make(map[string]*runningListener)
	r.mu.Unlock()

	r.probeWG.Wait()
	for _, rl := range listens {
		if rl.udp != nil {
			_ = rl.udp.Close()
		}
		if rl.tcp != nil {
			_ = rl.tcp.Close()
		}
	}
	if r.stopICMPReaders != nil {
		r.stopICMPReaders()
	}

	if r.pusher != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		r.pusher.PushFinalShutdown(sctx)
		scancel()
	}

	// Close emitter & local event writer BEFORE flushing eventlog forwarder!
	if r.emitter != nil {
		r.emitter.Close()
	}
	if r.logWriter != nil {
		_ = r.logWriter.Close()
	}
	if r.logFwd != nil {
		_ = r.logFwd.CloseWithFlush(2 * time.Second)
	}
	if r.ledger != nil {
		_ = r.ledger.Save()
	}

	// Cancel root context & wait for pollLoop BEFORE closing cpConn so pollLoop cannot race on r.cpConn.
	if r.cancel != nil {
		r.cancel()
	}
	r.pollWG.Wait()
	if r.cpConn != nil {
		_ = r.cpConn.Close()
		r.cpConn = nil
	}

	_ = platform.WriteFileAtomic(filepath.Join(r.stateDir, lifecycleFile), []byte("clean\n"), 0o600)
	return nil
}

// ReconcileBundle atomically swaps keys, egress policy, listeners (keep-previous),
// and probe schedules to match b, preserving trigger ledgers and deleting stale series.
func (r *Runtime) ReconcileBundle(ctx context.Context, b *v1.AgentBundle) error {
	if b == nil {
		return errors.New("nil bundle")
	}
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()

	// Build live egress evaluator with Layer-0 bounds from bundle snapshot.
	var ev *config.EgressEvaluator
	if ep := b.GetEgressPolicy(); ep != nil {
		addrSets := make(map[string][]string, len(ep.GetAddressSets()))
		for k, v := range ep.GetAddressSets() {
			addrSets[k] = v.GetValues()
		}
		bounds := config.EgressBounds{
			Relaxable: ep.GetEgressRelaxable(),
			Ceiling:   ep.GetEgressCeiling(),
		}
		var err error
		ev, err = config.NewEgressEvaluatorWithBounds(config.EgressPolicy{
			DenylistExclude: ep.GetDenylistExclude(),
			Deny:            ep.GetDeny(),
			Allow:           ep.GetAllow(),
		}, bounds, addrSets)
		if err != nil {
			r.mu.Lock()
			r.rejectedVersion = b.GetVersionToken()
			r.mu.Unlock()
			return fmt.Errorf("compile bundle egress policy: %w", err)
		}
	} else {
		ev, _ = config.NewEgressEvaluator(config.EgressPolicy{}, nil)
	}

	// Apply grace windows and swap key ring immediately so listeners & senders see new keys.
	r.reconcileCount.Add(1)
	if b.GetInboundSkewGraceMs() > 0 || b.GetInboundDriftGraceMs() > 0 {
		r.keyRing.SetGraceWindows(
			time.Duration(b.GetInboundSkewGraceMs())*time.Millisecond,
			time.Duration(b.GetInboundDriftGraceMs())*time.Millisecond,
		)
	}
	if len(b.GetKeys()) > 0 {
		r.keyRing.Replace(b.GetKeys())
	}
	r.syncPSKWindowMetrics()

	if b.GetReconcileIntervalMs() > 0 {
		r.reconcileIntervalGauge.Set(float64(b.GetReconcileIntervalMs()) / 1000.0)
	}

	maxWin := time.Duration(b.GetMaxTriggerWindowMs()) * time.Millisecond
	disp := triggers.NewDispatcher(
		int(b.GetMaxTriggerChainDepth()),
		maxWin,
		r.emitter,
		func(tctx context.Context, tr *v1.TriggerSpec, pinned netip.Addr, depth int) {
			r.totalTrigs.Add(1)
			r.triggerFiresTotal.WithLabelValues(tr.GetName()).Inc()
			r.probeWG.Add(1)
			go func() {
				defer r.probeWG.Done()
				r.runTriggeredProbe(tctx, tr, pinned, depth)
			}()
		},
		triggers.DispatcherOptions{
			MaxConcurrentFires: int(b.GetTriggerMaxConcurrentFires()),
			FireBudget:         int(b.GetTriggerFireBudget()),
			EvalDeadline:       time.Duration(b.GetTriggerEvalDeadlineMs()) * time.Millisecond,
			Ledger:             r.ledger, // preserve ledgers across reloads & chains!
		},
	)
	disp.OnBudgetExhausted = func(triggerID string) {
		r.triggerBudgetTotal.WithLabelValues(triggerID).Inc()
	}

	// Reconcile listeners with true keep-previous semantics (H5).
	r.reconcileListeners(ctx, b)

	// Swap probe workers and clean up stale Prometheus series.
	r.mu.Lock()
	oldCancel := r.probeCancel
	r.activeBundle = b
	r.egressEval = ev
	r.dispatcher = disp
	r.rejectedVersion = ""
	pCtx, pCancel := context.WithCancel(ctx)
	r.probeCancel = pCancel
	oldSeries := r.activeSeriesKeys
	r.activeSeriesKeys = make(map[probeSeriesKey]struct{})
	r.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
		r.probeWG.Wait()
	}

	newSeries := make(map[probeSeriesKey]struct{})
	for _, ps := range b.GetProbes() {
		spec := ps
		k := r.seriesKeyForSpec(spec, "")
		newSeries[k] = struct{}{}

		var ring *triggers.RingBuffer
		var compiledRules []*triggers.CompiledRule
		if len(spec.GetTriggers()) > 0 {
			interval := time.Duration(spec.GetIntervalMs()) * time.Millisecond
			ring = triggers.NewRingBuffer(triggers.RingCapacityFor(maxWin, interval, int(b.GetTriggerMaxWindowSamples())))
			compiledRules, _ = disp.Compile(spec.GetTriggers())
		}
		r.probeWG.Add(1)
		go r.runProbeLoop(pCtx, b.GetSenderAgentId(), spec, ring, compiledRules, disp)
	}

	// Delete stale probe metric series removed by the new bundle.
	for k := range oldSeries {
		if _, keep := newSeries[k]; !keep {
			r.packetsSentTotal.DeleteLabelValues(k.src, k.dst, k.srcSite, k.dstSite, k.probe, k.family, k.dscp, k.pktSize, k.triggeredBy)
			r.repliesReceivedTotal.DeleteLabelValues(k.src, k.dst, k.srcSite, k.dstSite, k.probe, k.family, k.dscp, k.pktSize, k.triggeredBy)
			r.rttHist.DeleteLabelValues(k.src, k.dst, k.srcSite, k.dstSite, k.probe, k.family, k.dscp, k.pktSize, k.triggeredBy)
		}
	}
	r.mu.Lock()
	r.activeSeriesKeys = newSeries
	r.mu.Unlock()

	_ = r.saveCachedBundle(b)
	r.lastReconcileGauge.Set(float64(time.Now().Unix()))
	return nil
}

func (r *Runtime) startOneListener(ctx context.Context, selfID uint32, ds *v1.ListenerSpec) (*runningListener, error) {
	rl := &runningListener{
		specHash: listenerSpecHash(ds),
		bindKey:  fmt.Sprintf("%s|%s|%d", ds.GetProtocol(), ds.GetBind(), ds.GetPort()),
		spec:     ds,
	}
	var err error
	switch ds.GetProtocol() {
	case "udp":
		rl.udp, err = listeners.StartUDPListener(ctx, ds, selfID, r.keyRing, r.emitter, r.listenerMetrics)
	case "tcp":
		rl.tcp, err = listeners.StartTCPListenerWithOptions(ctx, ds, selfID, r.keyRing, r.emitter, listeners.ListenerOptions{
			ForbiddenTLSKeyPaths: r.forbiddenTLSKeyPaths(),
		}, r.listenerMetrics)
	default:
		err = fmt.Errorf("unsupported listener protocol %q", ds.GetProtocol())
	}
	if err != nil {
		return nil, err
	}
	return rl, nil
}

// reconcileListeners implements true keep-previous semantics (H5):
// - Unchanged listeners remain untouched.
// - Removed listeners are closed cleanly.
// - Changed listeners on a NEW bind/port start & verify BEFORE stopping the old one.
// - Failed listeners are recorded in failedListens (reported via LoadErrors) and retried on 30s loop.
func (r *Runtime) reconcileListeners(ctx context.Context, b *v1.AgentBundle) {
	desired := make(map[string]*v1.ListenerSpec, len(b.GetListeners()))
	for _, ls := range b.GetListeners() {
		desired[ls.GetName()] = ls
	}

	var removed []*runningListener
	var removeMetrics []string
	type changeItem struct {
		name     string
		oldRL    *runningListener
		newSpec  *v1.ListenerSpec
		sameBind bool
	}
	var changes []changeItem

	r.mu.Lock()
	for name, rl := range r.activeListens {
		ds, keep := desired[name]
		if !keep {
			removed = append(removed, rl)
			delete(r.activeListens, name)
			delete(r.failedListens, name)
			removeMetrics = append(removeMetrics, name)
			continue
		}
		if listenerSpecHash(ds) != rl.specHash {
			newBind := fmt.Sprintf("%s|%s|%d", ds.GetProtocol(), ds.GetBind(), ds.GetPort())
			changes = append(changes, changeItem{
				name:     name,
				oldRL:    rl,
				newSpec:  ds,
				sameBind: newBind == rl.bindKey,
			})
		}
	}
	for name, ds := range desired {
		if _, running := r.activeListens[name]; !running {
			changes = append(changes, changeItem{name: name, newSpec: ds})
		}
	}
	r.mu.Unlock()

	closeRL := func(rl *runningListener) {
		if rl == nil {
			return
		}
		if rl.udp != nil {
			_ = rl.udp.Close()
		}
		if rl.tcp != nil {
			_ = rl.tcp.Close()
		}
	}

	for _, rl := range removed {
		closeRL(rl)
	}
	if r.listenerMetrics != nil {
		for _, name := range removeMetrics {
			r.listenerMetrics.ReplayStateUtil.DeleteLabelValues(name)
		}
	}

	for _, ch := range changes {
		if ch.oldRL != nil && !ch.sameBind {
			// New bind address/port: start new BEFORE stopping old so failure keeps previous running!
			newRL, err := r.startOneListener(ctx, b.GetSenderAgentId(), ch.newSpec)
			if err != nil {
				r.logger.Warn("listener move failed; keeping previous listener running", "listener", ch.name, "err", err)
				r.emitter.Emit(ctx, events.ListenerLoadError, map[string]any{
					"listener":      ch.name,
					"reason":        err.Error(),
					"kept_previous": true,
				})
				r.mu.Lock()
				r.failedListens[ch.name] = fmt.Sprintf("listener %s kept previous: %v", ch.name, err)
				r.mu.Unlock()
				continue
			}
			closeRL(ch.oldRL)
			r.mu.Lock()
			r.activeListens[ch.name] = newRL
			delete(r.failedListens, ch.name)
			r.mu.Unlock()
			continue
		}

		// Same bind port or brand new listener: close old first if replacing in-place.
		if ch.oldRL != nil {
			closeRL(ch.oldRL)
			r.mu.Lock()
			delete(r.activeListens, ch.name)
			r.mu.Unlock()
		}
		newRL, err := r.startOneListener(ctx, b.GetSenderAgentId(), ch.newSpec)
		if err != nil {
			r.logger.Warn("listener start failed; will retry on 30s loop", "listener", ch.name, "err", err)
			r.emitter.Emit(ctx, events.ListenerLoadError, map[string]any{
				"listener":      ch.name,
				"reason":        err.Error(),
				"kept_previous": false,
			})
			r.mu.Lock()
			r.failedListens[ch.name] = fmt.Sprintf("listener %s failed: %v", ch.name, err)
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		r.activeListens[ch.name] = newRL
		delete(r.failedListens, ch.name)
		r.mu.Unlock()
	}
}

func (r *Runtime) retryFailedListeners(ctx context.Context) {
	r.mu.RLock()
	hasFailed := len(r.failedListens) > 0
	b := r.activeBundle
	r.mu.RUnlock()
	if !hasFailed || b == nil {
		return
	}
	r.reconcileMu.Lock()
	r.reconcileListeners(ctx, b)
	r.reconcileMu.Unlock()
}

func (r *Runtime) seriesKeyForSpec(spec *v1.ProbeSpec, triggeredBy string) probeSeriesKey {
	fam := spec.GetFamily()
	if fam == "" {
		fam = "ipv4"
	}
	return probeSeriesKey{
		src:         r.cfg.AgentID,
		dst:         spec.GetTargetName(),
		srcSite:     spec.GetSrcSite(),
		dstSite:     spec.GetDstSite(),
		probe:       spec.GetProbeName(),
		family:      fam,
		dscp:        strconv.FormatUint(uint64(spec.GetDscp()), 10),
		pktSize:     strconv.FormatUint(uint64(spec.GetPayloadBytes()), 10),
		triggeredBy: triggeredBy,
	}
}

func (r *Runtime) runProbeLoop(ctx context.Context, selfID uint32, spec *v1.ProbeSpec, ring *triggers.RingBuffer, rules []*triggers.CompiledRule, disp *triggers.Dispatcher) {
	defer r.probeWG.Done()
	interval := time.Duration(spec.GetIntervalMs()) * time.Millisecond
	if spec.GetType() == v1.ProbeType_PROBE_TYPE_PMTUD && spec.GetSweepIntervalMs() > 0 {
		interval = time.Duration(spec.GetSweepIntervalMs()) * time.Millisecond
	}
	if interval < time.Millisecond {
		interval = time.Second
	}
	owd := probes.NewOWDTracker(0)
	var tcpConn *probes.TCPPersistentConn
	if spec.GetType() == v1.ProbeType_PROBE_TYPE_TCP && !spec.GetBare() && spec.GetAppPing() {
		tcpConn = &probes.TCPPersistentConn{}
		defer tcpConn.Close()
	}

	sk := r.seriesKeyForSpec(spec, "")
	sentCtr := r.packetsSentTotal.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy)
	recvCtr := r.repliesReceivedTotal.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy)
	rttObs := r.rttHist.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			dst, ok := r.resolveAndCheckEgress(ctx, spec)
			if !ok {
				continue
			}

			// Single-flight overlap guard for Probe 7 (PMTUD) sweeps (Decision 10).
			var pmtudKey string
			if spec.GetType() == v1.ProbeType_PROBE_TYPE_PMTUD {
				pmtudKey = probes.FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), sk.family)
				r.pmtudInflightMu.Lock()
				if r.pmtudInflight[pmtudKey] {
					r.pmtudInflightMu.Unlock()
					r.pmtudSweepSkippedTotal.WithLabelValues(r.cfg.AgentID, spec.GetTargetName(), sk.family).Inc()
					continue
				}
				r.pmtudInflight[pmtudKey] = true
				r.pmtudInflightMu.Unlock()
			}

			outcome := probes.RunOnce(ctx, probes.RunEnv{
				SelfAgentID:          selfID,
				SenderState:          r.senderSt,
				KeyRing:              r.keyRing,
				Demuxer:              r.demuxer,
				Emitter:              r.emitter,
				TCPConn:              tcpConn,
				ForbiddenTLSKeyPaths: r.forbiddenTLSKeyPaths(),
			}, spec, dst, owd)

			if pmtudKey != "" {
				r.pmtudInflightMu.Lock()
				delete(r.pmtudInflight, pmtudKey)
				r.pmtudInflightMu.Unlock()
				if outcome.PathMTU > 0 {
					r.pmtudPathMTUGauge.WithLabelValues(r.cfg.AgentID, spec.GetTargetName(), outcome.Family).Set(float64(outcome.PathMTU))
				}
				if outcome.NextHopMTU > 0 {
					r.pmtudNextHopMTUGauge.WithLabelValues(r.cfg.AgentID, spec.GetTargetName(), outcome.Family).Set(float64(outcome.NextHopMTU))
				}
			}

			r.totalSent.Add(1)
			sentCtr.Inc()
			if outcome.Success {
				recvCtr.Inc()
				if spec.GetHistograms() != "none" {
					rttObs.Observe(outcome.RTT.Seconds())
				}
			}
			if ring != nil && disp != nil {
				disp.Evaluate(ctx, ring, rules, outcome, 0)
			}
		}
	}
}

func (r *Runtime) runTriggeredProbe(ctx context.Context, tr *v1.TriggerSpec, pinned netip.Addr, depth int) {
	spec := tr.GetTargetProbeSpec()
	if spec == nil {
		return
	}
	// Fixed 10-minute maximum wall-clock cap per trigger fire (docs/design.md §Cross-probe trigger mechanism).
	fireCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	r.mu.RLock()
	var selfID uint32
	if r.activeBundle != nil {
		selfID = r.activeBundle.GetSenderAgentId()
	}
	ev := r.egressEval
	disp := r.dispatcher
	r.mu.RUnlock()

	dst := pinned
	if !dst.IsValid() {
		var ok bool
		dst, ok = r.resolveAndCheckEgress(fireCtx, spec)
		if !ok {
			return
		}
	} else if ev != nil && !ev.AllowForProbe(dst, spec.GetAllowEgress()) {
		r.egressDeniedTotal.Inc()
		r.emitter.Emit(fireCtx, events.EgressDenied, map[string]any{
			"probe":          spec.GetProbeName(),
			"probe_instance": tr.GetName(),
			"target":         spec.GetTargetName(),
			"address":        dst.String(),
		})
		return
	}

	count := int(tr.GetCount())
	if count < 1 {
		count = 1
	}
	interval := time.Duration(tr.GetIntervalMs()) * time.Millisecond

	var chainRules []*triggers.CompiledRule
	var chainRing *triggers.RingBuffer
	if disp != nil && len(spec.GetTriggers()) > 0 {
		if compiled, err := disp.Compile(spec.GetTriggers()); err == nil && len(compiled) > 0 {
			chainRules = compiled
			chainRing = triggers.NewRingBuffer(max(64, count))
		}
	}

	for i := 0; i < count; i++ {
		if fireCtx.Err() != nil {
			return
		}
		if i > 0 && interval > 0 {
			if !sleepCtx(fireCtx, interval) {
				return
			}
		}
		outcome := probes.RunOnce(fireCtx, probes.RunEnv{
			SelfAgentID:          selfID,
			SenderState:          r.senderSt,
			KeyRing:              r.keyRing,
			Demuxer:              r.demuxer,
			Emitter:              r.emitter,
			ForbiddenTLSKeyPaths: r.forbiddenTLSKeyPaths(),
		}, spec, dst, nil)
		r.observeOutcome(spec, outcome, tr.GetSourceProbe())
		if chainRing != nil && disp != nil {
			disp.Evaluate(fireCtx, chainRing, chainRules, outcome, depth)
		}
	}
}

func (r *Runtime) resolveAndCheckEgress(ctx context.Context, spec *v1.ProbeSpec) (netip.Addr, bool) {
	addrStr := spec.GetTargetAddress()
	fam := spec.GetFamily()
	r.mu.RLock()
	ev := r.egressEval
	r.mu.RUnlock()

	if parsed, err := config.ParseStrictIP(addrStr); err == nil {
		if fam == "ipv4" && !parsed.Is4() {
			return netip.Addr{}, false
		}
		if fam == "ipv6" && !parsed.Is6() {
			return netip.Addr{}, false
		}
		if ev != nil && !ev.AllowForProbe(parsed, spec.GetAllowEgress()) {
			dec := ev.ExplainForProbe(parsed, spec.GetAllowEgress())
			r.egressDeniedTotal.Inc()
			r.emitter.Emit(ctx, events.EgressDenied, map[string]any{
				"probe":          spec.GetProbeName(),
				"probe_instance": probes.FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), fam),
				"target":         addrStr,
				"address":        parsed.String(),
				"rule":           dec.Rule,
			})
			return netip.Addr{}, false
		}
		return parsed, true
	}

	var addrs []netip.Addr
	var err error
	switch fam {
	case "ipv6":
		addrs, err = r.dnsCache.Resolve(ctx, addrStr, true)
	case "ipv4":
		addrs, err = r.dnsCache.Resolve(ctx, addrStr, false)
	default:
		addrs, err = r.dnsCache.Resolve(ctx, addrStr, false)
		if err != nil || len(addrs) == 0 {
			addrs, err = r.dnsCache.Resolve(ctx, addrStr, true)
		}
	}
	if err != nil || len(addrs) == 0 {
		r.dnsUnresolvedTotal.Inc()
		errStr := "nodata"
		if err != nil {
			errStr = err.Error()
		}
		r.emitter.Emit(ctx, events.DNSUnresolved, map[string]any{
			"probe":          spec.GetProbeName(),
			"probe_instance": probes.FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), fam),
			"target":         addrStr,
			"family":         fam,
			"error":          errStr,
		})
		return netip.Addr{}, false
	}

	// Filter all resolved IPs through egress policy, emitting egress:denied per denied IP.
	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ev == nil || ev.AllowForProbe(a, spec.GetAllowEgress()) {
			allowed = append(allowed, a)
		} else {
			dec := ev.ExplainForProbe(a, spec.GetAllowEgress())
			r.egressDeniedTotal.Inc()
			r.emitter.Emit(ctx, events.EgressDenied, map[string]any{
				"probe":          spec.GetProbeName(),
				"probe_instance": probes.FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), fam),
				"target":         addrStr,
				"address":        a.String(),
				"rule":           dec.Rule,
			})
		}
	}
	if len(allowed) == 0 {
		return netip.Addr{}, false
	}
	idx := r.dnsRR.Add(1) - 1
	return allowed[idx%uint64(len(allowed))], true
}

func (r *Runtime) observeOutcome(spec *v1.ProbeSpec, o probes.Outcome, triggeredBy string) {
	r.totalSent.Add(1)
	sk := r.seriesKeyForSpec(spec, triggeredBy)
	r.packetsSentTotal.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy).Inc()
	if o.Success {
		r.repliesReceivedTotal.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy).Inc()
		if spec.GetHistograms() != "none" {
			r.rttHist.WithLabelValues(sk.src, sk.dst, sk.srcSite, sk.dstSite, sk.probe, sk.family, sk.dscp, sk.pktSize, sk.triggeredBy).Observe(o.RTT.Seconds())
		}
	}
}

func (r *Runtime) pollLoop(ctx context.Context) {
	defer r.pollWG.Done()
	backoff := 200 * time.Millisecond
	epIdx := 0

	for ctx.Err() == nil {
		// Check if cert/trust reload requested a fresh gRPC connection (H5).
		select {
		case <-r.cpReconnectCh:
			if r.cpConn != nil {
				_ = r.cpConn.Close()
				r.cpConn = nil
				r.cpClient = nil
			}
		default:
		}

		client, err := r.ensureCPClient(epIdx)
		if err != nil {
			r.cpConnected.Store(false)
			r.cpConnectedGauge.Set(0)
			r.reconcileFailuresTotal.WithLabelValues("dial").Inc()
			r.setLastCPErr(err.Error())
			epIdx++
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}

		// Fix H1: if running on a keyless cached bundle (or KeyRing is empty while bundle
		// requires HMAC keys), send empty KnownVersionToken so CP delivers full keys!
		var knownTok, appliedTok, rejTok string
		var loadErrs []string
		r.mu.RLock()
		if r.activeBundle != nil {
			appliedTok = r.activeBundle.GetVersionToken()
			if !r.usingCached.Load() && (r.keyRing.Count() > 0 || !bundleNeedsHMACKeys(r.activeBundle)) {
				knownTok = appliedTok
			}
		}
		rejTok = r.rejectedVersion
		for _, msg := range r.failedListens {
			loadErrs = append(loadErrs, msg)
		}
		r.mu.RUnlock()

		waitSec := uint32(30)
		rpcTimeout := 45 * time.Second
		if !r.cpConnected.Load() {
			waitSec = 0
			rpcTimeout = 5 * time.Second
		}

		fctx, fcancel := context.WithTimeout(ctx, rpcTimeout)
		resp, err := client.FetchConfig(fctx, &v1.FetchConfigRequest{
			AgentId:              r.cfg.AgentID,
			KnownVersionToken:    knownTok,
			WaitSeconds:          waitSec,
			AppliedVersionToken:  appliedTok,
			RejectedVersionToken: rejTok,
			LoadErrors:           loadErrs,
		})
		fcancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.cpConnected.Store(false)
			r.cpConnectedGauge.Set(0)
			r.reconcileFailuresTotal.WithLabelValues(classifyReconcileErr(err)).Inc()
			r.setLastCPErr(err.Error())
			if r.cpConn != nil {
				_ = r.cpConn.Close()
				r.cpConn = nil
				r.cpClient = nil
			}
			epIdx++
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}

		backoff = 200 * time.Millisecond
		r.cpConnected.Store(true)
		r.cpConnectedGauge.Set(1)
		r.usingCached.Store(false)
		r.usingCachedGauge.Set(0)
		r.setLastCPErr("")

		if resp.GetUnchanged() {
			// Refresh relative key validity durations on Unchanged responses (security-spec.md §283).
			if len(resp.GetKeys()) > 0 {
				r.keyRing.Replace(resp.GetKeys())
				r.syncPSKWindowMetrics()
			}
		} else if resp.GetBundle() != nil {
			if err := r.ReconcileBundle(ctx, resp.GetBundle()); err != nil {
				r.logger.Error("bundle reconciliation failed", "err", err)
			}
		}
	}
}

func bundleNeedsHMACKeys(b *v1.AgentBundle) bool {
	if b == nil {
		return false
	}
	for _, l := range b.GetListeners() {
		if l.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			return true
		}
	}
	for _, p := range b.GetProbes() {
		if p.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			return true
		}
	}
	return false
}

func classifyReconcileErr(err error) string {
	st, ok := status.FromError(err)
	if !ok {
		return "dial"
	}
	switch st.Code() {
	case codes.Unauthenticated:
		return "unauthenticated"
	case codes.PermissionDenied:
		return "permission_denied"
	case codes.Unavailable:
		return "unavailable"
	case codes.DeadlineExceeded:
		return "deadline_exceeded"
	default:
		return "other"
	}
}

func (r *Runtime) ensureCPClient(epIdx int) (FetchClient, error) {
	if r.cpClient != nil {
		return r.cpClient, nil
	}
	if len(r.cfg.CPEndpoints) == 0 {
		return nil, errors.New("no cp_endpoints configured")
	}
	target := r.cfg.CPEndpoints[epIdx%len(r.cfg.CPEndpoints)]
	if r.trustRel == nil || r.certRel == nil {
		return nil, errors.New("agent requires cert_path, key_path, and trust_bundle_path for mTLS CP connection")
	}
	tlsCfg, err := tlsutil.OutboundReloading(r.trustRel, r.certRel, r.cfg.ServerName)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(
		target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                15 * time.Second,
			Timeout:             5 * time.Second,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		return nil, err
	}
	if r.cpConn != nil {
		_ = r.cpConn.Close()
	}
	r.cpConn = conn
	r.cpClient = v1.NewControlPlaneClient(conn)
	return r.cpClient, nil
}

func (r *Runtime) saveCachedBundle(b *v1.AgentBundle) error {
	// Never persist plaintext pair keys on disk: strip Keys before writing last_reconciled.bundle.
	clone := proto.Clone(b).(*v1.AgentBundle)
	clone.Keys = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(filepath.Join(r.stateDir, cachedBundleFile), raw, 0o600)
}

func (r *Runtime) loadCachedBundle() (*v1.AgentBundle, error) {
	raw, _, err := platform.ReadRegularFileLimited(filepath.Join(r.stateDir, cachedBundleFile), 32*1024*1024, true)
	if err != nil {
		return nil, err
	}
	var b v1.AgentBundle
	if err := proto.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (r *Runtime) setLastCPErr(s string) {
	r.mu.Lock()
	r.lastCPErr = s
	r.mu.Unlock()
}

// ReconcileCount returns the total number of bundle reconciliations performed.
func (r *Runtime) ReconcileCount() uint64 {
	return r.reconcileCount.Load()
}

// StatusSnapshot builds the current AgentAdmin status view.
func (r *Runtime) StatusSnapshot() admin.StatusSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var listenerViews []*v1.AgentListenerStatus
	for name, rl := range r.activeListens {
		listenerViews = append(listenerViews, &v1.AgentListenerStatus{
			Name:      name,
			Protocol:  rl.spec.GetProtocol(),
			Bind:      fmt.Sprintf("%s:%d", rl.spec.GetBind(), rl.spec.GetPort()),
			Bound:     true,
			LoadError: r.failedListens[name],
		})
	}
	for name, msg := range r.failedListens {
		if _, running := r.activeListens[name]; !running {
			listenerViews = append(listenerViews, &v1.AgentListenerStatus{
				Name:      name,
				Bound:     false,
				LoadError: msg,
			})
		}
	}
	var dnsViews []*v1.AgentDNSStatus
	if r.dnsCache != nil {
		for _, e := range r.dnsCache.Snapshot() {
			ips := make([]string, 0, len(e.Addrs))
			for _, a := range e.Addrs {
				ips = append(ips, a.String())
			}
			dnsViews = append(dnsViews, &v1.AgentDNSStatus{
				Hostname:    e.Name,
				ResolvedIps: ips,
			})
		}
	}
	snap := admin.StatusSnapshot{
		AgentID:                 r.cfg.AgentID,
		ActiveListeners:         uint32(len(r.activeListens)),
		CPConnected:             r.cpConnected.Load(),
		UsingCachedBundle:       r.usingCached.Load(),
		LastCPError:             r.lastCPErr,
		TotalProbesSent:         r.totalSent.Load(),
		TotalTriggersFired:      r.totalTrigs.Load(),
		PSKKeysInWindowSender:   uint32(r.keyRing.KeysInWindow("sender")),
		PSKKeysInWindowReceiver: uint32(r.keyRing.KeysInWindow("receiver")),
		Listeners:               listenerViews,
		DNSCache:                dnsViews,
	}
	if r.activeBundle != nil {
		snap.SenderAgentID = r.activeBundle.GetSenderAgentId()
		snap.KeyEpoch = r.activeBundle.GetKeyEpoch()
		snap.BundleVersionToken = r.activeBundle.GetVersionToken()
		snap.ConfigGeneration = r.activeBundle.GetConfigGeneration()
		snap.InventoryGen = r.activeBundle.GetInventoryGeneration()
		snap.PSKGeneration = r.activeBundle.GetPskGeneration()
		snap.ActiveProbes = uint32(len(r.activeBundle.GetProbes()))
	}
	return snap
}

func listenerSpecHash(s *v1.ListenerSpec) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d|%d|%s|%v",
		s.GetProtocol(), s.GetBind(), s.GetPort(), s.GetAuth(),
		s.GetMaxConns(), s.GetIdleTimeoutMs(), s.GetReplayStateTotal(), s.GetReplayStatePerSource(),
		s.GetTlsOption(), s.GetAclSourceCidrs())
}

func readAgentLifecycle(stateDir string) string {
	raw, err := os.ReadFile(filepath.Join(stateDir, lifecycleFile))
	if err != nil {
		return "none"
	}
	switch strings.TrimSpace(string(raw)) {
	case "clean", "stopped":
		return "clean"
	case "running", "loading":
		return "unclean"
	default:
		return "none"
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
