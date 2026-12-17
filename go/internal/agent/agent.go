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
	"net/netip"
	"os"
	"path/filepath"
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
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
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
	Config        *config.AgentConfig
	FetchClient   FetchClient // optional override for tests
	Logger        *slog.Logger
	SkipAdminSock bool
	SkipWatchdog  bool
}

type runningListener struct {
	specHash string
	udp      *listeners.UDPListener
	tcp      *listeners.TCPListener
}

// Runtime is the complete RouteSight Agent daemon.
type Runtime struct {
	cfg             *config.AgentConfig
	skipWatchdog    bool
	logger          *slog.Logger
	stateDir        string
	runDir          string
	senderSt        *probes.SenderState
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

	certRel  *tlsutil.ReloadingCert
	trustRel *tlsutil.ReloadingTrustBundle
	cpClient FetchClient
	cpConn   *grpc.ClientConn

	// Metrics matching dashboards/alerts/routesight.yaml
	rttHist              *prometheus.HistogramVec
	owdFwdHist           *prometheus.HistogramVec
	owdRevHist           *prometheus.HistogramVec
	jitterHist           *prometheus.HistogramVec
	tcpConnectHist       *prometheus.HistogramVec
	tcpTLSHist           *prometheus.HistogramVec
	tcpRetransTotal      *prometheus.CounterVec
	probeSendErrTotal    *prometheus.CounterVec
	packetsSentTotal     *prometheus.CounterVec
	repliesRecvTotal     *prometheus.CounterVec
	probeTotal           *prometheus.CounterVec
	cpConnectedGauge     prometheus.Gauge
	usingCachedGauge     prometheus.Gauge
	startTimeGauge       prometheus.Gauge
	lastReconcileGauge   prometheus.Gauge
	triggerFiresTotal    *prometheus.CounterVec
	triggerBudgetTotal   *prometheus.CounterVec
	dnsUnresolvedTotal   prometheus.Counter
	egressDeniedTotal    prometheus.Counter
	tlsCertNotAfterGauge prometheus.Gauge
	totalSent            atomic.Uint64
	totalTrigs           atomic.Uint64
	reconcileCount       atomic.Uint64
	dnsRR                atomic.Uint64
	cpConnected          atomic.Bool
	usingCached          atomic.Bool

	reconcileMu   sync.Mutex
	mu            sync.RWMutex
	lastCPErr     string
	activeBundle  *v1.AgentBundle
	egressEval    *config.EgressEvaluator
	dispatcher    *triggers.Dispatcher
	activeListens map[string]*runningListener
	probeCancel   context.CancelFunc
	probeWG       sync.WaitGroup
	cancel        context.CancelFunc
	pollWG        sync.WaitGroup
}

// New initializes the Agent runtime (sender.state, event emitter, metrics registry, DNS cache).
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
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		return nil, err
	}

	// Best-effort Linux privilege drop / accept_redirects check.
	if err := platform.CheckLinuxAgentPrivilegeDrop(); err != nil {
		logger.Warn("privilege drop check warning", "err", err)
	}
	if ifaces, err := platform.CheckAcceptRedirects(); err == nil && len(ifaces) > 0 {
		logger.Warn("kernel accept_redirects enabled on interfaces", "interfaces", ifaces)
	}

	ss, reset, err := probes.LoadOrInitSenderState(stateDir)
	if err != nil {
		return nil, fmt.Errorf("sender.state: %w", err)
	}

	var logWriter *eventlog.RotatingWriter
	evOut := io.Discard
	if cfg.EventLog.Path != "" {
		lw, err := eventlog.NewRotatingWriter(eventlog.RotatingOptions{
			Path:       cfg.EventLog.Path,
			MaxSizeMB:  cfg.EventLog.MaxSizeMB,
			MaxBackups: cfg.EventLog.MaxBackups,
		})
		if err != nil {
			return nil, fmt.Errorf("eventlog writer: %w", err)
		}
		logWriter = lw
		evOut = lw
	}

	emitter := events.NewEmitter("agent", cfg.AgentID, evOut, events.Hooks{})
	if reset {
		emitter.Emit(context.Background(), events.SenderStateReset, map[string]any{"agent": cfg.AgentID})
	}

	reg := metrics.NewRegistry()
	rttHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_rtt_seconds",
		Help:    "Observed probe RTT in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target", "type"})
	owdFwdHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_owd_forward_seconds",
		Help:    "Observed Probe 2 forward one-way queuing delay in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target", "type"})
	owdRevHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_owd_reverse_seconds",
		Help:    "Observed Probe 2 reverse one-way queuing delay in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target", "type"})
	jitterHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_jitter_seconds",
		Help:    "Observed Probe 2 inter-packet delay variation (IPDV) in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target", "type"})
	tcpConnectHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_tcp_connect_seconds",
		Help:    "Observed Probe 3 TCP handshake duration in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target"})
	tcpTLSHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "routesight_probe_tcp_tls_seconds",
		Help:    "Observed Probe 3 TLS handshake duration in seconds.",
		Buckets: metrics.LatencyBuckets,
	}, []string{"test_set", "probe", "target"})
	tcpRetransTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_probe_tcp_retransmits_total",
		Help: "Total TCP retransmissions observed on Probe 3 sockets.",
	}, []string{"test_set", "probe", "target"})
	probeSendErrTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_probe_send_errors_total",
		Help: "Total probe send/runtime errors by reason.",
	}, []string{"test_set", "probe", "target", "reason"})
	packetsSentTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_packets_sent_total",
		Help: "Total probe packets/requests sent per pair.",
	}, []string{"test_set", "probe", "target", "type"})
	repliesRecvTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_replies_received_total",
		Help: "Total probe replies received per pair.",
	}, []string{"test_set", "probe", "target", "type"})
	probeTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_probe_samples_total",
		Help: "Total probe executions by outcome.",
	}, []string{"test_set", "probe", "target", "type", "outcome"})
	cpConnectedGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_cp_connected",
		Help: "1 if the agent currently has a healthy CP FetchConfig session.",
	})
	usingCachedGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_using_cached_bundle",
		Help: "1 if the agent is running on last_reconciled.bundle without live CP sync.",
	})
	startTimeGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_start_time_seconds",
		Help: "Unix timestamp when the RouteSight daemon process started.",
	})
	startTimeGauge.Set(float64(time.Now().Unix()))
	lastReconcileGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_agent_last_reconcile_timestamp_seconds",
		Help: "Unix timestamp of the most recent successful bundle reconciliation.",
	})
	triggerFiresTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_trigger_fires_total",
		Help: "Total cross-probe trigger fires by trigger_id.",
	}, []string{"trigger_id"})
	triggerBudgetTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_trigger_budget_exhausted_total",
		Help: "Total cross-probe trigger fires suppressed by hourly budget.",
	}, []string{"trigger_id"})
	dnsUnresolvedTotal := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_dns_unresolved_total",
		Help: "Total target DNS resolution failures.",
	})
	egressDeniedTotal := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_egress_denied_total",
		Help: "Total live probe destinations denied by egress policy.",
	})
	tlsCertNotAfterGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_after_seconds",
		Help: "Unix timestamp when the active agent TLS leaf certificate expires.",
	})
	reg.MustRegister(rttHist, owdFwdHist, owdRevHist, jitterHist, tcpConnectHist, tcpTLSHist,
		tcpRetransTotal, probeSendErrTotal, packetsSentTotal, repliesRecvTotal,
		probeTotal, cpConnectedGauge, usingCachedGauge, startTimeGauge, lastReconcileGauge,
		triggerFiresTotal, triggerBudgetTotal, dnsUnresolvedTotal, egressDeniedTotal, tlsCertNotAfterGauge)

	rt := &Runtime{
		cfg:                  cfg,
		skipWatchdog:         opts.SkipWatchdog,
		logger:               logger,
		stateDir:             stateDir,
		runDir:               runDir,
		senderSt:             ss,
		dnsCache:             dns.NewCache(platform.NewDNSResolver(), platform.DNSQueryOpts{}),
		demuxer:              icmperr.NewDemuxer(emitter, reg, icmperr.DefaultQueueDepth),
		keyRing:              listeners.NewKeyRing(nil),
		listenerMetrics:      listeners.NewMetrics(reg),
		registry:             reg,
		emitter:              emitter,
		logWriter:            logWriter,
		health:               health.New(),
		cpClient:             opts.FetchClient,
		rttHist:              rttHist,
		owdFwdHist:           owdFwdHist,
		owdRevHist:           owdRevHist,
		jitterHist:           jitterHist,
		tcpConnectHist:       tcpConnectHist,
		tcpTLSHist:           tcpTLSHist,
		tcpRetransTotal:      tcpRetransTotal,
		probeSendErrTotal:    probeSendErrTotal,
		packetsSentTotal:     packetsSentTotal,
		repliesRecvTotal:     repliesRecvTotal,
		probeTotal:           probeTotal,
		cpConnectedGauge:     cpConnectedGauge,
		usingCachedGauge:     usingCachedGauge,
		startTimeGauge:       startTimeGauge,
		lastReconcileGauge:   lastReconcileGauge,
		triggerFiresTotal:    triggerFiresTotal,
		triggerBudgetTotal:   triggerBudgetTotal,
		dnsUnresolvedTotal:   dnsUnresolvedTotal,
		egressDeniedTotal:    egressDeniedTotal,
		tlsCertNotAfterGauge: tlsCertNotAfterGauge,
		activeListens:        make(map[string]*runningListener),
	}

	cleanupOnErr := func() {
		emitter.Close()
		if logWriter != nil {
			_ = logWriter.Close()
		}
	}

	if cfg.CertPath != "" && cfg.KeyPath != "" {
		rt.certRel, err = tlsutil.NewReloadingCert(cfg.CertPath, cfg.KeyPath, "", logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				tlsCertNotAfterGauge.Set(float64(leaf.NotAfter.Unix()))
			}
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load agent cert: %w", err)
		}
		if rt.certRel.Leaf() != nil {
			tlsCertNotAfterGauge.Set(float64(rt.certRel.Leaf().NotAfter.Unix()))
		}
	}
	if cfg.TrustBundlePath != "" {
		rt.trustRel, err = tlsutil.NewReloadingTrustBundle(cfg.TrustBundlePath, logger, nil)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load agent trust bundle: %w", err)
		}
	}

	if cfg.MetricsPush.Endpoint != "" {
		allowInsec := cfg.MetricsPush.AllowInsecureLoopback != nil && bool(*cfg.MetricsPush.AllowInsecureLoopback)
		if err := metrics.ValidateEndpoint(cfg.MetricsPush.Endpoint, allowInsec); err != nil {
			cleanupOnErr()
			return nil, err
		}
		rt.pusher = metrics.NewPusher(reg, metrics.PushConfig{
			Endpoint:      cfg.MetricsPush.Endpoint,
			ExtLabelName:  "agent",
			ExtLabelValue: cfg.AgentID,
			FlushInterval: cfg.MetricsPush.FlushInterval.Duration,
			BufferCap:     cfg.MetricsPush.BufferCapacity,
			Client:        tlsutil.HTTPClient(rt.trustRel, rt.certRel, 30*time.Second),
			AuthHeader:    platform.BearerAuthHeaderFunc(cfg.MetricsPush.BearerTokenPath),
			Logger:        logger,
		})
	}

	return rt, nil
}

// Start boots cached bundle fallback, AgentAdmin socket, metrics pusher,
// eventlog forwarder, and the CP long-poll FetchConfig loop.
func (r *Runtime) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel

	_ = platform.WriteFileAtomic(filepath.Join(r.stateDir, lifecycleFile), []byte("running\n"), 0o600)

	if r.certRel != nil {
		r.certRel.StartPoll(runCtx)
	}
	if r.trustRel != nil {
		r.trustRel.StartPoll(runCtx)
	}
	r.stopICMPReaders = r.demuxer.StartReaders(runCtx)
	if !r.skipWatchdog {
		r.health.StartWatchdog(runCtx, 15*time.Second)
	}

	// Hydrate cached last_reconciled.bundle so agent survives CP outage on boot.
	if cached, err := r.loadCachedBundle(); err == nil && cached != nil {
		r.usingCached.Store(true)
		r.usingCachedGauge.Set(1)
		if rerr := r.ReconcileBundle(runCtx, cached); rerr != nil {
			r.logger.Warn("cached bundle reconciliation failed", "err", rerr)
		}
	}

	// Start AgentAdmin read-only Unix socket.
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

	// Optional VictoriaLogs forwarder.
	if r.cfg.EventLog.Path != "" && r.cfg.EventLog.ForwardEndpoint != "" {
		allowInsec := r.cfg.EventLog.AllowInsecure != nil && bool(*r.cfg.EventLog.AllowInsecure)
		fwd, err := eventlog.StartForwarder(runCtx, eventlog.ForwarderConfig{
			LogPath:               r.cfg.EventLog.Path,
			Endpoint:              r.cfg.EventLog.ForwardEndpoint,
			StreamFields:          "service,agent",
			AllowInsecureLoopback: allowInsec,
			AuthHeader:            platform.BearerAuthHeaderFunc(r.cfg.EventLog.BearerTokenPath),
			Client:                tlsutil.HTTPClient(r.trustRel, r.certRel, 15*time.Second),
			Logger:                r.logger,
		})
		if err != nil {
			r.logger.Warn("eventlog forwarder start failed", "err", err)
		} else {
			r.logFwd = fwd
		}
	}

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

// Stop gracefully stops probes, listeners, long-poll loop, AgentAdmin, and flushes telemetry.
func (r *Runtime) Stop() error {
	_ = platform.NotifySystemd("STOPPING=1")
	if r.cancel != nil {
		r.cancel()
	}
	r.pollWG.Wait()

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
	if r.adminSrv != nil {
		r.adminSrv.Stop()
	}
	if r.stopICMPReaders != nil {
		r.stopICMPReaders()
	}
	if r.cpConn != nil {
		_ = r.cpConn.Close()
	}
	if r.pusher != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		r.pusher.PushFinalShutdown(sctx)
		scancel()
	}
	if r.emitter != nil {
		r.emitter.Close()
	}
	if r.logFwd != nil {
		_ = r.logFwd.CloseWithFlush(2 * time.Second)
	}
	if r.logWriter != nil {
		_ = r.logWriter.Close()
	}
	_ = platform.WriteFileAtomic(filepath.Join(r.stateDir, lifecycleFile), []byte("stopped\n"), 0o600)
	return nil
}

// ReconcileBundle atomically swaps keys, egress policy, listeners (keep-previous),
// and probe schedules to match b, persisting last_reconciled.bundle (keyless) to disk.
func (r *Runtime) ReconcileBundle(ctx context.Context, b *v1.AgentBundle) error {
	if b == nil {
		return errors.New("nil bundle")
	}
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()

	// Build live egress evaluator from bundle snapshot.
	var ev *config.EgressEvaluator
	if ep := b.GetEgressPolicy(); ep != nil {
		addrSets := make(map[string][]string, len(ep.GetAddressSets()))
		for k, v := range ep.GetAddressSets() {
			addrSets[k] = v.GetValues()
		}
		var err error
		ev, err = config.NewEgressEvaluator(config.EgressPolicy{
			DenylistExclude: ep.GetDenylistExclude(),
			Deny:            ep.GetDeny(),
			Allow:           ep.GetAllow(),
		}, addrSets)
		if err != nil {
			return fmt.Errorf("compile bundle egress policy: %w", err)
		}
	} else {
		ev, _ = config.NewEgressEvaluator(config.EgressPolicy{}, nil)
	}

	// Swap key ring immediately so listeners & senders see new keys before schedule swap.
	r.reconcileCount.Add(1)
	r.keyRing.Replace(b.GetKeys())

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
	)
	disp.OnBudgetExhausted = func(triggerID string) {
		r.triggerBudgetTotal.WithLabelValues(triggerID).Inc()
	}

	// Reconcile listeners with keep-previous semantics (without holding r.mu across I/O).
	r.reconcileListeners(ctx, b)

	// Swap probe workers.
	r.mu.Lock()
	oldCancel := r.probeCancel
	r.activeBundle = b
	r.egressEval = ev
	r.dispatcher = disp
	pCtx, pCancel := context.WithCancel(ctx)
	r.probeCancel = pCancel
	r.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
		r.probeWG.Wait()
	}

	for _, ps := range b.GetProbes() {
		spec := ps
		var ring *triggers.RingBuffer
		var compiledRules []*triggers.CompiledRule
		if len(spec.GetTriggers()) > 0 {
			interval := time.Duration(spec.GetIntervalMs()) * time.Millisecond
			ring = triggers.NewRingBuffer(triggers.RingCapacityFor(maxWin, interval))
			compiledRules, _ = disp.Compile(spec.GetTriggers())
		}
		r.probeWG.Add(1)
		go r.runProbeLoop(pCtx, b.GetSenderAgentId(), spec, ring, compiledRules, disp)
	}

	_ = r.saveCachedBundle(b)
	r.lastReconcileGauge.Set(float64(time.Now().Unix()))
	return nil
}

func (r *Runtime) reconcileListeners(ctx context.Context, b *v1.AgentBundle) {
	desired := make(map[string]*v1.ListenerSpec, len(b.GetListeners()))
	for _, ls := range b.GetListeners() {
		desired[ls.GetName()] = ls
	}

	var toClose []*runningListener
	var toRemoveMetrics []string
	var toStart []string

	r.mu.Lock()
	for name, rl := range r.activeListens {
		ds, keep := desired[name]
		if !keep || listenerSpecHash(ds) != rl.specHash {
			toClose = append(toClose, rl)
			delete(r.activeListens, name)
			if !keep {
				toRemoveMetrics = append(toRemoveMetrics, name)
			}
		}
	}
	for name := range desired {
		if _, running := r.activeListens[name]; !running {
			toStart = append(toStart, name)
		}
	}
	r.mu.Unlock()

	// Perform blocking Close() outside r.mu.
	for _, rl := range toClose {
		if rl.udp != nil {
			_ = rl.udp.Close()
		}
		if rl.tcp != nil {
			_ = rl.tcp.Close()
		}
	}
	if r.listenerMetrics != nil {
		for _, name := range toRemoveMetrics {
			r.listenerMetrics.ReplayStateUtil.DeleteLabelValues(name)
		}
	}

	// Start newly added or changed listeners outside r.mu.
	started := make(map[string]*runningListener, len(toStart))
	for _, name := range toStart {
		ds := desired[name]
		rl := &runningListener{specHash: listenerSpecHash(ds)}
		var err error
		switch ds.GetProtocol() {
		case "udp":
			rl.udp, err = listeners.StartUDPListener(ctx, ds, b.GetSenderAgentId(), r.keyRing, r.emitter, r.listenerMetrics)
		case "tcp":
			rl.tcp, err = listeners.StartTCPListener(ctx, ds, b.GetSenderAgentId(), r.keyRing, r.emitter, r.listenerMetrics)
		default:
			err = fmt.Errorf("unsupported listener protocol %q", ds.GetProtocol())
		}
		if err != nil {
			r.logger.Warn("listener start failed", "listener", name, "err", err)
			r.emitter.Emit(ctx, events.ListenerLoadError, map[string]any{"listener": name, "err": err.Error()})
			continue
		}
		started[name] = rl
	}

	if len(started) > 0 {
		r.mu.Lock()
		for name, rl := range started {
			r.activeListens[name] = rl
		}
		r.mu.Unlock()
	}
}

func (r *Runtime) runProbeLoop(ctx context.Context, selfID uint32, spec *v1.ProbeSpec, ring *triggers.RingBuffer, rules []*triggers.CompiledRule, disp *triggers.Dispatcher) {
	defer r.probeWG.Done()
	interval := time.Duration(spec.GetIntervalMs()) * time.Millisecond
	if interval < 100*time.Millisecond {
		interval = time.Second
	}
	owd := probes.NewOWDTracker(500 * time.Millisecond)
	// Cache steady-state Prometheus handles once per probe loop to avoid per-sample map lookups.
	tsName, pName, tName, pType := spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName(), spec.GetType().String()
	okCounter := r.probeTotal.WithLabelValues(tsName, pName, tName, pType, "ok")
	sentCounter := r.packetsSentTotal.WithLabelValues(tsName, pName, tName, pType)
	recvCounter := r.repliesRecvTotal.WithLabelValues(tsName, pName, tName, pType)
	rttObs := r.rttHist.WithLabelValues(tsName, pName, tName, pType)
	isUDP := spec.GetType() == v1.ProbeType_PROBE_TYPE_UDP_TWOWAY
	isTCP := spec.GetType() == v1.ProbeType_PROBE_TYPE_TCP
	var owdFwdObs, owdRevObs, jitterObs, tcpConnObs, tcpTLSObs prometheus.Observer
	var tcpRetransCnt prometheus.Counter
	if isUDP {
		owdFwdObs = r.owdFwdHist.WithLabelValues(tsName, pName, tName, pType)
		owdRevObs = r.owdRevHist.WithLabelValues(tsName, pName, tName, pType)
		jitterObs = r.jitterHist.WithLabelValues(tsName, pName, tName, pType)
	}
	if isTCP {
		tcpConnObs = r.tcpConnectHist.WithLabelValues(tsName, pName, tName)
		tcpTLSObs = r.tcpTLSHist.WithLabelValues(tsName, pName, tName)
		tcpRetransCnt = r.tcpRetransTotal.WithLabelValues(tsName, pName, tName)
	}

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
			outcome := probes.RunOnce(ctx, probes.RunEnv{
				SelfAgentID: selfID,
				SenderState: r.senderSt,
				KeyRing:     r.keyRing,
				Demuxer:     r.demuxer,
				Emitter:     r.emitter,
			}, spec, dst, owd)
			if outcome.Success {
				sentCounter.Inc()
				r.totalSent.Add(1)
				okCounter.Inc()
				recvCounter.Inc()
				rttObs.Observe(outcome.RTT.Seconds())
				if isUDP {
					owdFwdObs.Observe(outcome.OWDForward.Seconds())
					owdRevObs.Observe(outcome.OWDReverse.Seconds())
					jitterObs.Observe(outcome.Jitter.Seconds())
				}
				if isTCP {
					if outcome.ConnectTime > 0 {
						tcpConnObs.Observe(outcome.ConnectTime.Seconds())
					}
					if outcome.TLSTime > 0 {
						tcpTLSObs.Observe(outcome.TLSTime.Seconds())
					}
					if outcome.Retransmits > 0 {
						tcpRetransCnt.Add(float64(outcome.Retransmits))
					}
				}
			} else {
				if isTCP {
					if outcome.ConnectTime > 0 {
						tcpConnObs.Observe(outcome.ConnectTime.Seconds())
					}
					if outcome.TLSTime > 0 {
						tcpTLSObs.Observe(outcome.TLSTime.Seconds())
					}
					if outcome.Retransmits > 0 {
						tcpRetransCnt.Add(float64(outcome.Retransmits))
					}
				}
				r.observeOutcome(spec, outcome)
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
		dst, ok = r.resolveAndCheckEgress(ctx, spec)
		if !ok {
			return
		}
	} else if ev != nil && !ev.Allow(dst) {
		r.egressDeniedTotal.Inc()
		r.emitter.Emit(ctx, events.EgressDenied, map[string]any{
			"probe_instance": tr.GetName(),
			"dst":            dst.String(),
		})
		return
	}
	outcome := probes.RunOnce(ctx, probes.RunEnv{
		SelfAgentID: selfID,
		SenderState: r.senderSt,
		KeyRing:     r.keyRing,
		Demuxer:     r.demuxer,
		Emitter:     r.emitter,
	}, spec, dst, nil)
	r.observeOutcome(spec, outcome)
	if disp != nil && len(spec.GetTriggers()) > 0 {
		if rules, err := disp.Compile(spec.GetTriggers()); err == nil && len(rules) > 0 {
			ring := triggers.NewRingBuffer(64)
			disp.Evaluate(ctx, ring, rules, outcome, depth)
		}
	}
}

func (r *Runtime) resolveAndCheckEgress(ctx context.Context, spec *v1.ProbeSpec) (netip.Addr, bool) {
	addrStr := spec.GetTargetAddress()
	r.mu.RLock()
	ev := r.egressEval
	r.mu.RUnlock()

	if parsed, err := config.ParseStrictIP(addrStr); err == nil {
		if ev != nil && !ev.Allow(parsed) {
			r.egressDeniedTotal.Inc()
			r.emitter.Emit(ctx, events.EgressDenied, map[string]any{
				"probe_instance": probes.FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
				"dst":            parsed.String(),
			})
			return netip.Addr{}, false
		}
		return parsed, true
	}

	addrs, err := r.dnsCache.Resolve(ctx, addrStr, false)
	if err != nil || len(addrs) == 0 {
		addrs, err = r.dnsCache.Resolve(ctx, addrStr, true)
	}
	if err != nil || len(addrs) == 0 {
		r.dnsUnresolvedTotal.Inc()
		r.emitter.Emit(ctx, events.DNSUnresolved, map[string]any{
			"probe_instance": probes.FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"host":           addrStr,
		})
		return netip.Addr{}, false
	}

	// Filter all resolved IPs through egress policy and round-robin across allowed IPs.
	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ev == nil || ev.Allow(a) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		r.egressDeniedTotal.Inc()
		r.emitter.Emit(ctx, events.EgressDenied, map[string]any{
			"probe_instance": probes.FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"dst":            addrs[0].String(),
		})
		return netip.Addr{}, false
	}
	idx := r.dnsRR.Add(1) - 1
	return allowed[idx%uint64(len(allowed))], true
}

func (r *Runtime) observeOutcome(spec *v1.ProbeSpec, o probes.Outcome) {
	r.totalSent.Add(1)
	tsName, pName, tName, pType := spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName(), spec.GetType().String()
	r.packetsSentTotal.WithLabelValues(tsName, pName, tName, pType).Inc()
	outcomeLbl := "ok"
	if !o.Success {
		outcomeLbl = o.ErrorReason
		if outcomeLbl == "" {
			outcomeLbl = "fail"
		}
		r.probeSendErrTotal.WithLabelValues(tsName, pName, tName, outcomeLbl).Inc()
	} else {
		r.repliesRecvTotal.WithLabelValues(tsName, pName, tName, pType).Inc()
		r.rttHist.WithLabelValues(tsName, pName, tName, pType).Observe(o.RTT.Seconds())
	}
	r.probeTotal.WithLabelValues(tsName, pName, tName, pType, outcomeLbl).Inc()
}

func (r *Runtime) pollLoop(ctx context.Context) {
	defer r.pollWG.Done()
	backoff := 200 * time.Millisecond
	epIdx := 0

	for ctx.Err() == nil {
		client, err := r.ensureCPClient(epIdx)
		if err != nil {
			r.cpConnected.Store(false)
			r.cpConnectedGauge.Set(0)
			r.setLastCPErr(err.Error())
			epIdx++
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}

		var knownTok string
		r.mu.RLock()
		if r.activeBundle != nil {
			knownTok = r.activeBundle.GetVersionToken()
		}
		r.mu.RUnlock()

		waitSec := uint32(30)
		rpcTimeout := 45 * time.Second
		if !r.cpConnected.Load() {
			// Probe liveness and leadership immediately on reconnect with a short
			// deadline so a dead/blackholed CP endpoint fails over well inside 60s.
			waitSec = 0
			rpcTimeout = 5 * time.Second
		}

		fctx, fcancel := context.WithTimeout(ctx, rpcTimeout)
		resp, err := client.FetchConfig(fctx, &v1.FetchConfigRequest{
			AgentId:           r.cfg.AgentID,
			KnownVersionToken: knownTok,
			WaitSeconds:       waitSec,
		})
		fcancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.cpConnected.Store(false)
			r.cpConnectedGauge.Set(0)
			r.setLastCPErr(err.Error())
			// Close and clear managed gRPC client so the next iteration fails over to the next CP endpoint.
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

		if !resp.GetUnchanged() && resp.GetBundle() != nil {
			if err := r.ReconcileBundle(ctx, resp.GetBundle()); err != nil {
				r.logger.Error("bundle reconciliation failed", "err", err)
			}
		}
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
	var dialOpt grpc.DialOption
	if r.trustRel != nil && r.certRel != nil {
		tlsCfg, err := tlsutil.Outbound(r.trustRel.Pool(), r.certRel, r.cfg.ServerName)
		if err != nil {
			return nil, err
		}
		dialOpt = grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))
	} else {
		return nil, errors.New("agent requires cert_path, key_path, and trust_bundle_path for mTLS CP connection")
	}
	conn, err := grpc.NewClient(target, dialOpt, grpc.WithKeepaliveParams(keepalive.ClientParameters{
		Time:                15 * time.Second,
		Timeout:             5 * time.Second,
		PermitWithoutStream: true,
	}))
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

// StatusSnapshot builds the current AgentAdmin status view.
// ReconcileCount returns the total number of bundle reconciliations performed.
func (r *Runtime) ReconcileCount() uint64 {
	return r.reconcileCount.Load()
}

func (r *Runtime) StatusSnapshot() admin.StatusSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	snap := admin.StatusSnapshot{
		AgentID:            r.cfg.AgentID,
		ActiveListeners:    uint32(len(r.activeListens)),
		CPConnected:        r.cpConnected.Load(),
		UsingCachedBundle:  r.usingCached.Load(),
		LastCPError:        r.lastCPErr,
		TotalProbesSent:    r.totalSent.Load(),
		TotalTriggersFired: r.totalTrigs.Load(),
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
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d|%d",
		s.GetProtocol(), s.GetBind(), s.GetPort(), s.GetAuth(),
		s.GetMaxConns(), s.GetIdleTimeoutMs(), s.GetReplayStateTotal(), s.GetReplayStatePerSource())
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
