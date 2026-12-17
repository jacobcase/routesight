// Package cp implements the RouteSight Control Plane daemon serving
// ControlPlane, PSKService, HostAdmin, and ClusterService over configurable
// api_listeners (docs/design.md §Control plane, docs/security-spec.md §Control plane).
package cp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/audit/canonical"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/bundle"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/hostpolicy"
	"github.com/jacobcase/routesight/go/internal/cp/keys"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/eventlog"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/health"
	"github.com/jacobcase/routesight/go/internal/metrics"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"
)

var (
	VersionString = "1.0.0"
	GitCommit     = "dev"
)

const (
	APISchemaVersion = 1
	MaxFeatureLevel  = 1
)

// Options configures a Control Plane Server instance.
type Options struct {
	Config        *config.CPConfig
	MasterKey     *crypto.MasterKey
	Logger        *slog.Logger
	SkipWatchdog  bool
	ClockSkewFunc func() time.Duration // optional clock-skew measurement provider (>5s triggers leadership handover)
}

type listenerHandle struct {
	name     string
	network  string
	addr     string
	listener net.Listener
	grpcSrv  *grpc.Server
}

// Server is the complete Control Plane runtime.
type Server struct {
	v1.UnimplementedControlPlaneServer
	v1.UnimplementedPSKServiceServer
	v1.UnimplementedHostAdminServer
	v1.UnimplementedClusterServiceServer

	cfg           *config.CPConfig
	skipWatchdog  bool
	clockSkewFunc func() time.Duration
	logger        *slog.Logger
	store         *store.Store
	hpMgr         *hostpolicy.Manager
	keyMgr        *keys.Manager
	cluster       *cluster.Node
	auditLog      *audit.Logger
	auditFwd      *eventlog.Forwarder
	eventWriter   *eventlog.RotatingWriter
	eventFwd      *eventlog.Forwarder
	emitter       *events.Emitter
	pusher        *metrics.Pusher
	health        *health.State
	registry      *prometheus.Registry

	// Prometheus alert metrics matching dashboards/alerts/routesight.yaml.
	cpIsLeaderGauge          prometheus.Gauge
	cpSafeModeGauge          *prometheus.GaugeVec
	auditWriteErrTotal       prometheus.Counter
	authzDeniedTotal         *prometheus.CounterVec
	tlsCertNotAfter          prometheus.Gauge
	masterKeyLoadFailTotal   *prometheus.CounterVec
	startTimeGauge           prometheus.Gauge
	raftLeaderChangesTotal   prometheus.Counter
	raftVotersGauge          prometheus.Gauge
	raftTermGauge            prometheus.Gauge
	raftAppliedIndexGauge    prometheus.Gauge
	agentsRegisteredGauge    prometheus.Gauge
	agentsNotCurrentGauge    prometheus.Gauge
	pskActiveKeysGauge       prometheus.Gauge
	agentLastFetchTsGaugeVec *prometheus.GaugeVec

	certReload         *tlsutil.ReloadingCert
	trustReload        *tlsutil.ReloadingTrustBundle
	clusterCertReload  *tlsutil.ReloadingCert
	clusterTrustReload *tlsutil.ReloadingTrustBundle

	// Long-poll version change broadcaster, shutdown signal, and 64-worker release semaphore.
	notifyMu   sync.Mutex
	notifyCh   chan struct{}
	stopCh     chan struct{}
	stopOnce   sync.Once
	releaseSem chan struct{}

	// Host-local ephemeral agent poll observations kept in memory (never blocking FetchConfig on bbolt).
	rtMu         sync.RWMutex
	agentRuntime map[string]store.AgentRuntimeRecord
	agentCurrent map[string]bool

	// Cached validated mesh for fast bundle rendering & ExplainEgress.
	cacheMu    sync.RWMutex
	cacheMGen  uint64
	cacheIGen  uint64
	cachedMesh *config.ValidatedMesh

	mu        sync.Mutex
	listeners []listenerHandle
	cancel    context.CancelFunc
	started   bool
}

// New constructs a Control Plane Server (opening state.db, raft.db, host policy,
// master key, and audit log). Call Start(ctx) to bind listeners and serve.
func New(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("cp.New requires Config")
	}
	cfg := opts.Config
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.NodeID == "" {
		return nil, errors.New("cp config requires node_id")
	}
	_, defState, defRun := platform.DefaultDirs(platform.RoleCP)
	if cfg.StateDir == "" {
		cfg.StateDir = defState
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = defRun
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0o750); err != nil {
		return nil, err
	}

	st, err := store.Open(filepath.Join(cfg.StateDir, "state.db"))
	if err != nil {
		return nil, err
	}

	var mk crypto.MasterKey
	if opts.MasterKey != nil {
		mk = *opts.MasterKey
	} else {
		mkPath := cfg.MasterKeyPath
		if mkPath == "" {
			mkPath = filepath.Join(cfg.StateDir, "master.key")
		}
		mk, err = crypto.LoadMasterKey(mkPath)
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("load master key %s: %w", mkPath, err)
		}
	}

	var certRel *tlsutil.ReloadingCert
	var trustRel *tlsutil.ReloadingTrustBundle
	if cfg.CertPath != "" && cfg.KeyPath != "" {
		certRel, err = tlsutil.NewReloadingCert(cfg.CertPath, cfg.KeyPath, "", logger, nil)
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("load CP TLS cert: %w", err)
		}
	}
	if cfg.TrustBundlePath != "" {
		trustRel, err = tlsutil.NewReloadingTrustBundle(cfg.TrustBundlePath, logger, nil)
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("load CP trust bundle: %w", err)
		}
	}

	hpMgr, err := hostpolicy.Load(cfg.HostPolicyPath, st, func() []*x509.Certificate {
		if trustRel == nil {
			return nil
		}
		return trustRel.Certs()
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	auditDir := cfg.AuditLog.Dir
	if auditDir == "" {
		auditDir = filepath.Join(cfg.StateDir, "audit")
	}
	auditLog, err := audit.Open(audit.Config{
		Dir:        auditDir,
		NodeID:     cfg.NodeID,
		MaxSizeMB:  cfg.AuditLog.MaxSizeMB,
		MaxBackups: cfg.AuditLog.MaxBackups,
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	hState := health.New()
	if pending, _ := st.GetLocalFlag(store.LocalKeyRecoveryPending); pending {
		hState.SetSafeMode("recovery_pending", "recovery pending explicit cp recovery-complete")
	}

	reg := metrics.NewRegistry()
	cpIsLeaderGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_is_leader",
		Help: "1 if this CP node is currently the Raft leader, 0 otherwise.",
	})
	cpSafeModeGauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_safe_mode",
		Help: "1 when the CP node is in safe mode for a given reason.",
	}, []string{"reason"})
	auditWriteErrTotal := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_audit_write_errors_total",
		Help: "Total CP audit log durable write failures.",
	})
	authzDeniedTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_authz_denied_total",
		Help: "Total denied CP RPC authorization decisions by reason.",
	}, []string{"reason"})
	tlsCertNotAfter := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_after_seconds",
		Help: "Unix timestamp when the active CP TLS leaf certificate expires.",
	})
	masterKeyLoadFailTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_master_key_load_failures_total",
		Help: "Total CP master key load or decryption verification failures.",
	}, []string{"reason"})
	startTimeGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_start_time_seconds",
		Help: "Unix timestamp when the RouteSight CP process started.",
	})
	startTimeGauge.Set(float64(time.Now().Unix()))
	raftLeaderChangesTotal := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_cp_raft_leader_changes_total",
		Help: "Total Raft leadership transitions observed by this CP node.",
	})
	raftVotersGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_voters",
		Help: "Number of configured voting members in the Raft cluster.",
	})
	raftTermGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_term",
		Help: "Current Raft election term.",
	})
	raftAppliedIndexGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_applied_index",
		Help: "Latest Raft log index applied to state.db.",
	})
	agentsRegisteredGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_agents_registered",
		Help: "Total registered agents in the CP agent registry.",
	})
	agentsNotCurrentGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_agents_not_current",
		Help: "Number of registered agents whose last seen bundle token is missing or stale.",
	})
	pskActiveKeysGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_psk_active_keys",
		Help: "Number of active PSKs currently in the validation window.",
	})
	agentLastFetchTsGaugeVec := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_last_fetch_timestamp_seconds",
		Help: "Unix timestamp of each agent's most recent FetchConfig poll on this CP node.",
	}, []string{"agent"})
	reg.MustRegister(cpIsLeaderGauge, cpSafeModeGauge, auditWriteErrTotal, authzDeniedTotal, tlsCertNotAfter, masterKeyLoadFailTotal,
		startTimeGauge, raftLeaderChangesTotal, raftVotersGauge, raftTermGauge, raftAppliedIndexGauge,
		agentsRegisteredGauge, agentsNotCurrentGauge, pskActiveKeysGauge, agentLastFetchTsGaugeVec)
	if certRel != nil && certRel.Leaf() != nil {
		tlsCertNotAfter.Set(float64(certRel.Leaf().NotAfter.Unix()))
	}

	keyMgr := keys.NewManager(mk, st)
	if err := keyMgr.VerifyMasterKey(); err != nil {
		masterKeyLoadFailTotal.WithLabelValues("key_mismatch").Inc()
		_ = auditLog.Close()
		_ = st.Close()
		return nil, fmt.Errorf("verify master key against stored PSKs: %w", err)
	}

	var eventWriter *eventlog.RotatingWriter
	var emitter *events.Emitter
	if cfg.EventLog.Path != "" {
		ew, err := eventlog.NewRotatingWriter(eventlog.RotatingOptions{
			Path:       cfg.EventLog.Path,
			MaxSizeMB:  cfg.EventLog.MaxSizeMB,
			MaxBackups: cfg.EventLog.MaxBackups,
		})
		if err != nil {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("cp eventlog writer: %w", err)
		}
		eventWriter = ew
		emitter = events.NewEmitter("node", cfg.NodeID, ew, events.Hooks{})
	}

	var pusher *metrics.Pusher
	if cfg.MetricsPush.Endpoint != "" {
		allowInsec := cfg.MetricsPush.AllowInsecureLoopback != nil && bool(*cfg.MetricsPush.AllowInsecureLoopback)
		if err := metrics.ValidateEndpoint(cfg.MetricsPush.Endpoint, allowInsec); err != nil {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, err
		}
		pusher = metrics.NewPusher(reg, metrics.PushConfig{
			Endpoint:      cfg.MetricsPush.Endpoint,
			ExtLabelName:  "node",
			ExtLabelValue: cfg.NodeID,
			FlushInterval: cfg.MetricsPush.FlushInterval.Duration,
			BufferCap:     cfg.MetricsPush.BufferCapacity,
			Client:        tlsutil.HTTPClient(trustRel, certRel, 30*time.Second),
			AuthHeader:    platform.BearerAuthHeaderFunc(cfg.MetricsPush.BearerTokenPath),
			Logger:        logger,
		})
	}

	s := &Server{
		cfg:                      cfg,
		skipWatchdog:             opts.SkipWatchdog,
		clockSkewFunc:            opts.ClockSkewFunc,
		logger:                   logger,
		store:                    st,
		hpMgr:                    hpMgr,
		keyMgr:                   keyMgr,
		auditLog:                 auditLog,
		eventWriter:              eventWriter,
		emitter:                  emitter,
		pusher:                   pusher,
		health:                   hState,
		registry:                 reg,
		cpIsLeaderGauge:          cpIsLeaderGauge,
		cpSafeModeGauge:          cpSafeModeGauge,
		auditWriteErrTotal:       auditWriteErrTotal,
		authzDeniedTotal:         authzDeniedTotal,
		tlsCertNotAfter:          tlsCertNotAfter,
		masterKeyLoadFailTotal:   masterKeyLoadFailTotal,
		startTimeGauge:           startTimeGauge,
		raftLeaderChangesTotal:   raftLeaderChangesTotal,
		raftVotersGauge:          raftVotersGauge,
		raftTermGauge:            raftTermGauge,
		raftAppliedIndexGauge:    raftAppliedIndexGauge,
		agentsRegisteredGauge:    agentsRegisteredGauge,
		agentsNotCurrentGauge:    agentsNotCurrentGauge,
		pskActiveKeysGauge:       pskActiveKeysGauge,
		agentLastFetchTsGaugeVec: agentLastFetchTsGaugeVec,
		certReload:               certRel,
		trustReload:              trustRel,
		notifyCh:                 make(chan struct{}),
		stopCh:                   make(chan struct{}),
		releaseSem:               make(chan struct{}, 64),
		agentRuntime:             make(map[string]store.AgentRuntimeRecord),
		agentCurrent:             make(map[string]bool),
	}

	// Dedicated cluster mTLS config is REQUIRED when cluster_bind is configured
	// (never silently fall back to the inbound API CA/certificate).
	var clusterTLS *tls.Config
	if cfg.ClusterBind != "" {
		if cfg.ClusterCertPath == "" || cfg.ClusterKeyPath == "" || cfg.ClusterTrustPath == "" {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, errors.New("cluster_bind requires dedicated cluster_cert_path, cluster_key_path, and cluster_trust_path")
		}
		cCert, err := tlsutil.NewReloadingCert(cfg.ClusterCertPath, cfg.ClusterKeyPath, "", logger, nil)
		if err != nil {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("load cluster TLS cert: %w", err)
		}
		cTrust, err := tlsutil.NewReloadingTrustBundle(cfg.ClusterTrustPath, logger, nil)
		if err != nil {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("load cluster trust bundle: %w", err)
		}
		s.clusterCertReload = cCert
		s.clusterTrustReload = cTrust
		clusterTLS, err = tlsutil.Cluster(cCert, cTrust, hpMgr.IsAuthorizedClusterPeer)
		if err != nil {
			_ = auditLog.Close()
			_ = st.Close()
			return nil, err
		}
	}

	clNode, err := cluster.NewNode(cluster.Config{
		NodeID:           cfg.NodeID,
		StateDir:         cfg.StateDir,
		ClusterBind:      cfg.ClusterBind,
		ClusterAdvertise: cfg.ClusterAdvertise,
		ClusterTLS:       clusterTLS,
		Store:            st,
		Health:           hState,
		OnStateChange:    s.broadcastStateChange,
		OnLeaderChange: func(isLeader bool) {
			s.raftLeaderChangesTotal.Inc()
			s.syncStatusMetrics()
			s.broadcastStateChange()
			if isLeader && s.clockSkewFunc != nil {
				if handed, err := s.cluster.CheckClockSkewAndHandover(s.clockSkewFunc()); err == nil && handed {
					s.logger.Warn("clock skew exceeded 5s ceiling; handed leadership to healthy voter")
				}
			}
		},
		Logger: logger,
	})
	if err != nil {
		_ = auditLog.Close()
		_ = st.Close()
		return nil, err
	}
	s.cluster = clNode

	return s, nil
}

// Start starts watchers, optionally bootstraps single-node mode, and binds all
// configured api_listeners.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = true
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.mu.Unlock()

	s.hpMgr.StartWatcher(runCtx, 10*time.Second)
	if s.certReload != nil {
		s.certReload.StartPoll(runCtx)
	}
	if s.trustReload != nil {
		s.trustReload.StartPoll(runCtx)
	}
	if s.clusterCertReload != nil {
		s.clusterCertReload.StartPoll(runCtx)
	}
	if s.clusterTrustReload != nil {
		s.clusterTrustReload.StartPoll(runCtx)
	}

	if s.clockSkewFunc != nil {
		go func() {
			tk := time.NewTicker(5 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-tk.C:
					if s.cluster.IsLeader() {
						if handed, err := s.cluster.CheckClockSkewAndHandover(s.clockSkewFunc()); err == nil && handed {
							s.logger.Warn("periodic clock-skew check exceeded 5s; handed leadership away")
						}
					}
				}
			}
		}()
	}

	if s.cfg.BootstrapSingleNode != nil && bool(*s.cfg.BootstrapSingleNode) {
		if _, err := s.cluster.Bootstrap(runCtx); err != nil {
			return fmt.Errorf("bootstrap single node: %w", err)
		}
		if err := s.ensureInitialPSK(runCtx); err != nil {
			return fmt.Errorf("ensure initial PSK: %w", err)
		}
	}

	apiListeners := s.cfg.APIListeners
	if len(apiListeners) == 0 {
		// Default secure configuration: local Unix admin socket only.
		apiListeners = []config.APIListenerConfig{
			{
				Name:            "host-admin-unix",
				Network:         "unix",
				Address:         filepath.Join(s.cfg.RuntimeDir, "admin.sock"),
				AuthMode:        "local_uid",
				AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
				SocketMode:      "0600",
			},
		}
	}

	for _, lc := range apiListeners {
		if err := s.startListener(lc); err != nil {
			_ = s.Stop()
			return err
		}
	}

	s.health.SetServing(true)
	s.syncStatusMetrics()

	// Periodic CP status gauge sync (leader & safe mode) + systemd watchdog.
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				s.syncStatusMetrics()
			}
		}
	}()
	if !s.skipWatchdog {
		s.health.StartWatchdog(runCtx, 15*time.Second)
	}

	// Start CP Prometheus remote-write metrics pusher when configured.
	if s.pusher != nil {
		flushInt := s.cfg.MetricsPush.FlushInterval.Duration
		if flushInt <= 0 {
			flushInt = 15 * time.Second
		}
		go func() {
			t := time.NewTicker(flushInt)
			defer t.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
					s.syncStatusMetrics()
					_ = s.pusher.PushOnce(runCtx)
				}
			}
		}()
	}

	// Start CP audit log VictoriaLogs forwarder when configured.
	if s.cfg.AuditLog.ForwardEndpoint != "" {
		allowInsec := s.cfg.AuditLog.AllowInsecure != nil && bool(*s.cfg.AuditLog.AllowInsecure)
		fwd, err := audit.StartForwarder(runCtx, eventlog.ForwarderConfig{
			LogPath:               s.auditLog.ActivePath(),
			Endpoint:              s.cfg.AuditLog.ForwardEndpoint,
			StreamFields:          "service,node,stream",
			AllowInsecureLoopback: allowInsec,
			Client:                tlsutil.HTTPClient(s.trustReload, s.certReload, 15*time.Second),
			Logger:                s.logger,
		})
		if err != nil {
			s.logger.Warn("cp audit forwarder start failed", "err", err)
		} else {
			s.auditFwd = fwd
		}
	}

	// Start CP event log VictoriaLogs forwarder when configured.
	if s.cfg.EventLog.Path != "" && s.cfg.EventLog.ForwardEndpoint != "" {
		allowInsec := s.cfg.EventLog.AllowInsecure != nil && bool(*s.cfg.EventLog.AllowInsecure)
		fwd, err := eventlog.StartForwarder(runCtx, eventlog.ForwarderConfig{
			LogPath:               s.cfg.EventLog.Path,
			Endpoint:              s.cfg.EventLog.ForwardEndpoint,
			StreamFields:          "service,node",
			AllowInsecureLoopback: allowInsec,
			AuthHeader:            platform.BearerAuthHeaderFunc(s.cfg.EventLog.BearerTokenPath),
			Client:                tlsutil.HTTPClient(s.trustReload, s.certReload, 15*time.Second),
			Logger:                s.logger,
		})
		if err != nil {
			s.logger.Warn("cp eventlog forwarder start failed", "err", err)
		} else {
			s.eventFwd = fwd
		}
	}

	_ = platform.NotifySystemd("READY=1")
	return nil
}

func (s *Server) syncStatusMetrics() {
	if s.cluster != nil {
		sv := s.cluster.Status()
		if s.cluster.IsLeader() {
			s.cpIsLeaderGauge.Set(1)
		} else {
			s.cpIsLeaderGauge.Set(0)
		}
		var voters int
		for _, m := range sv.Members {
			if m.Suffrage == "voter" {
				voters++
			}
		}
		s.raftVotersGauge.Set(float64(voters))
		s.raftTermGauge.Set(float64(sv.Term))
		s.raftAppliedIndexGauge.Set(float64(sv.AppliedIndex))
	} else {
		s.cpIsLeaderGauge.Set(0)
	}
	if s.certReload != nil && s.certReload.Leaf() != nil {
		s.tlsCertNotAfter.Set(float64(s.certReload.Leaf().NotAfter.Unix()))
	}
	if s.store != nil {
		if activePSKs, _, _, err := s.store.ActivePSKsSnapshot(); err == nil {
			s.pskActiveKeysGauge.Set(float64(len(activePSKs)))
		}
		if regs, err := s.store.ListAgentRegistrations(); err == nil {
			// Count only active, non-disabled agents currently present in Inventory.
			activeAgents := make(map[string]bool, len(regs))
			if vm, _, merr := s.loadValidatedMesh(); merr == nil && vm != nil && vm.Inventory != nil {
				for aid, entry := range vm.Inventory.Agents {
					if entry.Disabled != nil && bool(*entry.Disabled) {
						continue
					}
					activeAgents[aid] = true
				}
			} else {
				for _, r := range regs {
					activeAgents[r.AgentID] = true
				}
			}
			s.agentsRegisteredGauge.Set(float64(len(activeAgents)))
			if s.cluster != nil && s.cluster.IsLeader() {
				s.rtMu.RLock()
				now := time.Now().Unix()
				var notCur int
				for aid := range activeAgents {
					rt, ok := s.agentRuntime[aid]
					if !ok || !s.agentCurrent[aid] || rt.LastSeenVersionToken == "" || (now-rt.LastSeenUnix) > 120 {
						notCur++
					}
				}
				s.rtMu.RUnlock()
				s.agentsNotCurrentGauge.Set(float64(notCur))
			} else {
				s.agentsNotCurrentGauge.Set(0)
			}
		}
	}
	reasons := s.health.SafeModeReasons()
	for _, r := range []string{"hwm_violation", "recovery_pending"} {
		if _, active := reasons[r]; active {
			s.cpSafeModeGauge.WithLabelValues(r).Set(1)
		} else {
			s.cpSafeModeGauge.WithLabelValues(r).Set(0)
		}
	}
}

func (s *Server) startListener(lc config.APIListenerConfig) error {
	// Log loud operator warning if HostAdmin is exposed over TCP.
	if lc.Network == "tcp" && slices.Contains(lc.AllowedServices, "routesight.v1.HostAdmin") {
		s.logger.Warn("HostAdmin service is exposed on a TCP listener; ensure strict mTLS and firewalling",
			"listener", lc.Name, "address", lc.Address)
	}

	var ln net.Listener
	var creds credentials.TransportCredentials
	var err error

	switch lc.Network {
	case "unix":
		_ = os.Remove(lc.Address)
		if err := os.MkdirAll(filepath.Dir(lc.Address), 0o750); err != nil {
			return err
		}
		ln, err = net.Listen("unix", lc.Address)
		if err != nil {
			return fmt.Errorf("listen unix %s: %w", lc.Address, err)
		}
		mode := os.FileMode(0o600)
		if lc.SocketMode != "" {
			if parsed, perr := strconv.ParseUint(lc.SocketMode, 8, 32); perr == nil {
				mode = os.FileMode(parsed)
			}
		}
		_ = os.Chmod(lc.Address, mode)
		creds = auth.NewUnixPeerCreds()

	case "tcp":
		if s.certReload == nil || s.trustReload == nil {
			return fmt.Errorf("listener %s (tcp) requires CP cert_path, key_path, and trust_bundle_path", lc.Name)
		}
		tlsCfg, err := tlsutil.Inbound(s.certReload, s.trustReload.Pool)
		if err != nil {
			return err
		}
		ln, err = net.Listen("tcp", lc.Address)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", lc.Address, err)
		}
		creds = credentials.NewTLS(tlsCfg)

	default:
		return fmt.Errorf("listener %s: unsupported network %q", lc.Name, lc.Network)
	}

	ic := auth.NewInterceptor(auth.InterceptorConfig{
		ListenerName:    lc.Name,
		AuthMode:        lc.AuthMode,
		AllowedServices: lc.AllowedServices,
		Policy:          s.hpMgr,
		OnDecision: func(ctx context.Context, method string, p auth.Principal, allowed bool, reason string) {
			if !allowed {
				s.authzDeniedTotal.WithLabelValues(reason).Inc()
			}
			if !allowed || isReadOnlyMethod(method) {
				_ = s.auditLog.LogAccess(ctx, audit.Record{
					RPC:       method,
					Principal: p.Identity,
					Role:      string(p.Role),
					AuthType:  p.AuthType,
					Listener:  p.Listener,
					Allowed:   allowed,
					Outcome:   reason,
				})
			}
		},
	})

	grpcSrv := grpc.NewServer(
		grpc.Creds(creds),
		grpc.UnaryInterceptor(ic.Unary()),
		grpc.StreamInterceptor(ic.Stream()),
		grpc.UnknownServiceHandler(ic.UnknownServiceHandler()),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    30 * time.Second,
			Timeout: 10 * time.Second,
		}),
		grpc.WriteBufferSize(4096),
		grpc.ReadBufferSize(8192),
		grpc.MaxRecvMsgSize(16*1024*1024),
	)

	// Register only the services enabled on this listener.
	for _, svc := range lc.AllowedServices {
		switch svc {
		case "routesight.v1.ControlPlane":
			v1.RegisterControlPlaneServer(grpcSrv, s)
		case "routesight.v1.PSKService":
			v1.RegisterPSKServiceServer(grpcSrv, s)
		case "routesight.v1.HostAdmin":
			v1.RegisterHostAdminServer(grpcSrv, s)
		case "routesight.v1.ClusterService":
			v1.RegisterClusterServiceServer(grpcSrv, s)
		default:
			_ = ln.Close()
			return fmt.Errorf("listener %s: unknown service %q", lc.Name, svc)
		}
	}

	s.mu.Lock()
	s.listeners = append(s.listeners, listenerHandle{
		name:     lc.Name,
		network:  lc.Network,
		addr:     ln.Addr().String(),
		listener: ln,
		grpcSrv:  grpcSrv,
	})
	s.mu.Unlock()

	go func() {
		if err := grpcSrv.Serve(ln); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			s.logger.Error("gRPC listener exited", "listener", lc.Name, "err", err)
		}
	}()
	return nil
}

// ListenerAddresses returns bound listener addresses keyed by listener name.
func (s *Server) ListenerAddresses() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.listeners))
	for _, h := range s.listeners {
		out[h.name] = h.addr
	}
	return out
}

// Stop gracefully shuts down gRPC listeners, Raft, audit log, and state.db.
func (s *Server) Stop() error {
	s.health.SetShuttingDown()
	s.health.SetServing(false)
	_ = platform.NotifySystemd("STOPPING=1")

	s.mu.Lock()
	cancel := s.cancel
	listeners := append([]listenerHandle(nil), s.listeners...)
	s.listeners = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	// Signal shutdown and wake all long-pollers so GracefulStop never stalls.
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.broadcastStateChange()

	for _, h := range listeners {
		done := make(chan struct{})
		go func(gs *grpc.Server) {
			gs.GracefulStop()
			close(done)
		}(h.grpcSrv)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			h.grpcSrv.Stop()
		}
		_ = h.listener.Close()
		if h.network == "unix" {
			_ = os.Remove(h.addr)
		}
	}
	if s.pusher != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		s.pusher.PushFinalShutdown(sctx)
		scancel()
	}
	if s.auditFwd != nil {
		_ = s.auditFwd.CloseWithFlush(2 * time.Second)
	}
	if s.emitter != nil {
		s.emitter.Close()
	}
	if s.eventFwd != nil {
		_ = s.eventFwd.CloseWithFlush(2 * time.Second)
	}
	if s.eventWriter != nil {
		_ = s.eventWriter.Close()
	}
	if s.cluster != nil {
		_ = s.cluster.Shutdown()
	}
	if s.auditLog != nil {
		_ = s.auditLog.Close()
	}
	if s.store != nil {
		return s.store.Close()
	}
	return nil
}

func (s *Server) broadcastStateChange() {
	s.notifyMu.Lock()
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
	s.notifyMu.Unlock()
}

func (s *Server) waitChannel() <-chan struct{} {
	s.notifyMu.Lock()
	ch := s.notifyCh
	s.notifyMu.Unlock()
	return ch
}

func (s *Server) ensureInitialPSK(ctx context.Context) error {
	psks, _, err := s.store.ListPSKs()
	if err != nil {
		return err
	}
	if len(psks) > 0 {
		return nil
	}
	meta, err := s.store.Meta()
	if err != nil {
		return err
	}
	enc, err := s.keyMgr.GenerateEncryptedPSK(meta.NextPSKID, meta.ClusterEpoch, 1)
	if err != nil {
		return err
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:   cluster.CmdRotatePSK,
		NewPSK: &enc,
	})
	if err != nil {
		return err
	}
	return res.Err
}

func (s *Server) loadValidatedMesh() (*config.ValidatedMesh, store.MetaSnapshot, error) {
	meta, err := s.store.Meta()
	if err != nil {
		return nil, store.MetaSnapshot{}, err
	}
	s.cacheMu.RLock()
	if s.cachedMesh != nil && s.cacheMGen == meta.MeshGen && s.cacheIGen == meta.InventoryGen {
		vm := s.cachedMesh
		s.cacheMu.RUnlock()
		return vm, meta, nil
	}
	s.cacheMu.RUnlock()

	mYAML, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, meta, err
	}
	if len(mYAML) == 0 {
		return nil, meta, nil
	}
	mesh, err := config.ParseMeshConfig(mYAML)
	if err != nil {
		return nil, meta, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, err = config.ParseInventory(iYAML)
		if err != nil {
			return nil, meta, err
		}
	}
	vm, err := config.ValidateMeshWithOptions(mesh, inv, true)
	if err != nil {
		return nil, meta, err
	}

	s.cacheMu.Lock()
	s.cacheMGen = meta.MeshGen
	s.cacheIGen = meta.InventoryGen
	s.cachedMesh = vm
	s.cacheMu.Unlock()
	return vm, meta, nil
}

func (s *Server) recordAgentPoll(agentID, versionToken string, confirmedCurrent bool) {
	now := time.Now().Unix()
	s.rtMu.Lock()
	s.agentRuntime[agentID] = store.AgentRuntimeRecord{
		AgentID:              agentID,
		LastSeenVersionToken: versionToken,
		LastSeenUnix:         now,
	}
	s.agentCurrent[agentID] = confirmedCurrent
	s.rtMu.Unlock()
	if s.agentLastFetchTsGaugeVec != nil {
		s.agentLastFetchTsGaugeVec.WithLabelValues(agentID).Set(float64(now))
	}
}

func (s *Server) snapshotAgentRuntime() map[string]store.AgentRuntimeRecord {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	out := make(map[string]store.AgentRuntimeRecord, len(s.agentRuntime))
	for k, v := range s.agentRuntime {
		out[k] = v
	}
	return out
}

func (s *Server) checkMutable(ctx context.Context) error {
	if s.health.InSafeMode() {
		reasons := s.health.SafeModeReasons()
		// During recovery_pending (and ONLY recovery_pending), permit local host_admin
		// recovery mutations so operators can remediate state before CompleteRecovery.
		allowRecovery := len(reasons) == 1 && reasons["recovery_pending"] != ""
		if p, ok := auth.PrincipalFromContext(ctx); !ok || p.Role != auth.RoleHostAdmin || !allowRecovery {
			return auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
				"control plane is in safe mode; mutations are blocked until recovery completes", reasons)
		}
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return auth.NewStatusError(codes.FailedPrecondition, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}
	return nil
}

func (s *Server) recordMutationAudit(ctx context.Context, method string, req proto.Message, seq uint64, outcome string, diff map[string]any) (string, error) {
	hashHex, _ := canonical.RequestHashHex(req)
	p, _ := auth.PrincipalFromContext(ctx)
	if err := s.auditLog.LogMutation(ctx, audit.Record{
		RPC:              method,
		Principal:        p.Identity,
		Role:             string(p.Role),
		AuthType:         p.AuthType,
		Listener:         p.Listener,
		Allowed:          true,
		Outcome:          outcome,
		MutationSeq:      seq,
		AuditRequestHash: hashHex,
		Diff:             diff,
	}); err != nil {
		s.auditWriteErrTotal.Inc()
		s.logger.Error("audit write failed; handing off leadership", "err", err)
		go func() { _ = s.cluster.HandoverOnAuditFailure() }()
		return hashHex, auth.NewStatusError(codes.Internal, "AUDIT_WRITE_FAILED",
			fmt.Sprintf("durable audit log write failed: %v", err), nil)
	}
	return hashHex, nil
}

func (s *Server) reverifyLongPollAuth(ctx context.Context, agentID string) error {
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil {
		return nil
	}
	tlsInfo, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 {
		return nil
	}
	now := time.Now()
	var validChain []*x509.Certificate
	for _, ch := range tlsInfo.State.VerifiedChains {
		if s.hpMgr.VerifyChainLive(ch, now) == nil {
			validChain = ch
			break
		}
	}
	if validChain == nil {
		return auth.NewStatusError(codes.Unauthenticated, "CERT_REVOKED",
			"client certificate revoked or expired during long poll", nil)
	}
	if m := s.hpMgr.Matcher(); m != nil {
		role, id, _, err := m.ResolveCert(validChain[0])
		if err != nil || (role == auth.RoleAgent && id != agentID) {
			return auth.NewStatusError(codes.PermissionDenied, "POLICY_CHANGED",
				"client certificate is no longer authorized for this agent", nil)
		}
	}
	return nil
}

// =============================================================================
// ControlPlane RPCs
// =============================================================================

func (s *Server) FetchConfig(ctx context.Context, req *v1.FetchConfigRequest) (*v1.FetchConfigResponse, error) {
	if s.health.InSafeMode() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"control plane is in safe mode; config distribution paused until recovery completes", s.health.SafeModeReasons())
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return nil, auth.NewStatusError(codes.FailedPrecondition, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}

	agentID := req.GetAgentId()
	if p, ok := auth.PrincipalFromContext(ctx); ok && p.Role == auth.RoleAgent {
		// Agent mTLS identity binds the requested agent_id.
		if agentID == "" {
			agentID = p.Identity
		} else if agentID != p.Identity {
			return nil, auth.NewStatusError(codes.PermissionDenied, "AGENT_IDENTITY_MISMATCH",
				fmt.Sprintf("requested agent_id %q does not match certificate identity %q", agentID, p.Identity), nil)
		}
	}
	if agentID == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "agent_id is required", nil)
	}

	renderOnce := func() (*v1.AgentBundle, error) {
		if s.health.InSafeMode() {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
				"control plane entered safe mode", s.health.SafeModeReasons())
		}
		if !s.cluster.IsLeader() {
			lid, laddr := s.cluster.LeaderAddress()
			return nil, auth.NewStatusError(codes.FailedPrecondition, "NOT_LEADER",
				fmt.Sprintf("this node is no longer leader (leader=%s addr=%s)", lid, laddr),
				map[string]string{"leader_id": lid, "leader_address": laddr})
		}
		vm, meta, err := s.loadValidatedMesh()
		if err != nil {
			return nil, err
		}
		regMap, err := s.store.ListAgentRegistrations()
		if err != nil {
			return nil, err
		}
		if _, ok := regMap[agentID]; !ok {
			return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_REGISTERED",
				fmt.Sprintf("agent %q not yet registered in inventory", agentID), nil)
		}
		// Ensure agent is currently present in active inventory (not deleted).
		_, _, iYAML, _, err := s.store.GetConfigs()
		if err != nil {
			return nil, err
		}
		if len(iYAML) > 0 {
			if inv, ierr := config.ParseInventory(iYAML); ierr == nil {
				if _, active := inv.Agents[agentID]; !active {
					return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_REGISTERED",
						fmt.Sprintf("agent %q is no longer active in inventory", agentID), nil)
				}
			}
		}
		return bundle.Render(bundle.RenderInput{
			AgentID:   agentID,
			Validated: vm,
			Meta:      meta,
			RegMap:    regMap,
			KeyMgr:    s.keyMgr,
		})
	}

	// Capture wait channel BEFORE rendering so no concurrent state change between
	// renderOnce() and the long-poll select can be missed.
	ch := s.waitChannel()
	b, err := renderOnce()
	if err != nil {
		return nil, err
	}
	s.recordAgentPoll(agentID, req.GetKnownVersionToken(), req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken())

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() && req.GetWaitSeconds() > 0 {
		waitDur := time.Duration(req.GetWaitSeconds()) * time.Second
		if waitDur > 60*time.Second {
			waitDur = 60 * time.Second
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-s.stopCh:
				return nil, auth.NewStatusError(codes.Unavailable, "SERVER_STOPPING", "control plane shutting down", nil)
			case <-timer.C:
				return &v1.FetchConfigResponse{Unchanged: true, VersionToken: b.GetVersionToken()}, nil
			case <-ch:
				ch = s.waitChannel()
				if s.health.InSafeMode() {
					return nil, auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
						"control plane is in safe mode; config distribution paused until recovery completes", s.health.SafeModeReasons())
				}
				if !s.cluster.IsLeader() {
					lid, laddr := s.cluster.LeaderAddress()
					return nil, auth.NewStatusError(codes.FailedPrecondition, "NOT_LEADER",
						fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
						map[string]string{"leader_id": lid, "leader_address": laddr})
				}
				if err := s.reverifyLongPollAuth(ctx, agentID); err != nil {
					return nil, err
				}
				// Throttle bundle re-render releases via 64-worker semaphore.
				select {
				case s.releaseSem <- struct{}{}:
					nb, rerr := renderOnce()
					<-s.releaseSem
					if rerr != nil {
						return nil, rerr
					}
					if nb.GetVersionToken() != req.GetKnownVersionToken() {
						s.recordAgentPoll(agentID, nb.GetVersionToken(), false)
						return &v1.FetchConfigResponse{
							Unchanged:    false,
							VersionToken: nb.GetVersionToken(),
							Bundle:       nb,
						}, nil
					}
				case <-timer.C:
					return &v1.FetchConfigResponse{Unchanged: true, VersionToken: b.GetVersionToken()}, nil
				case <-s.stopCh:
					return nil, auth.NewStatusError(codes.Unavailable, "SERVER_STOPPING", "control plane shutting down", nil)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
	}

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() {
		return &v1.FetchConfigResponse{Unchanged: true, VersionToken: b.GetVersionToken()}, nil
	}
	s.recordAgentPoll(agentID, b.GetVersionToken(), false)
	return &v1.FetchConfigResponse{
		Unchanged:    false,
		VersionToken: b.GetVersionToken(),
		Bundle:       b,
	}, nil
}

func (s *Server) GetMeshConfig(_ context.Context, req *v1.GetMeshConfigRequest) (*v1.GetMeshConfigResponse, error) {
	mYAML, mGen, _, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == mGen {
		return &v1.GetMeshConfigResponse{Unchanged: true, Generation: mGen}, nil
	}
	return &v1.GetMeshConfigResponse{Generation: mGen, YamlBytes: mYAML}, nil
}

func (s *Server) ValidateMeshConfig(_ context.Context, req *v1.ValidateMeshConfigRequest) (*v1.ValidateMeshConfigResponse, error) {
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return &v1.ValidateMeshConfigResponse{Valid: false, Errors: []string{err.Error()}}, nil
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	vm, err := config.ValidateMesh(mesh, inv)
	if err != nil {
		return &v1.ValidateMeshConfigResponse{Valid: false, Errors: []string{err.Error()}}, nil
	}
	totalInst := uint32(0)
	for _, p := range vm.AgentPlans {
		totalInst += uint32(len(p.Instances))
	}
	return &v1.ValidateMeshConfigResponse{
		Valid:          true,
		AgentCount:     uint32(len(vm.AgentPlans)),
		TotalInstances: totalInst,
	}, nil
}

func (s *Server) DiffMeshConfig(_ context.Context, req *v1.DiffMeshConfigRequest) (*v1.DiffMeshConfigResponse, error) {
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	curYAML, curGen, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	vm, err := config.ValidateMesh(mesh, inv)
	if err != nil {
		var capErr *config.CapacityError
		if errors.As(err, &capErr) {
			return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", err.Error(), nil)
		}
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	hasChanges := string(curYAML) != string(req.GetYamlBytes())
	return &v1.DiffMeshConfigResponse{
		HasChanges:        hasChanges,
		CurrentGeneration: curGen,
		UnifiedDiff:       simpleLineDiff("current.yaml", "proposed.yaml", string(curYAML), string(req.GetYamlBytes())),
		AffectedAgents:    uint32(len(vm.AgentPlans)),
	}, nil
}

func (s *Server) ApplyMeshConfig(ctx context.Context, req *v1.ApplyMeshConfigRequest) (*v1.ApplyMeshConfigResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	mesh, err := config.ParseMeshConfig(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}
	vm, err := config.ValidateMesh(mesh, inv)
	if err != nil {
		var capErr *config.CapacityError
		if errors.As(err, &capErr) {
			return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", err.Error(), nil)
		}
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}

	if req.GetDryRun() {
		meta, _ := s.store.Meta()
		hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(vm.AgentPlans),
		})
		if aerr != nil {
			return nil, aerr
		}
		return &v1.ApplyMeshConfigResponse{
			Receipt: &v1.MutationReceipt{
				MutationSeq:      meta.MutationSeq,
				AuditRequestHash: hash,
				Generation:       meta.MeshGen,
			},
			Changed:        true,
			AffectedAgents: uint32(len(vm.AgentPlans)),
		}, nil
	}

	cmd := cluster.Command{
		Type:        cluster.CmdApplyMesh,
		MeshYAML:    req.GetYamlBytes(),
		ExpectedGen: req.ExpectedGeneration,
	}
	res, err := s.cluster.Apply(ctx, cmd)
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, res.MutationSeq, "OK", map[string]any{
		"generation":     res.Generation,
		"probe_count":    len(mesh.Probes),
		"listener_count": len(mesh.Listeners),
		"test_set_count": len(mesh.TestSets),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.ApplyMeshConfigResponse{
		Receipt: &v1.MutationReceipt{
			MutationSeq:      res.MutationSeq,
			AuditRequestHash: hash,
			Generation:       res.Generation,
		},
		Changed:        res.Changed,
		AffectedAgents: uint32(len(vm.AgentPlans)),
	}, nil
}

func (s *Server) GetInventory(_ context.Context, req *v1.GetInventoryRequest) (*v1.GetInventoryResponse, error) {
	if req.GetSource() != "" {
		raw, gen, err := s.store.GetInventorySource(req.GetSource())
		if err != nil {
			return nil, err
		}
		if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == gen {
			return &v1.GetInventoryResponse{Unchanged: true, Generation: gen}, nil
		}
		if raw == nil {
			return nil, auth.NewStatusError(codes.NotFound, "SOURCE_NOT_FOUND", fmt.Sprintf("inventory source %q not found", req.GetSource()), nil)
		}
		return &v1.GetInventoryResponse{Generation: gen, YamlBytes: raw}, nil
	}
	_, _, iYAML, iGen, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == iGen {
		return &v1.GetInventoryResponse{Unchanged: true, Generation: iGen}, nil
	}
	return &v1.GetInventoryResponse{Generation: iGen, YamlBytes: iYAML}, nil
}

func (s *Server) ListInventorySources(_ context.Context, _ *v1.ListInventorySourcesRequest) (*v1.ListInventorySourcesResponse, error) {
	srcs, gen, err := s.store.ListInventorySources()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(srcs))
	for k := range srcs {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]*v1.InventorySourceSummary, 0, len(names))
	for _, n := range names {
		var cnt uint32
		if inv, err := config.ParseInventory(srcs[n]); err == nil {
			cnt = uint32(len(inv.Agents))
		}
		out = append(out, &v1.InventorySourceSummary{Name: n, AgentCount: cnt})
	}
	return &v1.ListInventorySourcesResponse{Generation: gen, Sources: out}, nil
}

func (s *Server) DiffInventory(_ context.Context, req *v1.DiffInventoryRequest) (*v1.DiffInventoryResponse, error) {
	proposed, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	var curYAML []byte
	var curGen uint64
	if req.GetSource() != "" {
		curYAML, curGen, err = s.store.GetInventorySource(req.GetSource())
	} else {
		_, _, curYAML, curGen, err = s.store.GetConfigs()
	}
	if err != nil {
		return nil, err
	}
	cur := &config.Inventory{Agents: map[string]config.AgentEntry{}}
	if len(curYAML) > 0 {
		if parsed, perr := config.ParseInventory(curYAML); perr == nil {
			cur = parsed
		}
	}
	var added, removed []string
	for k := range proposed.Agents {
		if _, ok := cur.Agents[k]; !ok {
			added = append(added, k)
		}
	}
	for k := range cur.Agents {
		if _, ok := proposed.Agents[k]; !ok {
			removed = append(removed, k)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return &v1.DiffInventoryResponse{
		HasChanges:        string(curYAML) != string(req.GetYamlBytes()),
		CurrentGeneration: curGen,
		UnifiedDiff:       simpleLineDiff("current-inventory.yaml", "proposed-inventory.yaml", string(curYAML), string(req.GetYamlBytes())),
		AddedAgents:       added,
		RemovedAgents:     removed,
	}, nil
}

func (s *Server) mergeInventoryWithOverride(source string, override *config.Inventory, deleteSource bool) (*config.Inventory, []byte, error) {
	srcs, _, err := s.store.ListInventorySources()
	if err != nil {
		return nil, nil, err
	}
	merged := &config.Inventory{
		Kind:          config.KindInventory,
		SchemaVersion: 1,
		Agents:        make(map[string]config.AgentEntry),
	}
	owners := make(map[string]string)

	names := make([]string, 0, len(srcs)+1)
	for k := range srcs {
		if k == source {
			continue
		}
		names = append(names, k)
	}
	if !deleteSource && override != nil {
		names = append(names, source)
	}
	slices.Sort(names)

	for _, n := range names {
		var inv *config.Inventory
		if n == source && override != nil {
			inv = override
		} else {
			parsed, err := config.ParseInventory(srcs[n])
			if err != nil {
				return nil, nil, err
			}
			inv = parsed
		}
		for aid, entry := range inv.Agents {
			if prev, dup := owners[aid]; dup {
				return nil, nil, fmt.Errorf("agent %q defined in multiple inventory sources (%q and %q)", aid, prev, n)
			}
			owners[aid] = n
			merged.Agents[aid] = entry
		}
	}
	mergedYAML, err := yaml.Marshal(merged)
	if err != nil {
		return nil, nil, err
	}
	return merged, mergedYAML, nil
}

func (s *Server) ApplyInventory(ctx context.Context, req *v1.ApplyInventoryRequest) (*v1.ApplyInventoryResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	source := req.GetSource()
	if source == "" {
		source = "default"
	}
	if err := config.ValidateIdentifier("inventory.source", source); err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/ApplyInventory",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}

	srcInv, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, srcInv, false)
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}

	var warnings []string
	mYAML, _, _, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			// Allow dangling references on inventory update (recorded as warnings),
			// but fail loudly with exit 73 on capacity ceiling violations.
			vm, verr := config.ValidateMeshWithOptions(mesh, mergedInv, true)
			if verr != nil {
				var capErr *config.CapacityError
				if errors.As(verr, &capErr) {
					return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", verr.Error(), nil)
				}
				return nil, auth.NewStatusError(codes.InvalidArgument, "MESH_VALIDATION_FAILED", verr.Error(), nil)
			}
			warnings = vm.DanglingReferences
		}
	}

	if req.GetDryRun() {
		meta, _ := s.store.Meta()
		hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(mergedInv.Agents),
		})
		if aerr != nil {
			return nil, aerr
		}
		return &v1.ApplyInventoryResponse{
			Receipt:    &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: meta.InventoryGen},
			Changed:    true,
			AgentCount: uint32(len(mergedInv.Agents)),
			Warnings:   warnings,
		}, nil
	}

	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:          cluster.CmdApplyInventory,
		Source:        source,
		SourceYAML:    req.GetYamlBytes(),
		InventoryYAML: mergedYAML,
		ExpectedGen:   req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		var capErr *config.CapacityError
		if errors.As(res.Err, &capErr) {
			return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", res.Err.Error(), nil)
		}
		if strings.Contains(res.Err.Error(), "generation conflict") {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
		}
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, res.MutationSeq, "OK", map[string]any{
		"generation":  res.Generation,
		"agent_count": len(mergedInv.Agents),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.ApplyInventoryResponse{
		Receipt:    &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Changed:    res.Changed,
		AgentCount: uint32(len(mergedInv.Agents)),
		Warnings:   warnings,
	}, nil
}

func (s *Server) DeleteInventorySource(ctx context.Context, req *v1.DeleteInventorySourceRequest) (*v1.DeleteInventorySourceResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	source := req.GetSource()
	if source == "" {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_ARGUMENT", "source is required", nil)
	}
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/DeleteInventorySource",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, nil, true)
	if err != nil {
		return nil, err
	}
	var warnings []string
	if mYAML, _, _, _, err := s.store.GetConfigs(); err == nil && len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			if vm, verr := config.ValidateMeshWithOptions(mesh, mergedInv, true); verr == nil {
				warnings = vm.DanglingReferences
			}
		}
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:          cluster.CmdDeleteInvSource,
		Source:        source,
		InventoryYAML: mergedYAML,
		ExpectedGen:   req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/DeleteInventorySource", req, res.MutationSeq, "OK", map[string]any{
		"generation": res.Generation,
		"reason":     source,
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.DeleteInventorySourceResponse{
		Receipt:  &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Deleted:  res.Changed,
		Warnings: warnings,
	}, nil
}

func (s *Server) DeleteInventoryAgent(ctx context.Context, req *v1.DeleteInventoryAgentRequest) (*v1.DeleteInventoryAgentResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	source := req.GetSource()
	if source == "" {
		source = "default"
	}
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		if err := auth.CheckInventorySourceOwner(p, source); err != nil {
			_ = s.auditLog.LogAccess(ctx, audit.Record{
				RPC:       "/routesight.v1.ControlPlane/DeleteInventoryAgent",
				Principal: p.Identity,
				Role:      string(p.Role),
				AuthType:  p.AuthType,
				Listener:  p.Listener,
				Allowed:   false,
				Outcome:   "SOURCE_NOT_OWNED",
			})
			return nil, err
		}
	}
	srcYAML, _, err := s.store.GetInventorySource(source)
	if err != nil {
		return nil, err
	}
	if len(srcYAML) == 0 {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", fmt.Sprintf("inventory source %q not found", source), nil)
	}
	srcInv, err := config.ParseInventory(srcYAML)
	if err != nil {
		return nil, err
	}
	if _, ok := srcInv.Agents[req.GetAgentId()]; !ok {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", fmt.Sprintf("agent %q not in inventory source %q", req.GetAgentId(), source), nil)
	}
	delete(srcInv.Agents, req.GetAgentId())
	newSrcYAML, err := yaml.Marshal(srcInv)
	if err != nil {
		return nil, err
	}
	mergedInv, mergedYAML, err := s.mergeInventoryWithOverride(source, srcInv, false)
	if err != nil {
		return nil, err
	}

	var warnings []string
	mYAML, _, _, _, err := s.store.GetConfigs()
	if err == nil && len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			vm, verr := config.ValidateMeshWithOptions(mesh, mergedInv, true)
			if verr != nil {
				var capErr *config.CapacityError
				if errors.As(verr, &capErr) {
					return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", verr.Error(), nil)
				}
				return nil, auth.NewStatusError(codes.FailedPrecondition, "REFERENCED_BY_MESH", verr.Error(), nil)
			}
			warnings = vm.DanglingReferences
		}
	}

	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:          cluster.CmdDeleteAgent,
		Source:        source,
		SourceYAML:    newSrcYAML,
		AgentID:       req.GetAgentId(),
		InventoryYAML: mergedYAML,
		ExpectedGen:   req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		var capErr *config.CapacityError
		if errors.As(res.Err, &capErr) {
			return nil, auth.NewStatusError(codes.ResourceExhausted, "CAPACITY_EXCEEDED", res.Err.Error(), nil)
		}
		if strings.Contains(res.Err.Error(), "generation conflict") {
			return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
		}
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/DeleteInventoryAgent", req, res.MutationSeq, "OK", map[string]any{
		"agent_id":   req.GetAgentId(),
		"generation": res.Generation,
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.DeleteInventoryAgentResponse{
		Receipt:  &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Deleted:  true,
		Warnings: warnings,
	}, nil
}

func (s *Server) ListAgents(_ context.Context, req *v1.ListAgentsRequest) (*v1.ListAgentsResponse, error) {
	vm, meta, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == meta.InventoryGen {
		return &v1.ListAgentsResponse{Unchanged: true, Generation: meta.InventoryGen}, nil
	}
	regMap, err := s.store.ListAgentRegistrations()
	if err != nil {
		return nil, err
	}
	rtMap := s.snapshotAgentRuntime()
	_, _, iYAML, _, _ := s.store.GetConfigs()
	var inv *config.Inventory
	if len(iYAML) > 0 {
		inv, _ = config.ParseInventory(iYAML)
	}

	ids := make([]string, 0, len(regMap))
	for aid := range regMap {
		if req.GetPageToken() != "" && aid <= req.GetPageToken() {
			continue
		}
		ids = append(ids, aid)
	}
	slices.Sort(ids)

	pageSize := int(req.GetPageSize())
	if pageSize <= 0 || pageSize > 500 {
		pageSize = 100
	}
	var nextToken string
	if len(ids) > pageSize {
		nextToken = ids[pageSize-1]
		ids = ids[:pageSize]
	}

	summaries := make([]*v1.AgentSummary, 0, len(ids))
	for _, aid := range ids {
		reg := regMap[aid]
		sum := &v1.AgentSummary{
			AgentId:              aid,
			SenderAgentId:        reg.SenderAgentID,
			KeyEpoch:             reg.KeyEpoch,
			LastSeenVersionToken: rtMap[aid].LastSeenVersionToken,
		}
		if inv != nil {
			if ent, ok := inv.Agents[aid]; ok {
				sum.Labels = ent.Labels
				sum.Disabled = ent.Disabled != nil && bool(*ent.Disabled)
			}
		}
		if vm != nil {
			if plan, ok := vm.AgentPlans[aid]; ok {
				sum.ProbeCount = uint32(len(plan.Instances))
				sum.ListenerCount = uint32(len(plan.Listeners))
			}
		}
		summaries = append(summaries, sum)
	}
	return &v1.ListAgentsResponse{
		Generation:    meta.InventoryGen,
		Agents:        summaries,
		NextPageToken: nextToken,
	}, nil
}

func (s *Server) GetAgentBundle(_ context.Context, req *v1.GetAgentBundleRequest) (*v1.GetAgentBundleResponse, error) {
	vm, meta, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	regMap, err := s.store.ListAgentRegistrations()
	if err != nil {
		return nil, err
	}
	b, err := bundle.Render(bundle.RenderInput{
		AgentID:    req.GetAgentId(),
		Validated:  vm,
		Meta:       meta,
		RegMap:     regMap,
		KeyMgr:     s.keyMgr,
		RedactKeys: true, // Always redact raw pair_key on operator inspect!
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.NotFound, "BUNDLE_ERROR", err.Error(), nil)
	}
	return &v1.GetAgentBundleResponse{Bundle: b}, nil
}

func (s *Server) GetStatus(_ context.Context, _ *v1.GetStatusRequest) (*v1.GetStatusResponse, error) {
	sv := s.cluster.Status()
	meta, _ := s.store.Meta()
	regs, _ := s.store.ListAgentRegistrations()
	_, hpSerial, _ := s.hpMgr.Snapshot()
	var dangling []string
	if vm, _, err := s.loadValidatedMesh(); err == nil && vm != nil {
		dangling = vm.DanglingReferences
	}
	return &v1.GetStatusResponse{
		NodeId:              sv.NodeID,
		RaftState:           sv.RaftState,
		LeaderId:            sv.LeaderID,
		LeaderAddress:       sv.LeaderAddress,
		Serving:             s.health.Serving(),
		SafeMode:            s.health.InSafeMode(),
		SafeModeReasons:     s.health.SafeModeReasons(),
		MeshGeneration:      meta.MeshGen,
		InventoryGeneration: meta.InventoryGen,
		PskGeneration:       meta.PSKGen,
		HostPolicySerial:    hpSerial,
		AppliedIndex:        sv.AppliedIndex,
		FeatureLevel:        meta.FeatureLevel,
		RegisteredAgents:    uint32(len(regs)),
		DanglingReferences:  dangling,
	}, nil
}

func (s *Server) GetVersion(_ context.Context, _ *v1.GetVersionRequest) (*v1.GetVersionResponse, error) {
	meta, _ := s.store.Meta()
	return &v1.GetVersionResponse{
		Version: &v1.BuildVersion{
			Version:          VersionString,
			GitCommit:        GitCommit,
			GoVersion:        runtime.Version(),
			ApiSchemaVersion: APISchemaVersion,
			FeatureLevel:     meta.FeatureLevel,
		},
	}, nil
}

func (s *Server) ExplainEgress(_ context.Context, req *v1.ExplainEgressRequest) (*v1.ExplainEgressResponse, error) {
	addr, err := config.ParseStrictIP(req.GetAddress())
	if err != nil {
		return &v1.ExplainEgressResponse{
			Decision: &v1.EgressRuleDecision{
				Allowed: false,
				Layer:   0,
				Rule:    "invalid_or_zoned",
				Reason:  err.Error(),
			},
		}, nil
	}
	vm, _, err := s.loadValidatedMesh()
	if err != nil {
		return nil, err
	}
	var ev *config.EgressEvaluator
	if vm != nil && vm.Egress != nil {
		ev = vm.Egress
	} else {
		ev, _ = config.NewEgressEvaluator(config.EgressPolicy{}, nil)
	}
	dec := ev.Explain(addr)
	return &v1.ExplainEgressResponse{
		Decision: &v1.EgressRuleDecision{
			Allowed:       dec.Allowed,
			Layer:         uint32(dec.Layer),
			Rule:          dec.Rule,
			MatchedPrefix: dec.MatchedPrefix,
			EmbeddedIpv4:  dec.EmbeddedIPv4,
			Reason:        dec.Reason,
		},
	}, nil
}

// =============================================================================
// PSKService RPCs
// =============================================================================

func (s *Server) ListPSKs(_ context.Context, req *v1.ListPSKsRequest) (*v1.ListPSKsResponse, error) {
	recs, gen, err := s.store.ListPSKs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == gen {
		return &v1.ListPSKsResponse{Unchanged: true, PskGeneration: gen}, nil
	}
	out := make([]*v1.PSKMetadata, 0, len(recs))
	for _, r := range recs {
		out = append(out, &v1.PSKMetadata{
			KeyId:             r.KeyID,
			Fingerprint:       r.Fingerprint,
			State:             r.State,
			CreatedGeneration: r.CreatedGeneration,
		})
	}
	return &v1.ListPSKsResponse{PskGeneration: gen, Keys: out}, nil
}

func (s *Server) RotatePSK(ctx context.Context, req *v1.RotatePSKRequest) (*v1.RotatePSKResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	meta, err := s.store.Meta()
	if err != nil {
		return nil, err
	}
	enc, err := s.keyMgr.GenerateEncryptedPSK(meta.NextPSKID, meta.ClusterEpoch, meta.PSKGen+1)
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "PSK_GEN_FAILED", err.Error(), nil)
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:        cluster.CmdRotatePSK,
		NewPSK:      &enc,
		ExpectedGen: req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.PSKService/RotatePSK", req, res.MutationSeq, "OK", map[string]any{
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"generation":      res.Generation,
		"reason":          req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RotatePSKResponse{
		Receipt: &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		NewPrimary: &v1.PSKMetadata{
			KeyId:             enc.KeyID,
			Fingerprint:       enc.Fingerprint,
			State:             "primary",
			CreatedGeneration: res.Generation,
		},
	}, nil
}

func (s *Server) EmergencyRevokePSK(ctx context.Context, req *v1.EmergencyRevokePSKRequest) (*v1.EmergencyRevokePSKResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	meta, err := s.store.Meta()
	if err != nil {
		return nil, err
	}
	enc, err := s.keyMgr.GenerateEncryptedPSK(meta.NextPSKID, meta.ClusterEpoch, meta.PSKGen+1)
	if err != nil {
		return nil, err
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:         cluster.CmdEmergencyRevokePSK,
		RevokedKeyID: req.GetKeyId(),
		NewPSK:       &enc,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "REVOKE_FAILED", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.PSKService/EmergencyRevokePSK", req, res.MutationSeq, "OK", map[string]any{
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"generation":      res.Generation,
		"reason":          req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.EmergencyRevokePSKResponse{
		Receipt: &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		ReplacementPrimary: &v1.PSKMetadata{
			KeyId:             enc.KeyID,
			Fingerprint:       enc.Fingerprint,
			State:             "primary",
			CreatedGeneration: res.Generation,
		},
	}, nil
}

// =============================================================================
// HostAdmin RPCs
// =============================================================================

func (s *Server) GetHostPolicy(_ context.Context, _ *v1.GetHostPolicyRequest) (*v1.GetHostPolicyResponse, error) {
	raw, serial, sum := s.hpMgr.Snapshot()
	return &v1.GetHostPolicyResponse{Serial: serial, Sha256: sum, YamlBytes: raw}, nil
}

func (s *Server) ApplyHostPolicy(ctx context.Context, req *v1.ApplyHostPolicyRequest) (*v1.ApplyHostPolicyResponse, error) {
	serial, sum, changed, err := s.hpMgr.Apply(req.GetYamlBytes(), req.GetDryRun())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_HOST_POLICY", err.Error(), nil)
	}
	if changed && !req.GetDryRun() {
		s.broadcastStateChange()
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", req, meta.MutationSeq, "OK", map[string]any{
		"serial":  serial,
		"dry_run": req.GetDryRun(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.ApplyHostPolicyResponse{
		Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: serial},
		Serial:  serial,
		Sha256:  sum,
		Changed: changed,
	}, nil
}

func (s *Server) RevokeCert(ctx context.Context, req *v1.RevokeCertRequest) (*v1.RevokeCertResponse, error) {
	if err := s.hpMgr.RevokeCert(req.GetCertSerialHex(), req.GetReason()); err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_SERIAL", err.Error(), nil)
	}
	s.broadcastStateChange()
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RevokeCert", req, meta.MutationSeq, "OK", map[string]any{
		"cert_serial": req.GetCertSerialHex(),
		"reason":      req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RevokeCertResponse{
		Receipt:       &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		CertSerialHex: req.GetCertSerialHex(),
	}, nil
}

func (s *Server) ResetHWM(ctx context.Context, req *v1.ResetHWMRequest) (*v1.ResetHWMResponse, error) {
	if !req.GetConfirm() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "CONFIRM_REQUIRED", "confirm=true required to reset HWM", nil)
	}
	cur, err := s.store.ResetHWM()
	if err != nil {
		return nil, err
	}
	s.health.ClearSafeMode("hwm_violation")
	// Transition into recovery_pending so operator verifies state before resuming normal traffic.
	_ = s.store.SetLocalFlag(store.LocalKeyRecoveryPending, true)
	s.health.SetSafeMode("recovery_pending", "HWM reset; verify state and run cp recovery-complete")
	s.syncStatusMetrics()
	s.broadcastStateChange()
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/ResetHWM", req, meta.MutationSeq, "OK", map[string]any{
		"generation": cur,
		"reason":     req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.ResetHWMResponse{
		Receipt:           &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: cur},
		ResetToGeneration: cur,
	}, nil
}

func (s *Server) CompleteRecovery(ctx context.Context, req *v1.CompleteRecoveryRequest) (*v1.CompleteRecoveryResponse, error) {
	_ = s.store.SetLocalFlag(store.LocalKeyRecoveryPending, false)
	s.health.ClearSafeMode("recovery_pending")
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/CompleteRecovery", req, meta.MutationSeq, "OK", map[string]any{
		"reason": req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.CompleteRecoveryResponse{
		Receipt:         &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		SafeModeCleared: !s.health.InSafeMode(),
	}, nil
}

func (s *Server) InspectAudit(_ context.Context, req *v1.InspectAuditRequest) (*v1.InspectAuditResponse, error) {
	auditDir := s.cfg.AuditLog.Dir
	if auditDir == "" {
		auditDir = filepath.Join(s.cfg.StateDir, "audit")
	}
	recs, err := audit.Inspect(auditDir, audit.InspectFilter{
		SinceSeq:  req.GetSinceSeq(),
		RPC:       req.GetRpcFilter(),
		Principal: req.GetPrincipalFilter(),
		Limit:     int(req.GetLimit()),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*v1.AuditRecordView, 0, len(recs))
	for _, r := range recs {
		out = append(out, &v1.AuditRecordView{
			Seq:              r.Seq,
			Time:             r.Time,
			Rpc:              r.RPC,
			Principal:        r.Principal,
			Role:             r.Role,
			Allowed:          r.Allowed,
			Outcome:          r.Outcome,
			MutationSeq:      r.MutationSeq,
			AuditRequestHash: r.AuditRequestHash,
			Msg:              r.Msg,
		})
	}
	return &v1.InspectAuditResponse{Records: out}, nil
}

func (s *Server) InspectStore(_ context.Context, _ *v1.InspectStoreRequest) (*v1.InspectStoreResponse, error) {
	insp, err := s.store.InspectAll()
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "STORE_INSPECT_FAILED", err.Error(), nil)
	}
	buckets := make([]*v1.StoreBucketView, 0, len(insp.Buckets))
	for _, b := range insp.Buckets {
		entries := make([]*v1.StoreBucketEntry, 0, len(b.Entries))
		for _, e := range b.Entries {
			entries = append(entries, &v1.StoreBucketEntry{
				Key:       e.Key,
				ValueKind: e.ValueKind,
				ValueText: e.ValueText,
				SizeBytes: e.SizeBytes,
				Redacted:  e.Redacted,
			})
		}
		buckets = append(buckets, &v1.StoreBucketView{
			Name:       b.Name,
			Replicated: b.Replicated,
			KeyCount:   b.KeyCount,
			TotalBytes: b.TotalBytes,
			Entries:    entries,
		})
	}
	agentReg := make([]*v1.StoreAgentRegView, 0, len(insp.AgentRegistry))
	for _, r := range insp.AgentRegistry {
		agentReg = append(agentReg, &v1.StoreAgentRegView{
			AgentId:       r.AgentID,
			SenderAgentId: r.SenderAgentID,
			KeyEpoch:      r.KeyEpoch,
		})
	}
	agentRun := make([]*v1.StoreAgentRuntimeView, 0, len(insp.AgentRuntime))
	for _, r := range insp.AgentRuntime {
		agentRun = append(agentRun, &v1.StoreAgentRuntimeView{
			AgentId:              r.AgentID,
			LastSeenVersionToken: r.LastSeenVersionToken,
			LastSeenUnix:         r.LastSeenUnix,
		})
	}
	revKeys := make([]string, 0, len(insp.LocalRevocations))
	for k := range insp.LocalRevocations {
		revKeys = append(revKeys, k)
	}
	slices.Sort(revKeys)
	revs := make([]*v1.StoreRevocationView, 0, len(revKeys))
	for _, k := range revKeys {
		revs = append(revs, &v1.StoreRevocationView{
			CertSerialHex: k,
			Reason:        insp.LocalRevocations[k],
		})
	}
	psks := make([]*v1.PSKMetadata, 0, len(insp.PSKs))
	for _, p := range insp.PSKs {
		psks = append(psks, &v1.PSKMetadata{
			KeyId:             p.KeyID,
			Fingerprint:       p.Fingerprint,
			State:             p.State,
			CreatedGeneration: p.CreatedGeneration,
		})
	}
	return &v1.InspectStoreResponse{
		Meta: &v1.StoreMetaView{
			AppliedIndex:        insp.Meta.AppliedIndex,
			MeshGeneration:      insp.Meta.MeshGen,
			InventoryGeneration: insp.Meta.InventoryGen,
			PskGeneration:       insp.Meta.PSKGen,
			MutationSeq:         insp.Meta.MutationSeq,
			FeatureLevel:        insp.Meta.FeatureLevel,
			ClusterEpoch:        insp.Meta.ClusterEpoch,
			NextAgentNumId:      insp.Meta.NextAgentNumID,
			NextPskId:           insp.Meta.NextPSKID,
		},
		LocalMeta: &v1.StoreLocalMetaView{
			HwmGeneration:           insp.LocalMeta.HWMGeneration,
			ExternalHwmGeneration:   insp.LocalMeta.ExternalHWMGeneration,
			ExternalHwmAppliedIndex: insp.LocalMeta.ExternalHWMAppliedIndex,
			Joining:                 insp.LocalMeta.Joining,
			RecoveryPending:         insp.LocalMeta.RecoveryPending,
			StateDbPath:             insp.LocalMeta.StateDBPath,
			StateDbSizeBytes:        insp.LocalMeta.StateDBSizeBytes,
		},
		Buckets:          buckets,
		AgentRegistry:    agentReg,
		AgentRuntime:     agentRun,
		LocalRevocations: revs,
		Psks:             psks,
	}, nil
}

func (s *Server) BootstrapCluster(ctx context.Context, req *v1.BootstrapClusterRequest) (*v1.BootstrapClusterResponse, error) {
	epoch, err := s.cluster.Bootstrap(ctx)
	if err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "BOOTSTRAP_FAILED", err.Error(), nil)
	}
	if err := s.ensureInitialPSK(ctx); err != nil {
		return nil, err
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/BootstrapCluster", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": s.cfg.NodeID,
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.BootstrapClusterResponse{
		Receipt:      &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		ClusterEpoch: epoch,
		NodeId:       s.cfg.NodeID,
	}, nil
}

func (s *Server) RecoverCluster(ctx context.Context, req *v1.RecoverClusterRequest) (*v1.RecoverClusterResponse, error) {
	if !req.GetConfirm() {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "CONFIRM_REQUIRED", "confirm=true required to recover cluster", nil)
	}
	epoch, err := s.cluster.RecoverCluster(ctx)
	if err != nil {
		return nil, err
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RecoverCluster", req, meta.MutationSeq, "OK", map[string]any{
		"reason": req.GetReason(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RecoverClusterResponse{
		Receipt:      &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		ClusterEpoch: epoch,
	}, nil
}

func (s *Server) GetClusterStatus(_ context.Context, _ *v1.GetClusterStatusRequest) (*v1.GetClusterStatusResponse, error) {
	sv := s.cluster.Status()
	members := make([]*v1.ClusterMember, 0, len(sv.Members))
	for _, m := range sv.Members {
		members = append(members, &v1.ClusterMember{
			NodeId:   m.NodeID,
			Address:  m.Address,
			Suffrage: m.Suffrage,
			IsLeader: m.IsLeader,
		})
	}
	return &v1.GetClusterStatusResponse{
		NodeId:        sv.NodeID,
		RaftState:     sv.RaftState,
		LeaderId:      sv.LeaderID,
		LeaderAddress: sv.LeaderAddress,
		Term:          sv.Term,
		LastIndex:     sv.LastIndex,
		AppliedIndex:  sv.AppliedIndex,
		ClusterEpoch:  sv.ClusterEpoch,
		FeatureLevel:  sv.FeatureLevel,
		Members:       members,
	}, nil
}

func (s *Server) JoinVoter(ctx context.Context, req *v1.JoinVoterRequest) (*v1.JoinVoterResponse, error) {
	if err := s.cluster.JoinVoter(req.GetNodeId(), req.GetAddress()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "JOIN_FAILED", err.Error(), nil)
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/JoinVoter", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetNodeId(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.JoinVoterResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) RemoveServer(ctx context.Context, req *v1.RemoveServerRequest) (*v1.RemoveServerResponse, error) {
	if err := s.cluster.RemoveServer(req.GetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "REMOVE_FAILED", err.Error(), nil)
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RemoveServer", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetNodeId(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.RemoveServerResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) TransferLeadership(ctx context.Context, req *v1.TransferLeadershipRequest) (*v1.TransferLeadershipResponse, error) {
	if err := s.cluster.TransferLeadership(req.GetTargetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "TRANSFER_FAILED", err.Error(), nil)
	}
	s.broadcastStateChange()
	lid, _ := s.cluster.LeaderAddress()
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TransferLeadership", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetTargetNodeId(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.TransferLeadershipResponse{
		Receipt:     &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		NewLeaderId: lid,
	}, nil
}

func (s *Server) UpgradeFeatureLevel(ctx context.Context, req *v1.UpgradeFeatureLevelRequest) (*v1.UpgradeFeatureLevelResponse, error) {
	if req.GetTargetFeatureLevel() > MaxFeatureLevel {
		return nil, auth.NewStatusError(codes.InvalidArgument, "UNSUPPORTED_FEATURE_LEVEL",
			fmt.Sprintf("target_feature_level %d exceeds binary maximum %d", req.GetTargetFeatureLevel(), MaxFeatureLevel), nil)
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:         cluster.CmdUpgradeFeature,
		FeatureLevel: req.GetTargetFeatureLevel(),
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "UPGRADE_FAILED", res.Err.Error(), nil)
	}
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/UpgradeFeatureLevel", req, res.MutationSeq, "OK", map[string]any{
		"feature_level": req.GetTargetFeatureLevel(),
	})
	if aerr != nil {
		return nil, aerr
	}
	return &v1.UpgradeFeatureLevelResponse{
		Receipt:      &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash},
		FeatureLevel: req.GetTargetFeatureLevel(),
	}, nil
}

func (s *Server) TakeSnapshot(ctx context.Context, req *v1.TakeSnapshotRequest) (*v1.TakeSnapshotResponse, error) {
	idx, err := s.cluster.TakeSnapshot()
	if err != nil {
		return nil, auth.NewStatusError(codes.Internal, "SNAPSHOT_FAILED", err.Error(), nil)
	}
	meta, _ := s.store.Meta()
	hash, aerr := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TakeSnapshot", req, meta.MutationSeq, "OK", nil)
	if aerr != nil {
		return nil, aerr
	}
	return &v1.TakeSnapshotResponse{
		Receipt:       &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash},
		SnapshotIndex: idx,
	}, nil
}

// =============================================================================
// ClusterService RPCs
// =============================================================================

func (s *Server) Announce(_ context.Context, _ *v1.AnnounceRequest) (*v1.AnnounceResponse, error) {
	sv := s.cluster.Status()
	return &v1.AnnounceResponse{
		LeaderId:      sv.LeaderID,
		LeaderAddress: sv.LeaderAddress,
		ClusterEpoch:  sv.ClusterEpoch,
		FeatureLevel:  sv.FeatureLevel,
	}, nil
}

func (s *Server) Forward(_ context.Context, _ *v1.ForwardRequest) (*v1.ForwardResponse, error) {
	return nil, auth.NewStatusError(codes.Unimplemented, "FORWARD_UNAVAILABLE",
		"clients should retry directly against leader_address returned in NOT_LEADER metadata", nil)
}

func isReadOnlyMethod(fullMethod string) bool {
	if act, ok := auth.RPCActionMap[fullMethod]; ok {
		return act.IsReadOnly()
	}
	return false
}

func simpleLineDiff(oldName, newName, oldStr, newStr string) string {
	if oldStr == newStr {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldName, newName)
	oldLines := strings.Split(oldStr, "\n")
	newLines := strings.Split(newStr, "\n")
	oldSet := make(map[string]int, len(oldLines))
	for _, l := range oldLines {
		oldSet[l]++
	}
	newSet := make(map[string]int, len(newLines))
	for _, l := range newLines {
		newSet[l]++
	}
	for _, l := range oldLines {
		if l != "" && newSet[l] == 0 {
			fmt.Fprintf(&b, "-%s\n", l)
		}
	}
	for _, l := range newLines {
		if l != "" && oldSet[l] == 0 {
			fmt.Fprintf(&b, "+%s\n", l)
		}
	}
	return b.String()
}
