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
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/audit/canonical"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/hostpolicy"
	"github.com/jacobcase/routesight/go/internal/cp/keys"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/dns"
	"github.com/jacobcase/routesight/go/internal/eventlog"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/health"
	"github.com/jacobcase/routesight/go/internal/metrics"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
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
	name       string
	network    string
	addr       string
	leaderOnly bool
	listener   net.Listener
	grpcSrv    *grpc.Server
	extraTrust *tlsutil.ReloadingTrustBundle
}

type outboundTLSReloaders struct {
	trust *tlsutil.ReloadingTrustBundle
	cert  *tlsutil.ReloadingCert
}

// Server is the complete Control Plane runtime.
type Server struct {
	v1.UnimplementedControlPlaneServer
	v1.UnimplementedPSKServiceServer
	v1.UnimplementedHostAdminServer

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

	// Spec §Metric catalog Prometheus collectors.
	cpRaftLeaderGauge             prometheus.Gauge
	cpHealthServingGauge          prometheus.Gauge
	cpSafeModeGauge               *prometheus.GaugeVec
	cpRemoteHostAdminGauge        prometheus.Gauge
	cpHostPolicyFileRefusedGauge  *prometheus.GaugeVec
	cpHostPolicyFileStaleGauge    prometheus.Gauge
	cpHostPolicyGenGauge          prometheus.Gauge
	cpConfigGenGauge              prometheus.Gauge
	cpApplyFailuresTotal          *prometheus.CounterVec
	cpApplyDurationHist           prometheus.Histogram
	cpApplyOldestAgeGauge         prometheus.Gauge
	cpGRPCConnRateLimitedTotal    prometheus.Counter
	cpClusterConnRefusedTotal     *prometheus.CounterVec
	cpGRPCHandshakeFailuresTotal  *prometheus.CounterVec
	cpAgentFetchFailuresTotal     *prometheus.CounterVec
	cpUnreachablePairCountGauge   *prometheus.GaugeVec
	cpLeadershipTransfersTotal    *prometheus.CounterVec
	cpRevocationLoadFailuresTotal *prometheus.CounterVec
	cpCRLsStaleGauge              prometheus.Gauge
	auditEmitFailuresTotal        *prometheus.CounterVec
	auditLogInconsistentTotal     prometheus.Counter
	auditFsyncDurationHist        prometheus.Histogram
	auditRotateRecoveredTotal     *prometheus.CounterVec
	auditMutationsBlockedGauge    *prometheus.GaugeVec
	auditFwdFailuresTotal         *prometheus.CounterVec
	eventFwdFailuresTotal         *prometheus.CounterVec
	eventsSuppressedTotal         *prometheus.CounterVec
	eventsEmitDroppedTotal        *prometheus.CounterVec
	metricsPushFailuresTotal      *prometheus.CounterVec
	authzDeniedTotal              *prometheus.CounterVec
	tlsCertNotAfter               *prometheus.GaugeVec
	tlsCertNotBefore              *prometheus.GaugeVec
	masterKeyLoadFailTotal        *prometheus.CounterVec
	startTimeGauge                *prometheus.GaugeVec
	shuttingDownGauge             prometheus.Gauge
	raftLeaderChangesTotal        prometheus.Counter
	raftVotersGauge               prometheus.Gauge
	raftVotersHealthyGauge        prometheus.Gauge
	raftLastContactSecondsGauge   prometheus.Gauge
	raftTermGauge                 prometheus.Gauge
	raftAppliedIndexGauge         *prometheus.GaugeVec
	nodeClockSkewSecondsGauge     prometheus.Gauge
	clusterFeatureLevelGauge      prometheus.Gauge
	agentsRegisteredGauge         prometheus.Gauge
	agentsNotCurrentGauge         prometheus.Gauge
	agentConfigCurrentGaugeVec    *prometheus.GaugeVec
	agentConfigConnectedGaugeVec  *prometheus.GaugeVec
	agentConfigLoadErrorsGaugeVec *prometheus.GaugeVec
	agentConfigRejectedTotalVec   *prometheus.CounterVec
	agentConfigRejPendingGaugeVec *prometheus.GaugeVec
	agentInfoGaugeVec             *prometheus.GaugeVec
	pskActiveKeysGauge            prometheus.Gauge
	agentLastFetchTsGaugeVec      *prometheus.GaugeVec

	certReload         *tlsutil.ReloadingCert
	trustReload        *tlsutil.ReloadingTrustBundle
	clusterCertReload  *tlsutil.ReloadingCert
	clusterTrustReload *tlsutil.ReloadingTrustBundle
	outboundReloaders  []outboundTLSReloaders

	// Leader/follower state & rate limiters.
	leaderObserved  atomic.Bool
	hwmWriteFailed  atomic.Bool
	lastSkewSec     atomic.Int64 // stored as float64 bits or ms
	skewConsecCount atomic.Int32
	lastHandoverNS  atomic.Int64
	hpFileRefused   atomic.Value // string reason

	invRateLim  *principalRateLimiter
	diffRateLim *principalRateLimiter
	diffSem     chan struct{}
	applyQ      *applyQueue
	pskMu       sync.Mutex
	leaderOpMu  sync.Mutex

	// Batched audit-intent pruning queue (leader-only).
	pruneMu          sync.Mutex
	pendingPruneSeqs []uint64

	// Warm per-agent agent_allowlist DNS cache (leader + followers).
	allowlistDNS *dns.Cache

	// Long-poll version change broadcaster, shutdown signal, and 64-worker release semaphore.
	notifyMu   sync.Mutex
	notifyCh   chan struct{}
	stopCh     chan struct{}
	stopOnce   sync.Once
	releaseSem chan struct{}

	// Host-local ephemeral agent poll observations kept in memory (never blocking FetchConfig on bbolt).
	rtMu            sync.RWMutex
	agentRuntime    map[string]store.AgentRuntimeRecord
	agentCurrent    map[string]bool
	agentConnected  map[string]int
	agentLoadErrors map[string]int
	agentRejected   map[string]string

	// Cached validated mesh for fast bundle rendering & ExplainEgress.
	cacheMu    sync.RWMutex
	cacheMGen  uint64
	cacheIGen  uint64
	cacheHPGen uint64
	cachedMesh *config.ValidatedMesh

	// Active listeners (always-on + leader-only TCP).
	mu              sync.Mutex
	listeners       []listenerHandle
	leaderTCPConfig []config.APIListenerConfig
	runCtx          context.Context
	cancel          context.CancelFunc
	started         bool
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
	defCfgDir, defState, defRun := platform.DefaultDirs(platform.RoleCP)
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = defCfgDir
	}
	if cfg.StateDir == "" {
		cfg.StateDir = defState
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = defRun
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0o700); err != nil {
		return nil, err
	}

	// Startup environment & privilege checks (C4).
	if err := platform.CheckStateDirNotWorldWritable(cfg.StateDir); err != nil {
		return nil, err
	}
	if err := platform.CheckCPRoleSeparation(); err != nil {
		return nil, err
	}
	platform.MacOSRootAdvisory(logger)

	// Read and advance lifecycle marker early so startup failures report previous_exit.
	prevExit := readLifecycleMarker(cfg.StateDir)
	_ = writeLifecycleMarker(cfg.StateDir, "running")

	reg := metrics.NewRegistry()
	s := &Server{
		cfg:             cfg,
		skipWatchdog:    opts.SkipWatchdog,
		clockSkewFunc:   opts.ClockSkewFunc,
		logger:          logger,
		health:          health.New(),
		registry:        reg,
		invRateLim:      newPrincipalRateLimiter(inventoryApplyRate, inventoryApplyBurst, 1),
		diffRateLim:     newPrincipalRateLimiter(diffRatePerSec, diffBurst, 0),
		diffSem:         make(chan struct{}, diffMaxConcurrent),
		applyQ:          newApplyQueue(),
		allowlistDNS:    dns.NewCache(platform.NewDNSResolver(), platform.DNSQueryOpts{}),
		notifyCh:        make(chan struct{}),
		stopCh:          make(chan struct{}),
		releaseSem:      make(chan struct{}, 64),
		agentRuntime:    make(map[string]store.AgentRuntimeRecord),
		agentCurrent:    make(map[string]bool),
		agentConnected:  make(map[string]int),
		agentLoadErrors: make(map[string]int),
		agentRejected:   make(map[string]string),
	}
	s.hpFileRefused.Store("")
	s.registerMetrics(prevExit)

	// Initialize metrics pusher BEFORE startup checks so master-key/TLS/store
	// startup failures push once before exiting (H7; design.md §CP start step 1).
	if cfg.MetricsPush.Endpoint != "" {
		allowInsec := cfg.MetricsPush.AllowInsecureLoopback != nil && bool(*cfg.MetricsPush.AllowInsecureLoopback)
		if err := metrics.ValidateEndpoint(cfg.MetricsPush.Endpoint, allowInsec); err != nil {
			return nil, err
		}
		httpCli, rel, cerr := s.buildOutboundHTTPClient(
			cfg.MetricsPush.Endpoint,
			allowInsec,
			cfg.MetricsPush.TrustBundlePath,
			cfg.MetricsPush.CertPath,
			cfg.MetricsPush.KeyPath,
			"",
			30*time.Second,
			"metrics_push",
		)
		if cerr != nil {
			s.logger.Error("metrics_push outbound TLS load failed; degrading gracefully", "err", cerr)
			s.metricsPushFailuresTotal.WithLabelValues("config_load").Inc()
		} else {
			if rel.trust != nil || rel.cert != nil {
				s.outboundReloaders = append(s.outboundReloaders, rel)
			}
			authPath := cfg.MetricsPush.AuthorizationFile
			if authPath == "" {
				authPath = cfg.MetricsPush.BearerTokenPath
			}
			s.pusher = metrics.NewPusher(reg, metrics.PushConfig{
				Endpoint:      cfg.MetricsPush.Endpoint,
				ExtLabelName:  "node",
				ExtLabelValue: cfg.NodeID,
				FlushInterval: cfg.MetricsPush.FlushInterval.Duration,
				BufferCap:     cfg.MetricsPush.BufferCapacity,
				Client:        httpCli,
				AuthHeader:    platform.BearerAuthHeaderFunc(authPath),
				Logger:        logger,
				FailuresTotal: s.metricsPushFailuresTotal,
			})
		}
	}

	pushOnFatal := func() {
		if s.pusher != nil {
			pctx, pcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.pusher.PushOnce(pctx)
			pcancel()
		}
	}

	st, err := store.Open(filepath.Join(cfg.StateDir, "state.db"))
	if err != nil {
		pushOnFatal()
		return nil, err
	}
	s.store = st

	// Load master key (defaulting to ConfigDir/master.key per H6, falling back to StateDir if unset).
	var mk crypto.MasterKey
	if opts.MasterKey != nil {
		mk = *opts.MasterKey
	} else {
		mkPath := cfg.MasterKeyPath
		if mkPath == "" {
			if cfg.ConfigDir != "" {
				mkPath = filepath.Join(cfg.ConfigDir, "master.key")
			} else {
				mkPath = filepath.Join(cfg.StateDir, "master.key")
			}
		}
		mk, err = crypto.LoadMasterKey(mkPath)
		if err != nil {
			s.masterKeyLoadFailTotal.WithLabelValues("load_error").Inc()
			pushOnFatal()
			_ = st.Close()
			return nil, fmt.Errorf("load master key %s: %w", mkPath, err)
		}
	}

	// Inbound API TLS cert & local trust bundle (Decision 2 Option B).
	if cfg.CertPath != "" && cfg.KeyPath != "" {
		certRel, err := tlsutil.NewReloadingCert(cfg.CertPath, cfg.KeyPath, "", logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				s.tlsCertNotAfter.WithLabelValues("cp_server").Set(float64(leaf.NotAfter.Unix()))
				s.tlsCertNotBefore.WithLabelValues("cp_server").Set(float64(leaf.NotBefore.Unix()))
			}
			s.evaluateTCPServing()
		})
		if err != nil {
			pushOnFatal()
			_ = st.Close()
			return nil, fmt.Errorf("load CP TLS cert: %w", err)
		}
		s.certReload = certRel
		if leaf := certRel.Leaf(); leaf != nil {
			s.tlsCertNotAfter.WithLabelValues("cp_server").Set(float64(leaf.NotAfter.Unix()))
			s.tlsCertNotBefore.WithLabelValues("cp_server").Set(float64(leaf.NotBefore.Unix()))
		}
	}
	if cfg.TrustBundlePath != "" {
		trustRel, err := tlsutil.NewReloadingTrustBundle(cfg.TrustBundlePath, logger, func(_ time.Time) {
			s.broadcastStateChange()
		})
		if err != nil {
			pushOnFatal()
			_ = st.Close()
			return nil, fmt.Errorf("load CP trust bundle: %w", err)
		}
		s.trustReload = trustRel
	}

	// Load HostPolicy: missing or invalid host_policy_path enters safe mode instead
	// of crashing cp.New (H7; design.md §Safe mode).
	trustRootsFn := func() []*x509.Certificate {
		if s.trustReload == nil {
			return nil
		}
		return s.trustReload.Certs()
	}
	crlHooks := hostpolicy.CRLMetricsHook{
		OnFailure: func(reason string) {
			s.cpRevocationLoadFailuresTotal.WithLabelValues(reason).Inc()
		},
		OnStale: func(staleCount int) {
			s.cpCRLsStaleGauge.Set(float64(staleCount))
		},
	}
	hpMgr, hpErr := hostpolicy.LoadWithOptions(cfg.HostPolicyPath, cfg.RevocationCRLPaths, st, trustRootsFn, crlHooks)
	if hpErr != nil {
		s.logger.Warn("initial host policy load failed; entering safe mode", "path", cfg.HostPolicyPath, "err", hpErr)
		// Construct an empty manager backed by store so HostAdmin can apply valid policy.
		hpMgr, _ = hostpolicy.LoadWithOptions("", cfg.RevocationCRLPaths, st, trustRootsFn, crlHooks)
		if errors.Is(hpErr, os.ErrNotExist) {
			s.health.SetSafeMode("host_policy_required", "host policy file not found and no replicated host policy exists")
		} else {
			s.hpFileRefused.Store("invalid")
			s.cpHostPolicyFileRefusedGauge.WithLabelValues("invalid").Set(1)
			s.health.SetSafeMode("host_policy_invalid", hpErr.Error())
		}
	}
	s.hpMgr = hpMgr
	s.hpMgr.SetOnPolicyChange(func() {
		s.invalidateMeshCache()
		s.broadcastStateChange()
	})
	if s.hpMgr.HostPolicy() == nil {
		s.health.SetSafeMode("host_policy_required", "host policy has not been applied yet")
	}

	// Open group-commit fsync audit log.
	auditDir := cfg.AuditLog.Dir
	if auditDir == "" {
		auditDir = filepath.Join(cfg.StateDir, "audit")
	}
	auditLog, err := audit.Open(audit.Config{
		Dir:          auditDir,
		NodeID:       cfg.NodeID,
		MaxSizeMB:    cfg.AuditLog.MaxSizeMB,
		MaxBackups:   cfg.AuditLog.MaxBackups,
		MinFreeBytes: cfg.AuditLog.MinFreeBytes,
		HasForwarder: cfg.AuditLog.ForwardEndpoint != "",
		IsFileShipped: func(path string) bool {
			return s.isAuditFileShipped(path)
		},
		OnRetentionBlocked: func(blocked bool) {
			if blocked {
				s.auditMutationsBlockedGauge.WithLabelValues("retention").Set(1)
			} else {
				s.auditMutationsBlockedGauge.WithLabelValues("retention").Set(0)
			}
		},
		OnSinkFailure: func(reason string) {
			s.auditEmitFailuresTotal.WithLabelValues(reason).Inc()
			s.auditMutationsBlockedGauge.WithLabelValues("sink_failure").Set(1)
		},
		OnFsyncDuration: func(d time.Duration) {
			s.auditFsyncDurationHist.Observe(d.Seconds())
		},
		OnRotateRecovered: func(action string) {
			s.auditRotateRecoveredTotal.WithLabelValues(action).Inc()
		},
		OnTailRepaired: func() {
			s.auditLogInconsistentTotal.Inc()
		},
	})
	if err != nil {
		pushOnFatal()
		_ = st.Close()
		return nil, err
	}
	s.auditLog = auditLog

	// Hydrate persisted safe-mode / recovery flags from store.
	if meta, merr := st.Meta(); merr == nil {
		if meta.HostPolicyRequired {
			s.health.SetSafeMode("host_policy_required", "replicated host_policy_required flag is set")
		}
		if meta.RecoveryHold {
			s.health.SetSafeMode("recovery_hold", "recovery hold active; run cp recovery-complete after verification")
		}
	}
	if pending, _ := st.GetLocalFlag(store.LocalKeyRecoveryPending); pending {
		s.health.SetSafeMode("recovery_hold", "recovery pending explicit cp recovery-complete")
	}
	if rec, _ := st.ReadLocalRecoveryRecord(); rec != nil {
		s.health.SetSafeMode("host_policy_required", "offline recovery completed; re-verify host policy")
		s.health.SetSafeMode("recovery_hold", "offline recovery completed; run cp recovery-complete")
	}

	// Verify master key against KeyCheckRecord and stored PSKs (fail closed even with 0 PSKs).
	keyMgr := keys.NewManager(mk, st)
	if err := keyMgr.VerifyMasterKey(); err != nil {
		s.masterKeyLoadFailTotal.WithLabelValues("key_mismatch").Inc()
		pushOnFatal()
		_ = auditLog.Close()
		_ = st.Close()
		return nil, fmt.Errorf("verify master key against stored PSKs: %w", err)
	}
	s.keyMgr = keyMgr

	// Event log writer & emitter.
	if cfg.EventLog.Path != "" {
		ew, err := eventlog.NewRotatingWriter(eventlog.RotatingOptions{
			Path:       cfg.EventLog.Path,
			MaxSizeMB:  cfg.EventLog.MaxSizeMB,
			MaxBackups: cfg.EventLog.MaxBackups,
		})
		if err != nil {
			pushOnFatal()
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("cp eventlog writer: %w", err)
		}
		s.eventWriter = ew
		s.emitter = events.NewEmitter("node", cfg.NodeID, ew, events.Hooks{
			OnSuppressed: func(t events.Type) {
				s.eventsSuppressedTotal.WithLabelValues(string(t)).Inc()
			},
			OnEmitDropped: func(t events.Type) {
				s.eventsEmitDroppedTotal.WithLabelValues(string(t)).Inc()
			},
		})
	}

	// Dedicated cluster mTLS config is REQUIRED when cluster_bind is configured.
	var clusterTLS *tls.Config
	if cfg.ClusterBind != "" {
		if cfg.ClusterCertPath == "" || cfg.ClusterKeyPath == "" || cfg.ClusterTrustPath == "" {
			pushOnFatal()
			_ = auditLog.Close()
			_ = st.Close()
			return nil, errors.New("cluster_bind requires dedicated cluster_cert_path, cluster_key_path, and cluster_trust_path")
		}
		cCert, err := tlsutil.NewReloadingCert(cfg.ClusterCertPath, cfg.ClusterKeyPath, cfg.ClusterIdentity, logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				s.tlsCertNotAfter.WithLabelValues("cp_cluster").Set(float64(leaf.NotAfter.Unix()))
				s.tlsCertNotBefore.WithLabelValues("cp_cluster").Set(float64(leaf.NotBefore.Unix()))
			}
		})
		if err != nil {
			pushOnFatal()
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("load cluster TLS cert: %w", err)
		}
		cTrust, err := tlsutil.NewReloadingTrustBundle(cfg.ClusterTrustPath, logger, nil)
		if err != nil {
			pushOnFatal()
			_ = auditLog.Close()
			_ = st.Close()
			return nil, fmt.Errorf("load cluster trust bundle: %w", err)
		}
		s.clusterCertReload = cCert
		s.clusterTrustReload = cTrust
		if leaf := cCert.Leaf(); leaf != nil {
			s.tlsCertNotAfter.WithLabelValues("cp_cluster").Set(float64(leaf.NotAfter.Unix()))
			s.tlsCertNotBefore.WithLabelValues("cp_cluster").Set(float64(leaf.NotBefore.Unix()))
		}
		clusterTLS, err = tlsutil.Cluster(cCert, cTrust, s.verifyClusterPeer)
		if err != nil {
			pushOnFatal()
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
		ClusterIdentity:  cfg.ClusterIdentity,
		ClusterTLS:       clusterTLS,
		Store:            st,
		Health:           s.health,
		OnStateChange: func() {
			s.invalidateMeshCache()
			s.syncSafeModeFromStore()
			s.evaluateTCPServing()
			s.broadcastStateChange()
		},
		OnHostPolicyApplied: func(rawYAML []byte, gen uint64) {
			if err := s.hpMgr.ApplyReplicated(rawYAML, gen); err != nil {
				s.logger.Error("apply replicated host policy failed", "gen", gen, "err", err)
				s.health.SetSafeMode("host_policy_invalid", err.Error())
			} else {
				s.health.ClearSafeMode("host_policy_required")
				s.health.ClearSafeMode("host_policy_invalid")
			}
			s.invalidateMeshCache()
			s.syncStatusMetrics()
			s.evaluateTCPServing()
			s.broadcastStateChange()
		},
		OnFollowerApplied: func(intent store.AuditIntentRecord) {
			if s.cluster != nil && s.cluster.IsLeader() {
				return
			}
			_ = s.auditLog.LogMutation(context.Background(), audit.Record{
				RPC:              intent.RPC,
				Action:           "cp:applied",
				PrincipalType:    intent.PrincipalType,
				Subject:          intent.Subject,
				Principal:        intent.Subject,
				Role:             intent.Role,
				CertSAN:          intent.CertSAN,
				CertFingerprint:  intent.CertFingerprint,
				SourceIP:         intent.SourceIP,
				Allowed:          true,
				Outcome:          "APPLIED",
				MutationSeq:      intent.MutationSeq,
				RequestHash:      intent.RequestHash,
				AuditRequestHash: intent.RequestHash,
				GenerationBefore: intent.GenerationBefore,
				GenerationAfter:  intent.GenerationAfter,
				Diff:             intent.Diff,
				Attrs: map[string]any{
					"applied_by_follower": true,
					"leader_node":         intent.LeaderNode,
					"original_action":     intent.Action,
				},
				Msg: "cp:applied",
			})
		},
		OnHWMWriteFailure: func(herr error) {
			s.hwmWriteFailed.Store(true)
			s.auditLog.SetSinkFailed(true)
			s.auditEmitFailuresTotal.WithLabelValues("hwm_write").Inc()
			s.auditMutationsBlockedGauge.WithLabelValues("sink_failure").Set(1)
			s.logger.Error("HWM write failed; blocking mutations until HWM write succeeds", "err", herr)
		},
		OnLeaderTimeSample: s.handleLeaderTimeSample,
		OnLeaderChange: func(isLeader bool) {
			if s.leaderObserved.Swap(true) {
				s.raftLeaderChangesTotal.Inc()
			}
			if isLeader {
				go s.onBecomeLeader()
			} else {
				s.stopLeaderTCPListeners()
				s.health.SetServing(false)
				s.syncStatusMetrics()
				s.broadcastStateChange()
			}
		},
		Logger: logger,
	})
	if err != nil {
		pushOnFatal()
		_ = auditLog.Close()
		_ = st.Close()
		return nil, err
	}
	s.cluster = clNode

	return s, nil
}

func (s *Server) registerMetrics(prevExit string) {
	reg := s.registry
	s.cpRaftLeaderGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_leader",
		Help: "1 while this CP node is the Raft leader, 0 otherwise.",
	})
	s.cpHealthServingGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_health_serving",
		Help: "1 while this CP node is leader and serving TCP ControlPlane/PSKService.",
	})
	s.cpSafeModeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_safe_mode",
		Help: "1 when the CP node is in safe mode for a given reason.",
	}, []string{"reason"})
	s.cpRemoteHostAdminGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_remote_host_admin_enabled",
		Help: "1 when HostAdmin is exposed on a TCP api_listener.",
	})
	s.cpHostPolicyFileRefusedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_host_policy_file_refused",
		Help: "1 when the local host_policy_path file was refused for the given reason.",
	}, []string{"reason"})
	s.cpHostPolicyFileStaleGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_host_policy_file_stale",
		Help: "1 when the local host_policy_path serial is strictly lower than stored serial.",
	})
	s.cpHostPolicyGenGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_host_policy_generation",
		Help: "Host-policy generation applied by this CP node.",
	})
	s.cpConfigGenGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_config_generation",
		Help: "Mesh-wide config generation applied by this CP node.",
	})
	s.cpApplyFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_apply_failures_total",
		Help: "Total failed Apply/ApplyInventory/DeleteInventory RPCs by reason.",
	}, []string{"reason"})
	s.cpApplyDurationHist = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "routesight_cp_apply_duration_seconds",
		Help:    "Duration of Apply/ApplyInventory/DeleteInventory RPCs.",
		Buckets: metrics.CPApplyDurationBuckets,
	})
	s.cpApplyOldestAgeGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_apply_oldest_in_flight_age_seconds",
		Help: "Age in seconds of the oldest in-flight or queued Apply operation.",
	})
	s.cpGRPCConnRateLimitedTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_cp_grpc_conn_rate_limited_total",
		Help: "Total pre-TLS TCP connections dropped by the CIDR rate limiter or handshake cap.",
	})
	s.cpClusterConnRefusedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_cluster_conn_refused_total",
		Help: "Total cluster-port connections refused at mTLS handshake.",
	}, []string{"reason"})
	s.cpGRPCHandshakeFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_grpc_handshake_failures_total",
		Help: "Total gRPC handshake or unauthenticated failures on agent/CLI listeners.",
	}, []string{"reason"})
	s.cpAgentFetchFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_agent_fetch_failures_total",
		Help: "Total failed agent RPCs by agent and reason.",
	}, []string{"agent", "reason"})
	s.cpUnreachablePairCountGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_unreachable_pair_count",
		Help: "Unrendered or unreachable pairs by cause.",
	}, []string{"cause"})
	s.cpLeadershipTransfersTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_leadership_transfers_total",
		Help: "Total leadership transfers initiated by this leader by reason.",
	}, []string{"reason"})
	s.cpRevocationLoadFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_revocation_load_failures_total",
		Help: "Total CRL revocation load failures by reason.",
	}, []string{"reason"})
	s.cpCRLsStaleGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_crls_stale",
		Help: "Number of loaded CRLs past their NextUpdate timestamp.",
	})
	s.auditEmitFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_audit_emit_failures_total",
		Help: "Total CP audit log or HWM durable write failures.",
	}, []string{"reason"})
	s.auditLogInconsistentTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_audit_log_inconsistent_total",
		Help: "Total startups that repaired an unflushed audit tail.",
	})
	s.auditFsyncDurationHist = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "routesight_audit_fsync_duration_seconds",
		Help:    "Duration of group-committed audit log fsync calls.",
		Buckets: metrics.LatencyBuckets,
	})
	s.auditRotateRecoveredTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_audit_rotate_recovered_total",
		Help: "Interrupted audit log rotations repaired at startup.",
	}, []string{"action"})
	s.auditMutationsBlockedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_audit_mutations_blocked",
		Help: "1 while mutating RPCs are blocked due to audit retention or sink failure.",
	}, []string{"reason"})
	s.auditFwdFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_audit_forwarder_failures_total",
		Help: "Total audit_log_forwarder batch or config-load failures.",
	}, []string{"reason"})
	s.eventFwdFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_eventlog_forwarder_failures_total",
		Help: "Total event_log_forwarder batch or config-load failures.",
	}, []string{"reason"})
	s.eventsSuppressedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_events_suppressed_total",
		Help: "Total events suppressed by rate-limit buckets.",
	}, []string{"event_type"})
	s.eventsEmitDroppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_events_emit_dropped_total",
		Help: "Total events dropped due to full emitter channel.",
	}, []string{"event_type"})
	s.metricsPushFailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_metrics_push_failures_total",
		Help: "Total metrics_push failures.",
	}, []string{"reason"})
	s.authzDeniedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_authz_denied_total",
		Help: "Total denied CP RPC authorization decisions by reason.",
	}, []string{"reason"})
	s.tlsCertNotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_after_seconds",
		Help: "Unix timestamp when the active TLS leaf certificate expires.",
	}, []string{"purpose"})
	s.tlsCertNotBefore = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_tls_cert_not_before_seconds",
		Help: "Unix timestamp when the active TLS leaf certificate became valid.",
	}, []string{"purpose"})
	s.masterKeyLoadFailTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_master_key_load_failures_total",
		Help: "Total CP master key load or decryption verification failures.",
	}, []string{"reason"})
	s.startTimeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_start_time_seconds",
		Help: "Unix timestamp when the RouteSight CP process started.",
	}, []string{"previous_exit"})
	s.startTimeGauge.WithLabelValues(prevExit).Set(float64(time.Now().Unix()))
	s.shuttingDownGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_shutting_down",
		Help: "0 while running, 1 during graceful stop.",
	})
	s.raftLeaderChangesTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "routesight_cp_raft_leader_changes_total",
		Help: "Total Raft leadership transitions observed by this CP node.",
	})
	s.raftVotersGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_voters",
		Help: "Number of configured voting members in the Raft cluster.",
	})
	s.raftVotersHealthyGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_voters_healthy",
		Help: "Number of healthy voting members in contact with the leader.",
	})
	s.raftLastContactSecondsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_last_contact_seconds",
		Help: "Seconds since follower last heard from leader (0 on leader).",
	})
	s.raftTermGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_term",
		Help: "Current Raft election term.",
	})
	s.raftAppliedIndexGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_raft_applied_index",
		Help: "Latest Raft log index applied to state.db keyed by cluster_epoch.",
	}, []string{"cluster_epoch"})
	s.nodeClockSkewSecondsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_node_clock_skew_seconds",
		Help: "Observed node clock skew relative to the Raft leader.",
	})
	s.clusterFeatureLevelGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_cluster_feature_level",
		Help: "Replicated cluster feature level.",
	})
	s.agentsRegisteredGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_agents_registered",
		Help: "Total registered agents in the CP agent registry.",
	})
	s.agentsNotCurrentGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_agents_not_current",
		Help: "Number of registered agents whose last seen bundle token is missing or stale.",
	})
	s.agentConfigCurrentGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_config_current",
		Help: "1 while the agent's applied_version matches the current bundle.",
	}, []string{"agent"})
	s.agentConfigConnectedGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_config_connected",
		Help: "1 while the agent has an active FetchConfig connection.",
	}, []string{"agent"})
	s.agentConfigLoadErrorsGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_config_load_errors",
		Help: "Count of bundle load_errors reported by the agent.",
	}, []string{"agent"})
	s.agentConfigRejectedTotalVec = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "routesight_cp_agent_config_rejected_total",
		Help: "Count of bundle versions rejected by the agent.",
	}, []string{"agent"})
	s.agentConfigRejPendingGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_config_rejection_pending",
		Help: "1 while the agent's latest report carries a rejected_version.",
	}, []string{"agent"})
	s.agentInfoGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_info",
		Help: "Constant 1 info gauge carrying agent site and role labels.",
	}, []string{"agent", "site", "role"})
	s.pskActiveKeysGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "routesight_cp_psk_active_keys",
		Help: "Number of active PSKs currently in the validation window.",
	})
	s.agentLastFetchTsGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "routesight_cp_agent_last_fetch_timestamp_seconds",
		Help: "Unix timestamp of each agent's most recent FetchConfig poll on this CP node.",
	}, []string{"agent"})

	reg.MustRegister(
		s.cpRaftLeaderGauge, s.cpHealthServingGauge, s.cpSafeModeGauge,
		s.cpRemoteHostAdminGauge, s.cpHostPolicyFileRefusedGauge, s.cpHostPolicyFileStaleGauge,
		s.cpHostPolicyGenGauge, s.cpConfigGenGauge, s.cpApplyFailuresTotal,
		s.cpApplyDurationHist, s.cpApplyOldestAgeGauge, s.cpGRPCConnRateLimitedTotal,
		s.cpClusterConnRefusedTotal, s.cpGRPCHandshakeFailuresTotal, s.cpAgentFetchFailuresTotal,
		s.cpUnreachablePairCountGauge, s.cpLeadershipTransfersTotal,
		s.cpRevocationLoadFailuresTotal, s.cpCRLsStaleGauge,
		s.auditEmitFailuresTotal, s.auditLogInconsistentTotal, s.auditFsyncDurationHist,
		s.auditRotateRecoveredTotal, s.auditMutationsBlockedGauge,
		s.auditFwdFailuresTotal, s.eventFwdFailuresTotal, s.eventsSuppressedTotal, s.eventsEmitDroppedTotal, s.metricsPushFailuresTotal,
		s.authzDeniedTotal, s.tlsCertNotAfter, s.tlsCertNotBefore, s.masterKeyLoadFailTotal,
		s.startTimeGauge, s.shuttingDownGauge, s.raftLeaderChangesTotal,
		s.raftVotersGauge, s.raftVotersHealthyGauge, s.raftLastContactSecondsGauge,
		s.raftTermGauge, s.raftAppliedIndexGauge, s.nodeClockSkewSecondsGauge,
		s.clusterFeatureLevelGauge, s.agentsRegisteredGauge, s.agentsNotCurrentGauge,
		s.agentConfigCurrentGaugeVec, s.agentConfigConnectedGaugeVec,
		s.agentConfigLoadErrorsGaugeVec, s.agentConfigRejectedTotalVec,
		s.agentConfigRejPendingGaugeVec, s.agentInfoGaugeVec,
		s.pskActiveKeysGauge, s.agentLastFetchTsGaugeVec,
	)
}

// buildOutboundHTTPClient constructs a dedicated, isolated HTTP client for an
// outbound telemetry endpoint (metrics_push, event_log_forwarder, audit_log_forwarder).
// NEVER falls back to the CP inbound API cert/trust bundle (C3, H10).
func (s *Server) buildOutboundHTTPClient(endpoint string, allowInsecure bool, trustPath, certPath, keyPath, expectedSAN string, timeout time.Duration, purpose string) (*http.Client, outboundTLSReloaders, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, outboundTLSReloaders{}, err
	}
	if u.Scheme == "http" {
		if !allowInsecure {
			return nil, outboundTLSReloaders{}, fmt.Errorf("%s endpoint %q uses http without allow_insecure_loopback", purpose, endpoint)
		}
		return &http.Client{Timeout: timeout}, outboundTLSReloaders{}, nil
	}
	if trustPath == "" {
		return nil, outboundTLSReloaders{}, fmt.Errorf("%s HTTPS endpoint requires dedicated trust_bundle", purpose)
	}
	trustRel, err := tlsutil.NewReloadingTrustBundle(trustPath, s.logger, nil)
	if err != nil {
		return nil, outboundTLSReloaders{}, fmt.Errorf("%s trust_bundle: %w", purpose, err)
	}
	var certRel *tlsutil.ReloadingCert
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, outboundTLSReloaders{}, fmt.Errorf("%s requires both cert_path and key_path", purpose)
		}
		certRel, err = tlsutil.NewReloadingCert(certPath, keyPath, expectedSAN, s.logger, func(leaf *x509.Certificate) {
			if leaf != nil {
				s.tlsCertNotAfter.WithLabelValues(purpose).Set(float64(leaf.NotAfter.Unix()))
				s.tlsCertNotBefore.WithLabelValues(purpose).Set(float64(leaf.NotBefore.Unix()))
			}
		})
		if err != nil {
			return nil, outboundTLSReloaders{}, fmt.Errorf("%s client cert: %w", purpose, err)
		}
		if leaf := certRel.Leaf(); leaf != nil {
			s.tlsCertNotAfter.WithLabelValues(purpose).Set(float64(leaf.NotAfter.Unix()))
			s.tlsCertNotBefore.WithLabelValues(purpose).Set(float64(leaf.NotBefore.Unix()))
		}
	}
	return tlsutil.HTTPClient(trustRel, certRel, timeout), outboundTLSReloaders{trust: trustRel, cert: certRel}, nil
}

// verifyClusterPeer enforces replicated cluster membership pinning on the Raft
// cluster mTLS port (Decision 6; security-spec.md §Cluster transport).
func (s *Server) verifyClusterPeer(leaf *x509.Certificate) error {
	if leaf == nil {
		s.cpClusterConnRefusedTotal.WithLabelValues("untrusted_cert").Inc()
		return errors.New("missing cluster peer certificate")
	}
	if s.store != nil {
		members, _ := s.store.ListClusterMembers()
		pending, _ := s.store.ListPendingJoins()
		if len(members) > 0 || len(pending) > 0 {
			for _, m := range members {
				if m.Identity != "" && tlsutil.CertHasSAN(leaf, m.Identity) {
					return nil
				}
			}
			for _, p := range pending {
				if p.Identity != "" && tlsutil.CertHasSAN(leaf, p.Identity) {
					return nil
				}
			}
			s.cpClusterConnRefusedTotal.WithLabelValues("not_member").Inc()
			return errors.New("cluster peer certificate identity is not a registered cluster member or pending join")
		}
	}
	if err := s.hpMgr.IsAuthorizedClusterPeer(leaf); err != nil {
		s.cpClusterConnRefusedTotal.WithLabelValues("not_member").Inc()
		return err
	}
	return nil
}

// Start starts watchers, background loops, and binds always-on admin listeners.
// Leader-only TCP ControlPlane/PSKService listeners bind automatically when this
// node is healthy leader outside safe mode (C8; design.md §CP start step 4-5).
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = true
	runCtx, cancel := context.WithCancel(ctx)
	s.runCtx = runCtx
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
	for _, r := range s.outboundReloaders {
		if r.trust != nil {
			r.trust.StartPoll(runCtx)
		}
		if r.cert != nil {
			r.cert.StartPoll(runCtx)
		}
	}

	// Partition api_listeners into always-on vs leader-only TCP ControlPlane/PSKService.
	apiListeners := s.cfg.APIListeners
	if len(apiListeners) == 0 {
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

	var alwaysOn, leaderOnly []config.APIListenerConfig
	for _, lc := range apiListeners {
		if isLeaderOnlyTCPListener(lc) {
			leaderOnly = append(leaderOnly, lc)
		} else {
			alwaysOn = append(alwaysOn, lc)
		}
	}
	s.mu.Lock()
	s.leaderTCPConfig = leaderOnly
	s.mu.Unlock()

	for _, lc := range alwaysOn {
		if err := s.startListener(lc, false); err != nil {
			_ = s.Stop()
			return err
		}
	}

	// Evaluate leader TCP serving immediately in case this node is already leading.
	s.evaluateTCPServing()
	s.syncStatusMetrics()

	// Periodic background loops: status metrics, clock skew, HWM write retry,
	// 5-min live-state Raft heartbeat, 30s audit-intent pruner, 30s warm DNS refresh,
	// and 30s forwarder retry.
	go s.backgroundLoop(runCtx)

	if !s.skipWatchdog {
		s.health.StartWatchdog(runCtx, 15*time.Second)
	}

	// Start metrics remote-write push loop when configured.
	if s.pusher != nil {
		flushInt := s.cfg.MetricsPush.FlushInterval.Duration
		if flushInt <= 0 {
			flushInt = 15 * time.Second
		}
		go func() {
			// Initial CP push ~2s after READY=1 per design.md §Metrics delivery.
			select {
			case <-runCtx.Done():
				return
			case <-time.After(2 * time.Second):
				s.syncStatusMetrics()
				_ = s.pusher.PushOnce(runCtx)
			}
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

	// Start audit and event log forwarders (retrying every 30s on startup failure).
	s.tryStartForwarders(runCtx)

	_ = platform.NotifySystemd("READY=1")
	return nil
}

func isLeaderOnlyTCPListener(lc config.APIListenerConfig) bool {
	if lc.Network != "tcp" {
		return false
	}
	hasCPOrPSK := slices.Contains(lc.AllowedServices, "routesight.v1.ControlPlane") ||
		slices.Contains(lc.AllowedServices, "routesight.v1.PSKService")
	hasHostAdminOrCluster := slices.Contains(lc.AllowedServices, "routesight.v1.HostAdmin") ||
		slices.Contains(lc.AllowedServices, "routesight.v1.ClusterService")
	return hasCPOrPSK && !hasHostAdminOrCluster
}

func (s *Server) serverCertExpired() bool {
	if s.certReload == nil {
		return false
	}
	leaf := s.certReload.Leaf()
	if leaf == nil {
		return false
	}
	return time.Now().After(leaf.NotAfter)
}

func (s *Server) evaluateTCPServing() {
	wantServing := s.cluster != nil && s.cluster.IsLeader() && !s.health.InSafeMode() && !s.serverCertExpired()
	if !wantServing {
		s.stopLeaderTCPListeners()
		s.health.SetServing(false)
		return
	}

	s.mu.Lock()
	configs := append([]config.APIListenerConfig(nil), s.leaderTCPConfig...)
	bound := make(map[string]bool, len(s.listeners))
	for _, h := range s.listeners {
		if h.leaderOnly {
			bound[h.name] = true
		}
	}
	s.mu.Unlock()

	for _, lc := range configs {
		if bound[lc.Name] {
			continue
		}
		if err := s.startListener(lc, true); err != nil {
			s.logger.Error("failed to bind leader-only TCP listener", "listener", lc.Name, "err", err)
			s.health.SetServing(false)
			return
		}
	}
	s.health.SetServing(true)
}

func (s *Server) stopLeaderTCPListeners() {
	s.mu.Lock()
	var toStop, keep []listenerHandle
	for _, h := range s.listeners {
		if h.leaderOnly {
			toStop = append(toStop, h)
		} else {
			keep = append(keep, h)
		}
	}
	s.listeners = keep
	s.mu.Unlock()

	for _, h := range toStop {
		done := make(chan struct{})
		go func(gs *grpc.Server) {
			gs.GracefulStop()
			close(done)
		}(h.grpcSrv)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			h.grpcSrv.Stop()
		}
		_ = h.listener.Close()
	}
}

func (s *Server) onBecomeLeader() {
	s.leaderOpMu.Lock()
	defer s.leaderOpMu.Unlock()

	if s.cluster == nil || !s.cluster.IsLeader() {
		return
	}
	if err := s.cluster.Barrier(10 * time.Second); err != nil {
		s.logger.Warn("leader barrier failed", "err", err)
		return
	}
	if !s.cluster.IsLeader() {
		return
	}

	// 1. Synthesize any unpruned AuditIntentRecords missing from local audit log.
	s.synthesizePendingAuditIntents()

	// 2. If offline recovery left a local recovery record, audit & commit recovery flags.
	if rec, err := s.store.ReadLocalRecoveryRecord(); err == nil && rec != nil {
		s.handleOfflineRecoveryRecord(rec)
	}

	// 3. If local host_policy_path was loaded and store has no replicated host policy yet,
	// replicate it automatically (design.md §CP start step 4).
	if rawHP, _, err := s.store.GetHostPolicy(); err == nil && len(rawHP) == 0 {
		if localRaw, _, _ := s.hpMgr.Snapshot(); len(localRaw) > 0 && !s.health.HasSafeModeReason("hwm_violation") {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			res, aerr := s.cluster.Apply(ctx, cluster.Command{
				Type:           cluster.CmdApplyHostPolicy,
				HostPolicyYAML: localRaw,
			})
			cancel()
			if aerr == nil && res.Err == nil {
				s.health.ClearSafeMode("host_policy_required")
			}
		}
	}

	// 4. Refresh safe-mode flags from replicated store & open leader TCP listeners if healthy.
	s.syncSafeModeFromStore()
	s.evaluateTCPServing()
	s.syncStatusMetrics()
	s.broadcastStateChange()

	if s.clockSkewFunc != nil {
		if handed, err := s.cluster.CheckClockSkewAndHandover(s.clockSkewFunc()); err == nil && handed {
			s.cpLeadershipTransfersTotal.WithLabelValues("clock_skew").Inc()
			s.logger.Warn("clock skew exceeded 5s ceiling; handed leadership to healthy voter")
		}
	}
}

func (s *Server) synthesizePendingAuditIntents() {
	if s.store == nil || s.auditLog == nil {
		return
	}
	intents, err := s.store.ListAuditIntents()
	if err != nil || len(intents) == 0 {
		return
	}
	auditDir := s.cfg.AuditLog.Dir
	if auditDir == "" {
		auditDir = filepath.Join(s.cfg.StateDir, "audit")
	}
	var toPrune []uint64
	for _, in := range intents {
		present := audit.HasMutationSeq(auditDir, in.MutationSeq)
		if !present {
			attrs := make(map[string]any, len(in.Attrs)+2)
			for k, v := range in.Attrs {
				attrs[k] = v
			}
			attrs["synthesized"] = true
			attrs["original_leader"] = in.LeaderNode
			_ = s.auditLog.LogMutation(context.Background(), audit.Record{
				RPC:              in.RPC,
				Action:           in.Action,
				PrincipalType:    in.PrincipalType,
				Subject:          in.Subject,
				Principal:        in.Subject,
				Role:             in.Role,
				CertSAN:          in.CertSAN,
				CertFingerprint:  in.CertFingerprint,
				SourceIP:         in.SourceIP,
				Allowed:          true,
				Outcome:          "SYNTHESIZED",
				MutationSeq:      in.MutationSeq,
				RequestHash:      in.RequestHash,
				AuditRequestHash: in.RequestHash,
				GenerationBefore: in.GenerationBefore,
				GenerationAfter:  in.GenerationAfter,
				Diff:             in.Diff,
				Attrs:            attrs,
				Msg:              in.Action,
			})
		}
		toPrune = append(toPrune, in.MutationSeq)
	}
	if len(toPrune) > 0 {
		s.queuePruneIntentSeqs(toPrune...)
	}
}

func (s *Server) handleOfflineRecoveryRecord(rec *store.OfflineRecoveryRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t := true
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:               cluster.CmdSetRecoveryFlags,
		HostPolicyRequired: &t,
		RecoveryHold:       &t,
	})
	if err != nil || res.Err != nil {
		return
	}
	_ = s.auditLog.LogMutation(ctx, audit.Record{
		RPC:         "/routesight.v1.HostAdmin/RecoverCluster",
		Action:      "cp:cluster:recovered",
		Principal:   "local_offline_recovery",
		Role:        string(auth.RoleHostAdmin),
		AuthType:    "local_uid",
		Allowed:     true,
		Outcome:     "OK",
		MutationSeq: res.MutationSeq,
		Attrs: map[string]any{
			"reason":    rec.Reason,
			"local_uid": rec.LocalUID,
			"voters":    rec.Voters,
			"timestamp": rec.Timestamp,
		},
		Msg: "cp:cluster:recovered",
	})
	_ = s.store.ClearLocalRecoveryRecord()
}

func (s *Server) syncSafeModeFromStore() {
	if s.store == nil {
		return
	}
	meta, err := s.store.Meta()
	if err != nil {
		return
	}
	if meta.HostPolicyRequired {
		s.health.SetSafeMode("host_policy_required", "replicated host_policy_required flag is set")
	} else if s.hpMgr != nil && s.hpMgr.HostPolicy() != nil {
		s.health.ClearSafeMode("host_policy_required")
	}
	if meta.RecoveryHold {
		s.health.SetSafeMode("recovery_hold", "replicated recovery_hold flag is active")
	} else if pending, _ := s.store.GetLocalFlag(store.LocalKeyRecoveryPending); !pending {
		s.health.ClearSafeMode("recovery_hold")
	}
}

func (s *Server) handleLeaderTimeSample(leaderTimeNS int64) {
	if leaderTimeNS <= 0 {
		return
	}
	skew := time.Since(time.Unix(0, leaderTimeNS))
	s.lastSkewSec.Store(skew.Milliseconds())
	s.nodeClockSkewSecondsGauge.Set(skew.Seconds())
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}
	if absSkew > 60*time.Second {
		if s.skewConsecCount.Add(1) >= 3 {
			s.logger.Warn("persistent clock skew >60s against Raft leader", "skew", skew)
		}
	} else {
		s.skewConsecCount.Store(0)
	}
	if absSkew > 5*time.Second && s.cluster != nil && s.cluster.IsLeader() {
		nowNS := time.Now().UnixNano()
		last := s.lastHandoverNS.Load()
		if nowNS-last > int64(10*time.Minute) && s.lastHandoverNS.CompareAndSwap(last, nowNS) {
			go func() {
				if handed, err := s.cluster.CheckClockSkewAndHandover(absSkew); err == nil && handed {
					s.cpLeadershipTransfersTotal.WithLabelValues("clock_skew").Inc()
				}
			}()
		}
	}
}

func (s *Server) backgroundLoop(runCtx context.Context) {
	statusTick := time.NewTicker(2 * time.Second)
	hwmRetryTick := time.NewTicker(5 * time.Second)
	periodic30s := time.NewTicker(30 * time.Second)
	liveStateTick := time.NewTicker(5 * time.Minute)
	defer statusTick.Stop()
	defer hwmRetryTick.Stop()
	defer periodic30s.Stop()
	defer liveStateTick.Stop()

	for {
		select {
		case <-runCtx.Done():
			return
		case <-statusTick.C:
			s.syncStatusMetrics()
			if s.cluster != nil && s.cluster.IsLeader() && s.serverCertExpired() {
				s.logger.Error("CP server certificate expired; stepping down and closing TCP listeners")
				s.stopLeaderTCPListeners()
				s.health.SetServing(false)
				_, _ = s.checkLeaderFitness(time.Now())
			}
		case <-hwmRetryTick.C:
			if s.hwmWriteFailed.Load() && s.store != nil {
				if _, err := s.store.CheckAndUpdateHWM(); err == nil {
					s.hwmWriteFailed.Store(false)
					s.auditLog.SetSinkFailed(false)
					s.auditMutationsBlockedGauge.WithLabelValues("sink_failure").Set(0)
					s.logger.Info("HWM write recovered; mutations unblocked")
				}
			}
			_, _ = s.checkLeaderFitness(time.Now())
			if s.clockSkewFunc != nil && s.cluster != nil && s.cluster.IsLeader() {
				skew := s.clockSkewFunc()
				s.lastSkewSec.Store(skew.Milliseconds())
				s.nodeClockSkewSecondsGauge.Set(skew.Seconds())
				if handed, err := s.cluster.CheckClockSkewAndHandover(skew); err == nil && handed {
					s.cpLeadershipTransfersTotal.WithLabelValues("clock_skew").Inc()
					s.logger.Warn("periodic clock-skew check exceeded 5s; handed leadership away")
				}
			}
		case <-periodic30s.C:
			s.flushPendingPruneIntents(runCtx)
			s.refreshAllowlistDNS(runCtx)
			s.tryStartForwarders(runCtx)
			if s.auditLog != nil {
				s.auditLog.TryPruneShipped()
			}
		case <-liveStateTick.C:
			if s.cluster != nil && s.cluster.IsLeader() && !s.health.InSafeMode() {
				prune := s.takePendingPruneSeqs()
				ctx, cancel := context.WithTimeout(runCtx, 5*time.Second)
				_, _ = s.cluster.Apply(ctx, cluster.Command{
					Type:            cluster.CmdLiveState,
					PruneIntentSeqs: prune,
				})
				cancel()
			}
		}
	}
}

func (s *Server) tryStartForwarders(runCtx context.Context) {
	if s.cfg.AuditLog.ForwardEndpoint != "" && s.auditFwd == nil {
		allowInsec := s.cfg.AuditLog.AllowInsecure != nil && bool(*s.cfg.AuditLog.AllowInsecure)
		httpCli, rel, err := s.buildOutboundHTTPClient(
			s.cfg.AuditLog.ForwardEndpoint,
			allowInsec,
			s.cfg.AuditLog.TrustBundlePath,
			s.cfg.AuditLog.CertPath,
			s.cfg.AuditLog.KeyPath,
			s.cfg.AuditLog.ExpectedClientCertSAN,
			15*time.Second,
			"audit_forwarder",
		)
		if err != nil {
			s.logger.Error("cp audit forwarder TLS config load failed; will retry on 30s poll", "err", err)
			s.auditFwdFailuresTotal.WithLabelValues("config_load").Inc()
		} else {
			if rel.trust != nil {
				rel.trust.StartPoll(runCtx)
			}
			if rel.cert != nil {
				rel.cert.StartPoll(runCtx)
			}
			fwd, ferr := audit.StartForwarder(runCtx, eventlog.ForwarderConfig{
				LogPath:               s.auditLog.ActivePath(),
				Endpoint:              s.cfg.AuditLog.ForwardEndpoint,
				StreamFields:          "service,node",
				AllowInsecureLoopback: allowInsec,
				AuthHeader:            platform.BearerAuthHeaderFunc(s.cfg.AuditLog.AuthorizationFile),
				Client:                httpCli,
				Logger:                s.logger,
			})
			if ferr != nil {
				s.logger.Error("cp audit forwarder start failed; will retry", "err", ferr)
				s.auditFwdFailuresTotal.WithLabelValues("other").Inc()
			} else {
				s.auditFwd = fwd
			}
		}
	}

	if s.cfg.EventLog.Path != "" && s.cfg.EventLog.ForwardEndpoint != "" && s.eventFwd == nil {
		allowInsec := s.cfg.EventLog.AllowInsecure != nil && bool(*s.cfg.EventLog.AllowInsecure)
		httpCli, rel, err := s.buildOutboundHTTPClient(
			s.cfg.EventLog.ForwardEndpoint,
			allowInsec,
			s.cfg.EventLog.TrustBundlePath,
			s.cfg.EventLog.CertPath,
			s.cfg.EventLog.KeyPath,
			"",
			15*time.Second,
			"event_forwarder",
		)
		if err != nil {
			s.logger.Error("cp eventlog forwarder TLS config load failed; will retry on 30s poll", "err", err)
			s.eventFwdFailuresTotal.WithLabelValues("config_load").Inc()
		} else {
			if rel.trust != nil {
				rel.trust.StartPoll(runCtx)
			}
			if rel.cert != nil {
				rel.cert.StartPoll(runCtx)
			}
			authPath := s.cfg.EventLog.AuthorizationFile
			if authPath == "" {
				authPath = s.cfg.EventLog.BearerTokenPath
			}
			fwd, ferr := eventlog.StartForwarder(runCtx, eventlog.ForwarderConfig{
				LogPath:               s.cfg.EventLog.Path,
				Endpoint:              s.cfg.EventLog.ForwardEndpoint,
				StreamFields:          "service,agent,node",
				AllowInsecureLoopback: allowInsec,
				AuthHeader:            platform.BearerAuthHeaderFunc(authPath),
				Client:                httpCli,
				Logger:                s.logger,
			})
			if ferr != nil {
				s.logger.Error("cp eventlog forwarder start failed; will retry", "err", ferr)
				s.eventFwdFailuresTotal.WithLabelValues("other").Inc()
			} else {
				s.eventFwd = fwd
			}
		}
	}
}

func (s *Server) isAuditFileShipped(path string) bool {
	if s.cfg.AuditLog.ForwardEndpoint == "" {
		return true
	}
	// Check whether the forwarder cursor file exists and has moved past this file's mtime/inode.
	cursorPath := s.auditLog.ActivePath() + ".cursor"
	cst, err := os.Stat(cursorPath)
	if err != nil {
		return false
	}
	fst, err := os.Stat(path)
	if err != nil {
		return true
	}
	return cst.ModTime().After(fst.ModTime())
}

func (s *Server) queuePruneIntentSeqs(seqs ...uint64) {
	if len(seqs) == 0 {
		return
	}
	s.pruneMu.Lock()
	s.pendingPruneSeqs = append(s.pendingPruneSeqs, seqs...)
	s.pruneMu.Unlock()
}

func (s *Server) takePendingPruneSeqs() []uint64 {
	s.pruneMu.Lock()
	defer s.pruneMu.Unlock()
	if len(s.pendingPruneSeqs) == 0 {
		return nil
	}
	out := s.pendingPruneSeqs
	s.pendingPruneSeqs = nil
	return out
}

func (s *Server) flushPendingPruneIntents(ctx context.Context) {
	if s.cluster == nil || !s.cluster.IsLeader() || s.health.InSafeMode() {
		return
	}
	seqs := s.takePendingPruneSeqs()
	if len(seqs) == 0 {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := s.cluster.Apply(pctx, cluster.Command{
		Type:            cluster.CmdPruneAuditIntents,
		PruneIntentSeqs: seqs,
	}); err != nil {
		s.queuePruneIntentSeqs(seqs...)
	}
}

// refreshAllowlistDNS warms hostname entries in per-agent agent_allowlist on
// both leader and followers so auth checks never stall on cold DNS.
func (s *Server) refreshAllowlistDNS(ctx context.Context) {
	if s.store == nil || s.allowlistDNS == nil {
		return
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil || len(iYAML) == 0 {
		return
	}
	inv, err := config.ParseInventory(iYAML)
	if err != nil || inv == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, entry := range inv.Agents {
		for _, item := range entry.AgentAllowlist {
			if _, perr := netip.ParseAddr(item); perr == nil {
				continue
			}
			if _, perr := netip.ParsePrefix(item); perr == nil {
				continue
			}
			_ = s.lookupAllowlistHost(rctx, item)
		}
	}
}

func (s *Server) lookupAllowlistHost(ctx context.Context, host string) []netip.Addr {
	var out []netip.Addr
	if v4, err := s.allowlistDNS.Resolve(ctx, host, false); err == nil {
		out = append(out, v4...)
	}
	if v6, err := s.allowlistDNS.Resolve(ctx, host, true); err == nil {
		out = append(out, v6...)
	}
	return out
}

func egressBoundsFromHostPolicy(hp *config.HostPolicy) config.EgressBounds {
	if hp == nil {
		return config.EgressBounds{}
	}
	return config.EgressBounds{
		Relaxable: hp.EgressRelaxable,
		Ceiling:   hp.EgressCeiling,
	}
}

func (s *Server) checkAgentAllowlist(ctx context.Context, agentID string, remoteIP netip.Addr) (bool, []string) {
	if !remoteIP.IsValid() || s.store == nil {
		return true, nil
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil || len(iYAML) == 0 {
		return true, nil
	}
	inv, err := config.ParseInventory(iYAML)
	if err != nil || inv == nil {
		return true, nil
	}
	entry, ok := inv.Agents[agentID]
	if !ok || len(entry.AgentAllowlist) == 0 {
		return true, nil
	}
	remoteIP = remoteIP.Unmap()
	var unresolved []string
	for _, item := range entry.AgentAllowlist {
		if ip, err := netip.ParseAddr(item); err == nil {
			if ip.Unmap() == remoteIP {
				return true, nil
			}
			continue
		}
		if pfx, err := netip.ParsePrefix(item); err == nil {
			if pfx.Contains(remoteIP) {
				return true, nil
			}
			continue
		}
		// Hostname lookup via warm cache.
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs := s.lookupAllowlistHost(rctx, item)
		cancel()
		if len(addrs) == 0 {
			unresolved = append(unresolved, item)
			continue
		}
		for _, a := range addrs {
			if a.Unmap() == remoteIP {
				return true, nil
			}
		}
	}
	if s.emitter != nil {
		s.emitter.Emit(ctx, events.Type("agent_allowlist_denied"), map[string]any{
			"agent":              agentID,
			"source_ip":          remoteIP.String(),
			"unresolved_entries": unresolved,
		})
	}
	s.cpAgentFetchFailuresTotal.WithLabelValues(agentID, "allowlist_miss").Inc()
	return false, unresolved
}

func (s *Server) isAgentRegistered(agentID string) bool {
	if s.store == nil || agentID == "" {
		return false
	}
	_, ok, err := s.store.LookupAgentReg(agentID)
	if err != nil || !ok {
		return false
	}
	_, _, iYAML, _, err := s.store.GetConfigs()
	if err == nil && len(iYAML) > 0 {
		if inv, ierr := config.ParseInventory(iYAML); ierr == nil {
			_, active := inv.Agents[agentID]
			return active
		}
	}
	return true
}

func (s *Server) syncStatusMetrics() {
	s.cpApplyOldestAgeGauge.Set(s.applyQ.OldestAgeSeconds())
	if s.health.Serving() {
		s.cpHealthServingGauge.Set(1)
	} else {
		s.cpHealthServingGauge.Set(0)
	}

	if s.cluster != nil {
		sv := s.cluster.Status()
		if s.cluster.IsLeader() {
			s.cpRaftLeaderGauge.Set(1)
			s.raftLastContactSecondsGauge.Set(0)
		} else {
			s.cpRaftLeaderGauge.Set(0)
			if lc := s.cluster.LastContact(); !lc.IsZero() {
				s.raftLastContactSecondsGauge.Set(time.Since(lc).Seconds())
			}
		}
		var voters int
		for _, m := range sv.Members {
			if m.Suffrage == "voter" {
				voters++
			}
		}
		s.raftVotersGauge.Set(float64(voters))
		if s.cluster.IsLeader() {
			s.raftVotersHealthyGauge.Set(float64(voters))
		}
		s.raftTermGauge.Set(float64(sv.Term))
		epoch := sv.ClusterEpoch
		if epoch == "" {
			epoch = "unbootstrapped"
		}
		s.raftAppliedIndexGauge.WithLabelValues(epoch).Set(float64(sv.AppliedIndex))
		s.clusterFeatureLevelGauge.Set(float64(sv.FeatureLevel))
	} else {
		s.cpRaftLeaderGauge.Set(0)
	}

	if s.certReload != nil && s.certReload.Leaf() != nil {
		s.tlsCertNotAfter.WithLabelValues("cp_server").Set(float64(s.certReload.Leaf().NotAfter.Unix()))
		s.tlsCertNotBefore.WithLabelValues("cp_server").Set(float64(s.certReload.Leaf().NotBefore.Unix()))
	}
	if s.hpMgr != nil {
		s.cpCRLsStaleGauge.Set(float64(s.hpMgr.StaleCRLCount(time.Now())))
		s.cpHostPolicyGenGauge.Set(float64(s.hpMgr.Generation()))
	}

	if s.store != nil {
		if meta, merr := s.store.Meta(); merr == nil {
			s.cpConfigGenGauge.Set(float64(meta.MeshGen + meta.InventoryGen))
		}
		if activePSKs, _, _, err := s.store.ActivePSKsSnapshot(); err == nil {
			s.pskActiveKeysGauge.Set(float64(len(activePSKs)))
		}
		if regs, err := s.store.ListAgentRegistrations(); err == nil {
			activeAgents := make(map[string]config.AgentEntry, len(regs))
			vm, _, merr := s.loadValidatedMesh()
			if merr == nil && vm != nil && vm.Inventory != nil {
				for aid, entry := range vm.Inventory.Agents {
					if entry.Disabled != nil && bool(*entry.Disabled) {
						continue
					}
					activeAgents[aid] = entry
				}
				s.cpUnreachablePairCountGauge.WithLabelValues("dangling_reference").Set(float64(len(vm.DanglingReferences)))
			} else {
				for _, r := range regs {
					activeAgents[r.AgentID] = config.AgentEntry{}
				}
			}
			s.agentsRegisteredGauge.Set(float64(len(activeAgents)))
			if s.cluster != nil && s.cluster.IsLeader() {
				s.rtMu.RLock()
				now := time.Now().Unix()
				var notCur int
				for aid, entry := range activeAgents {
					s.agentInfoGaugeVec.WithLabelValues(aid, entry.Labels["site"], entry.Labels["role"]).Set(1)
					rt, ok := s.agentRuntime[aid]
					cur := ok && s.agentCurrent[aid] && rt.LastSeenVersionToken != "" && (now-rt.LastSeenUnix) <= 120
					if cur {
						s.agentConfigCurrentGaugeVec.WithLabelValues(aid).Set(1)
					} else {
						s.agentConfigCurrentGaugeVec.WithLabelValues(aid).Set(0)
						notCur++
					}
					if s.agentConnected[aid] > 0 {
						s.agentConfigConnectedGaugeVec.WithLabelValues(aid).Set(1)
					} else {
						s.agentConfigConnectedGaugeVec.WithLabelValues(aid).Set(0)
					}
					s.agentConfigLoadErrorsGaugeVec.WithLabelValues(aid).Set(float64(s.agentLoadErrors[aid]))
				}
				s.rtMu.RUnlock()
				s.agentsNotCurrentGauge.Set(float64(notCur))
			} else {
				s.agentsNotCurrentGauge.Set(0)
			}
		}
	}

	reasons := s.health.SafeModeReasons()
	for _, r := range []string{"host_policy_required", "recovery_hold", "hwm_violation", "host_policy_invalid", "mesh_config_invalid", "no_trust_anchors"} {
		if _, active := reasons[r]; active {
			s.cpSafeModeGauge.WithLabelValues(r).Set(1)
		} else {
			s.cpSafeModeGauge.WithLabelValues(r).Set(0)
		}
	}
}

func (s *Server) startListener(lc config.APIListenerConfig, leaderOnly bool) error {
	isRemoteHostAdmin := lc.Network == "tcp" && slices.Contains(lc.AllowedServices, "routesight.v1.HostAdmin")
	if isRemoteHostAdmin {
		s.logger.Warn("HostAdmin service is exposed on a TCP listener; ensure strict mTLS and firewalling",
			"listener", lc.Name, "address", lc.Address)
		s.cpRemoteHostAdminGauge.Set(1)
	}

	var ln net.Listener
	var creds credentials.TransportCredentials
	var extraTrust *tlsutil.ReloadingTrustBundle
	var hostAdminMatcher *auth.Matcher
	var err error

	switch lc.Network {
	case "unix":
		_ = os.Remove(lc.Address)
		if err := os.MkdirAll(filepath.Dir(lc.Address), 0o700); err != nil {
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
		creds = auth.NewUnixPeerCredsWithAudit(func(uid *uint32, reason string) {
			s.authzDeniedTotal.WithLabelValues(reason).Inc()
			ident := "uid:unknown"
			if uid != nil {
				ident = fmt.Sprintf("uid:%d", *uid)
			}
			_ = s.auditLog.LogAccess(context.Background(), audit.Record{
				RPC:       "unix.handshake",
				Principal: ident,
				Role:      string(auth.RoleHostAdmin),
				AuthType:  "local_uid",
				Listener:  lc.Name,
				Allowed:   false,
				Outcome:   reason,
			})
		})

	case "tcp":
		if s.certReload == nil {
			return fmt.Errorf("listener %s (tcp) requires CP cert_path and key_path", lc.Name)
		}
		trustFn := func() *x509.CertPool {
			if s.trustReload == nil {
				return nil
			}
			return s.trustReload.Pool()
		}
		if lc.TrustBundlePath != "" {
			tb, terr := tlsutil.NewReloadingTrustBundle(lc.TrustBundlePath, s.logger, nil)
			if terr != nil {
				return fmt.Errorf("listener %s trust_bundle_path: %w", lc.Name, terr)
			}
			extraTrust = tb
			if s.runCtx != nil {
				tb.StartPoll(s.runCtx)
			}
			trustFn = tb.Pool
		} else if s.trustReload == nil {
			return fmt.Errorf("listener %s (tcp) requires trust_bundle_path", lc.Name)
		}
		if isRemoteHostAdmin {
			if lc.HostAdminPrincipal == "" {
				return fmt.Errorf("listener %s exposing HostAdmin over TCP requires host_admin_principal", lc.Name)
			}
			m, merr := auth.NewHostAdminMatcher(lc.HostAdminPrincipal)
			if merr != nil {
				return fmt.Errorf("listener %s host_admin_principal: %w", lc.Name, merr)
			}
			hostAdminMatcher = m
		}
		tlsCfg, err := tlsutil.Inbound(s.certReload, trustFn)
		if err != nil {
			return err
		}
		rawLn, err := net.Listen("tcp", lc.Address)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", lc.Address, err)
		}
		ln = newRateLimitedListener(rawLn, func(_ string) {
			s.cpGRPCConnRateLimitedTotal.Inc()
		})
		creds = auth.NewClosableTLSCreds(tlsCfg)

	default:
		return fmt.Errorf("listener %s: unsupported network %q", lc.Name, lc.Network)
	}

	ic := auth.NewInterceptor(auth.InterceptorConfig{
		ListenerName:        lc.Name,
		AuthMode:            lc.AuthMode,
		AllowedServices:     lc.AllowedServices,
		Policy:              s.hpMgr,
		HostAdminMatcher:    hostAdminMatcher,
		IsAgentRegistered:   s.isAgentRegistered,
		CheckAgentAllowlist: s.checkAgentAllowlist,
		OnDecision: func(ctx context.Context, method string, p auth.Principal, allowed bool, reason string) {
			if !allowed {
				s.authzDeniedTotal.WithLabelValues(reason).Inc()
				switch reason {
				case "UNAUTHENTICATED", "CERT_REVOKED_OR_UNTRUSTED", "PRINCIPAL_DENIED", "WRITER_CERT_LIFETIME_EXCEEDED":
					s.cpGRPCHandshakeFailuresTotal.WithLabelValues("unauthenticated").Inc()
				case "AGENT_NOT_REGISTERED":
					s.cpGRPCHandshakeFailuresTotal.WithLabelValues("unregistered").Inc()
				}
			}
			// Exempt FetchConfig and GetClusterStatus allows from audit fsync churn (C10).
			if allowed && (method == "/routesight.v1.ControlPlane/FetchConfig" || method == "/routesight.v1.HostAdmin/GetClusterStatus") {
				return
			}
			if !allowed || isReadOnlyMethod(method) {
				_ = s.auditLog.LogAccess(ctx, audit.Record{
					RPC:             method,
					Principal:       p.Identity,
					Subject:         p.Identity,
					Role:            string(p.Role),
					AuthType:        p.AuthType,
					CertSAN:         p.SAN,
					CertFingerprint: p.CertFingerprint,
					SourceIP:        p.SourceIP,
					Listener:        p.Listener,
					Allowed:         allowed,
					Outcome:         reason,
				})
			}
		},
	})

	grpcSrv := grpc.NewServer(
		grpc.Creds(creds),
		grpc.UnaryInterceptor(ic.Unary()),
		grpc.StreamInterceptor(ic.Stream()),
		grpc.UnknownServiceHandler(ic.UnknownServiceHandler()),
		grpc.ConnectionTimeout(15*time.Second),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    30 * time.Second,
			Timeout: 10 * time.Second,
		}),
		grpc.ReadBufferSize(4096),
		grpc.WriteBufferSize(8192),
		grpc.MaxRecvMsgSize(16*1024*1024),
	)

	for _, svc := range lc.AllowedServices {
		switch svc {
		case "routesight.v1.ControlPlane":
			v1.RegisterControlPlaneServer(grpcSrv, s)
		case "routesight.v1.PSKService":
			v1.RegisterPSKServiceServer(grpcSrv, s)
		case "routesight.v1.HostAdmin":
			v1.RegisterHostAdminServer(grpcSrv, s)
		case "routesight.v1.ClusterService":
			v1.RegisterClusterServiceServer(grpcSrv, clusterServiceAdapter{s: s})
		default:
			_ = ln.Close()
			return fmt.Errorf("listener %s: unknown service %q", lc.Name, svc)
		}
	}

	s.mu.Lock()
	s.listeners = append(s.listeners, listenerHandle{
		name:       lc.Name,
		network:    lc.Network,
		addr:       ln.Addr().String(),
		leaderOnly: leaderOnly,
		listener:   ln,
		grpcSrv:    grpcSrv,
		extraTrust: extraTrust,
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

// Stop gracefully shuts down in the strict spec ordering (C10, H7; design.md §CP stop):
// 1. Mark shutting_down + STOPPING=1
// 2. Wake held FetchConfig calls & stop gRPC listeners (up to 5s GracefulStop)
// 3. Transfer leadership if leader (up to 2s)
// 4. Flush & close audit log BEFORE audit forwarder CloseWithFlush
// 5. Close emitter & event writer BEFORE event forwarder CloseWithFlush
// 6. Final metrics push (shutdown sentinel + snapshot)
// 7. Shutdown Raft
// 8. Cancel watchdog/runCtx LAST, close store, write "clean" lifecycle marker.
func (s *Server) Stop() error {
	s.shuttingDownGauge.Set(1)
	s.health.SetShuttingDown()
	s.health.SetServing(false)
	_ = platform.NotifySystemd("STOPPING=1")

	// Signal shutdown and wake all long-pollers so GracefulStop never stalls.
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.broadcastStateChange()

	s.mu.Lock()
	cancel := s.cancel
	listeners := append([]listenerHandle(nil), s.listeners...)
	s.listeners = nil
	s.mu.Unlock()

	for _, h := range listeners {
		done := make(chan struct{})
		go func(gs *grpc.Server) {
			gs.GracefulStop()
			close(done)
		}(h.grpcSrv)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			h.grpcSrv.Stop()
		}
		_ = h.listener.Close()
		if h.network == "unix" {
			_ = os.Remove(h.addr)
		}
	}

	// Best-effort leadership handover to a healthy voter before shutting down Raft.
	if s.cluster != nil && s.cluster.IsLeader() {
		sv := s.cluster.Status()
		if len(sv.Members) > 1 {
			if err := s.cluster.TransferLeadership(""); err == nil {
				s.cpLeadershipTransfersTotal.WithLabelValues("shutdown").Inc()
				s.recordLeadershipTransferred("shutdown")
			}
		}
	}

	// Flush & close local audit log BEFORE flushing audit forwarder (C10).
	if s.auditLog != nil {
		_ = s.auditLog.Close()
	}
	if s.auditFwd != nil {
		_ = s.auditFwd.CloseWithFlush(2 * time.Second)
	}

	// Flush & close local event log BEFORE flushing event forwarder.
	if s.emitter != nil {
		s.emitter.Close()
	}
	if s.eventWriter != nil {
		_ = s.eventWriter.Close()
	}
	if s.eventFwd != nil {
		_ = s.eventFwd.CloseWithFlush(2 * time.Second)
	}

	if s.pusher != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		s.pusher.PushFinalShutdown(sctx)
		scancel()
	}

	if s.cluster != nil {
		_ = s.cluster.Shutdown()
	}

	// Cancel background workers & systemd watchdog LAST so watchdog stays alive during drain.
	if cancel != nil {
		cancel()
	}

	var closeErr error
	if s.store != nil {
		closeErr = s.store.Close()
	}
	_ = writeLifecycleMarker(s.cfg.StateDir, "clean")
	return closeErr
}

func (s *Server) recordLeadershipTransferred(reason string) {
	if s.auditLog == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.auditLog.LogMutation(ctx, audit.Record{
		RPC:       "/routesight.v1.HostAdmin/TransferLeadership",
		Action:    "cp:cluster:leadership_transferred",
		Principal: "cp_daemon",
		Role:      string(auth.RoleHostAdmin),
		AuthType:  "internal",
		Allowed:   true,
		Outcome:   "OK",
		Attrs: map[string]any{
			"node_id": s.cfg.NodeID,
			"reason":  reason,
		},
		Msg: "cp:cluster:leadership_transferred",
	})
}

const (
	fitnessApplyWedgedSeconds = 120.0
	fitnessTransferCooldown   = 10 * time.Minute
)

// checkLeaderFitness evaluates the periodic leader-fitness predicate
// (docs/security-spec.md §Startup and runtime invariants): transfers leadership
// to a healthy voter (subject to a 10-minute cooldown, never on a single-node
// cluster, never touching the watchdog or stopping the process) when the leader's
// server cert is expired, its oldest in-flight Apply is > 120 s (apply_wedged),
// its audit sink has failed (audit_sink_failed), or its audit retention budget
// is exhausted (audit_retention_blocked).
func (s *Server) checkLeaderFitness(now time.Time) (bool, string) {
	if s.cluster == nil || !s.cluster.IsLeader() {
		return false, ""
	}
	var reason string
	switch {
	case s.serverCertExpired():
		reason = "server_cert_expired"
	case s.applyQ != nil && s.applyQ.OldestAgeSeconds() > fitnessApplyWedgedSeconds:
		reason = "apply_wedged"
	case s.auditLog != nil && s.auditLog.SinkFailed():
		reason = "audit_sink_failed"
	case s.auditLog != nil && s.auditLog.RetentionBlocked():
		reason = "audit_retention_blocked"
	default:
		return false, ""
	}

	// Single-node installs never transfer leadership.
	sv := s.cluster.Status()
	if len(sv.Members) <= 1 {
		return false, reason
	}

	// Enforce 10-minute cooldown between fitness-driven transfers.
	nowNS := now.UnixNano()
	last := s.lastHandoverNS.Load()
	if last != 0 && nowNS-last < int64(fitnessTransferCooldown) {
		return false, reason
	}
	if err := s.cluster.TransferLeadership(""); err != nil {
		return false, reason
	}
	s.lastHandoverNS.Store(nowNS)
	s.cpLeadershipTransfersTotal.WithLabelValues(reason).Inc()
	s.recordLeadershipTransferred(reason)
	return true, reason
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

func (s *Server) invalidateMeshCache() {
	s.cacheMu.Lock()
	s.cachedMesh = nil
	s.cacheMu.Unlock()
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
	enc.PSKName = "default"
	enc.Reason = "bootstrap initial PSK"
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
	var hpGen uint64
	var hp *config.HostPolicy
	if s.hpMgr != nil {
		hpGen = s.hpMgr.Generation()
		hp = s.hpMgr.HostPolicy()
	}
	s.cacheMu.RLock()
	if s.cachedMesh != nil && s.cacheMGen == meta.MeshGen && s.cacheIGen == meta.InventoryGen && s.cacheHPGen == hpGen {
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
	vm, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, true)
	if err != nil {
		return nil, meta, err
	}

	s.cacheMu.Lock()
	s.cacheMGen = meta.MeshGen
	s.cacheIGen = meta.InventoryGen
	s.cacheHPGen = hpGen
	s.cachedMesh = vm
	s.cacheMu.Unlock()
	return vm, meta, nil
}

func (s *Server) recordAgentPoll(agentID, versionToken string, confirmedCurrent bool, loadErrCount int, rejectedVersion string) {
	now := time.Now().Unix()
	s.rtMu.Lock()
	s.agentRuntime[agentID] = store.AgentRuntimeRecord{
		AgentID:              agentID,
		LastSeenVersionToken: versionToken,
		LastSeenUnix:         now,
	}
	s.agentCurrent[agentID] = confirmedCurrent
	s.agentLoadErrors[agentID] = loadErrCount
	if rejectedVersion != "" {
		if s.agentRejected[agentID] != rejectedVersion {
			s.agentRejected[agentID] = rejectedVersion
			s.agentConfigRejectedTotalVec.WithLabelValues(agentID).Inc()
		}
		s.agentConfigRejPendingGaugeVec.WithLabelValues(agentID).Set(1)
	} else {
		delete(s.agentRejected, agentID)
		s.agentConfigRejPendingGaugeVec.WithLabelValues(agentID).Set(0)
	}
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

// checkAuditGate refuses mutating RPCs when audit retention or sink failure is
// active, unless tighteningExempt is true (tightening HostPolicy / RevokeCert).
func (s *Server) checkAuditGate(tighteningExempt bool) (auditPending bool, err error) {
	if s.auditLog == nil {
		return false, nil
	}
	sinkFailed := s.auditLog.SinkFailed() || s.hwmWriteFailed.Load()
	retBlocked := s.auditLog.RetentionBlocked()
	if !sinkFailed && !retBlocked {
		return false, nil
	}
	if tighteningExempt {
		return true, nil
	}
	if sinkFailed {
		return false, auth.NewStatusError(codes.Unavailable, "AUDIT_SINK_FAILED",
			"audit sink or HWM write has failed; non-tightening mutations are blocked", nil)
	}
	return false, auth.NewStatusError(codes.Unavailable, "AUDIT_BUDGET_EXHAUSTED",
		"unshipped audit log backups reached retention ceiling; non-tightening mutations are blocked", nil)
}

func (s *Server) checkMutable(ctx context.Context) error {
	return s.checkMutableWithOptions(ctx, false)
}

func (s *Server) checkMutableWithOptions(ctx context.Context, tighteningExempt bool) error {
	if _, err := s.checkAuditGate(tighteningExempt); err != nil {
		return err
	}
	if s.health.InSafeMode() {
		reasons := s.health.SafeModeReasons()
		// Permit host_admin mutations during recovery_hold / host_policy_required (NEVER hwm_violation).
		blockedByHWM := reasons["hwm_violation"] != ""
		if p, ok := auth.PrincipalFromContext(ctx); !ok || p.Role != auth.RoleHostAdmin || blockedByHWM {
			return auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
				"control plane is in safe mode; mutations are blocked until recovery completes", reasons)
		}
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return auth.NewStatusError(codes.Unavailable, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}
	return nil
}

func (s *Server) buildAuditIntent(ctx context.Context, method, action string, req proto.Message, genBefore uint64, diff map[string]any) *store.AuditIntentRecord {
	hashHex, _ := canonical.RequestHashHex(req)
	p, _ := auth.PrincipalFromContext(ctx)
	var uidPtr *uint32
	var pidPtr *int32
	if p.AuthType == "local_uid" {
		u := p.PeerUID
		pid := p.PeerPID
		uidPtr = &u
		pidPtr = &pid
	}
	return &store.AuditIntentRecord{
		Time:             time.Now().UTC().Format(time.RFC3339Nano),
		RPC:              method,
		Action:           action,
		PrincipalType:    p.AuthType,
		Subject:          p.Identity,
		Role:             string(p.Role),
		CertSAN:          p.SAN,
		CertFingerprint:  p.CertFingerprint,
		SourceIP:         p.SourceIP,
		LocalUID:         uidPtr,
		LocalPID:         pidPtr,
		ViaNode:          p.ViaNode,
		RequestHash:      hashHex,
		GenerationBefore: genBefore,
		Diff:             canonical.RedactDiff(diff),
		LeaderNode:       s.cfg.NodeID,
	}
}

func (s *Server) recordMutationAudit(ctx context.Context, method string, req proto.Message, seq uint64, outcome string, diff map[string]any) (string, error) {
	return s.recordMutationAuditWithOptions(ctx, method, req, seq, 0, 0, outcome, diff, false)
}

func (s *Server) recordMutationAuditWithOptions(ctx context.Context, method string, req proto.Message, seq, genBefore, genAfter uint64, outcome string, diff map[string]any, tighteningExempt bool) (string, error) {
	hashHex, _ := canonical.RequestHashHex(req)
	p, _ := auth.PrincipalFromContext(ctx)
	if err := s.auditLog.LogMutation(ctx, audit.Record{
		RPC:              method,
		Action:           method,
		PrincipalType:    p.AuthType,
		Subject:          p.Identity,
		Principal:        p.Identity,
		Role:             string(p.Role),
		AuthType:         p.AuthType,
		CertSAN:          p.SAN,
		CertFingerprint:  p.CertFingerprint,
		SourceIP:         p.SourceIP,
		Listener:         p.Listener,
		Allowed:          true,
		Outcome:          outcome,
		MutationSeq:      seq,
		RequestHash:      hashHex,
		AuditRequestHash: hashHex,
		GenerationBefore: genBefore,
		GenerationAfter:  genAfter,
		Diff:             diff,
	}); err != nil {
		if tighteningExempt {
			s.logger.Warn("audit write failed during tightening host-policy exemption; proceeding with audit_pending=true", "err", err)
			return hashHex, nil
		}
		s.logger.Error("audit write failed; handing off leadership", "err", err)
		go func() {
			if err := s.cluster.HandoverOnAuditFailure(); err == nil {
				s.cpLeadershipTransfersTotal.WithLabelValues("audit_sink_failed").Inc()
			}
		}()
		return hashHex, auth.NewStatusError(codes.Internal, "AUDIT_WRITE_FAILED",
			fmt.Sprintf("durable audit log write failed: %v", err), nil)
	}
	if seq > 0 {
		s.queuePruneIntentSeqs(seq)
	}
	return hashHex, nil
}

func (s *Server) reverifyLongPollAuth(ctx context.Context, agentID string) error {
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil {
		return nil
	}
	var tlsState tls.ConnectionState
	switch info := pr.AuthInfo.(type) {
	case auth.ClosableTLSAuthInfo:
		tlsState = info.State
	case credentials.TLSInfo:
		tlsState = info.State
	default:
		return nil
	}
	if len(tlsState.VerifiedChains) == 0 {
		return nil
	}
	if err := s.hpMgr.CheckPeerCertsRevoked(tlsState.PeerCertificates); err != nil {
		return auth.NewStatusError(codes.Unauthenticated, "CERT_REVOKED",
			"client certificate chain revoked during long poll", nil)
	}
	now := time.Now()
	var validChain []*x509.Certificate
	for _, ch := range tlsState.VerifiedChains {
		if s.hpMgr.VerifyChainLive(ch, now) == nil {
			validChain = ch
			break
		}
	}
	if validChain == nil {
		return auth.NewStatusError(codes.Unauthenticated, "CERT_REVOKED",
			"client certificate revoked or expired during long poll", nil)
	}
	m := s.hpMgr.Matcher()
	if m == nil {
		return auth.NewStatusError(codes.Unauthenticated, "POLICY_UNAVAILABLE",
			"host policy matcher unavailable during long poll", nil)
	}
	role, id, _, err := m.ResolveCert(validChain[0])
	if err != nil {
		return auth.NewStatusError(codes.PermissionDenied, "POLICY_CHANGED",
			"client certificate is no longer authorized", nil)
	}
	if !auth.RoleAllows(role, auth.ActionAgentFetchConfig) {
		return auth.NewStatusError(codes.PermissionDenied, "POLICY_CHANGED",
			"client role no longer permits FetchConfig", nil)
	}
	if role == auth.RoleAgent && id != agentID {
		return auth.NewStatusError(codes.PermissionDenied, "POLICY_CHANGED",
			"client certificate is no longer authorized for this agent", nil)
	}
	if s.hpMgr.IsAgentQuarantined(agentID) {
		return auth.NewStatusError(codes.Unauthenticated, "CERT_REVOKED",
			"agent has been quarantined during long poll", nil)
	}
	if !s.isAgentRegistered(agentID) {
		return auth.NewStatusError(codes.NotFound, "AGENT_NOT_REGISTERED",
			"agent is no longer registered in inventory", nil)
	}
	return nil
}

func newCapacityStatusError(err error) error {
	st := status.New(codes.FailedPrecondition, err.Error())
	ei := &errdetails.ErrorInfo{
		Reason: "CAPACITY_EXCEEDED",
		Domain: auth.ErrorInfoDomain,
	}
	pf := &errdetails.PreconditionFailure{
		Violations: []*errdetails.PreconditionFailure_Violation{
			{
				Type:        "CAPACITY_EXCEEDED",
				Subject:     "mesh_limits",
				Description: err.Error(),
			},
		},
	}
	if withDet, derr := st.WithDetails(ei, pf); derr == nil {
		return withDet.Err()
	}
	return st.Err()
}

func mapValidationError(err error, invalidReason string) error {
	var capErr *config.CapacityError
	if errors.As(err, &capErr) {
		return newCapacityStatusError(err)
	}
	var preErr *config.PreconditionError
	if errors.As(err, &preErr) {
		return auth.NewStatusError(codes.FailedPrecondition, "PRECONDITION_FAILED", err.Error(), nil)
	}
	return auth.NewStatusError(codes.InvalidArgument, invalidReason, err.Error(), nil)
}

func isReadOnlyMethod(fullMethod string) bool {
	if act, ok := auth.RPCActionMap[fullMethod]; ok {
		return act.IsReadOnly()
	}
	return false
}

func readLifecycleMarker(stateDir string) string {
	raw, err := os.ReadFile(filepath.Join(stateDir, "lifecycle"))
	if err != nil {
		return "none"
	}
	switch strings.TrimSpace(string(raw)) {
	case "clean":
		return "clean"
	case "running", "loading":
		return "unclean"
	default:
		return "none"
	}
}

func writeLifecycleMarker(stateDir, val string) error {
	if stateDir == "" {
		return nil
	}
	return platform.WriteFileAtomic(filepath.Join(stateDir, "lifecycle"), []byte(val+"\n"), 0o600)
}

// GetVersion returns CP build version & feature level.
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
