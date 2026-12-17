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
	"github.com/jacobcase/routesight/go/internal/cp/registry"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/health"
	"github.com/jacobcase/routesight/go/internal/metrics"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"
)

const (
	VersionString    = "1.0.0"
	GitCommit        = "dev"
	APISchemaVersion = 1
	MaxFeatureLevel  = 1
)

// Options configures a Control Plane Server instance.
type Options struct {
	Config       *config.CPConfig
	MasterKey    *crypto.MasterKey
	Logger       *slog.Logger
	SkipWatchdog bool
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

	cfg       *config.CPConfig
	logger    *slog.Logger
	store     *store.Store
	hpMgr     *hostpolicy.Manager
	keyMgr    *keys.Manager
	cluster   *cluster.Node
	auditLog  *audit.Logger
	health    *health.State
	registry  *prometheus.Registry

	certReload  *tlsutil.ReloadingCert
	trustReload *tlsutil.ReloadingTrustBundle

	// Long-poll version change broadcaster and 64-worker release semaphore.
	notifyMu   sync.Mutex
	notifyCh   chan struct{}
	releaseSem chan struct{}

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

	s := &Server{
		cfg:         cfg,
		logger:      logger,
		store:       st,
		hpMgr:       hpMgr,
		keyMgr:      keys.NewManager(mk, st),
		auditLog:    auditLog,
		health:      hState,
		registry:    metrics.NewRegistry(),
		certReload:  certRel,
		trustReload: trustRel,
		notifyCh:    make(chan struct{}),
		releaseSem:  make(chan struct{}, 64),
	}

	// Optional cluster mTLS config.
	var clusterTLS *tls.Config
	if cfg.ClusterBind != "" {
		cCert := certRel
		cTrust := trustRel
		if cfg.ClusterCertPath != "" && cfg.ClusterKeyPath != "" {
			cCert, err = tlsutil.NewReloadingCert(cfg.ClusterCertPath, cfg.ClusterKeyPath, "", logger, nil)
			if err != nil {
				_ = auditLog.Close()
				_ = st.Close()
				return nil, err
			}
		}
		if cfg.ClusterTrustPath != "" {
			cTrust, err = tlsutil.NewReloadingTrustBundle(cfg.ClusterTrustPath, logger, nil)
			if err != nil {
				_ = auditLog.Close()
				_ = st.Close()
				return nil, err
			}
		}
		if cCert != nil && cTrust != nil {
			clusterTLS, err = tlsutil.Cluster(cCert, cTrust, hpMgr.IsAuthorizedClusterPeer)
			if err != nil {
				_ = auditLog.Close()
				_ = st.Close()
				return nil, err
			}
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
		Logger:           logger,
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
		// Default secure configuration: local Unix socket for HostAdmin only.
		apiListeners = []config.APIListenerConfig{
			{
				Name:            "host-admin-unix",
				Network:         "unix",
				Address:         filepath.Join(s.cfg.RuntimeDir, "host-admin.sock"),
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
	_ = platform.NotifySystemd("READY=1")
	return nil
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
	// Wake all long-pollers.
	s.broadcastStateChange()

	for _, h := range listeners {
		h.grpcSrv.GracefulStop()
		_ = h.listener.Close()
		if h.network == "unix" {
			_ = os.Remove(h.addr)
		}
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
	vm, err := config.ValidateMesh(mesh, inv)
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

func (s *Server) checkMutable(ctx context.Context) error {
	if s.health.InSafeMode() {
		return auth.NewStatusError(codes.FailedPrecondition, "SAFE_MODE",
			"control plane is in safe mode; mutations are blocked until recovery completes", s.health.SafeModeReasons())
	}
	if !s.cluster.IsLeader() {
		lid, laddr := s.cluster.LeaderAddress()
		return auth.NewStatusError(codes.FailedPrecondition, "NOT_LEADER",
			fmt.Sprintf("this node is not leader (leader=%s addr=%s)", lid, laddr),
			map[string]string{"leader_id": lid, "leader_address": laddr})
	}
	return nil
}

func (s *Server) recordMutationAudit(ctx context.Context, method string, req proto.Message, seq uint64, outcome string, diff map[string]any) string {
	hashHex, _ := canonical.RequestHashHex(req)
	p, _ := auth.PrincipalFromContext(ctx)
	_ = s.auditLog.LogMutation(ctx, audit.Record{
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
	})
	return hashHex
}

// =============================================================================
// ControlPlane RPCs
// =============================================================================

func (s *Server) FetchConfig(ctx context.Context, req *v1.FetchConfigRequest) (*v1.FetchConfigResponse, error) {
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

	// Ensure agent is registered (leader auto-registers on first poll if needed).
	if _, ok, err := registry.Lookup(s.store, agentID); err == nil && !ok && s.cluster.IsLeader() {
		_, _ = s.cluster.Apply(ctx, cluster.Command{Type: cluster.CmdEnsureAgent, AgentID: agentID})
	}

	renderOnce := func() (*v1.AgentBundle, error) {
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
		return bundle.Render(bundle.RenderInput{
			AgentID:   agentID,
			Validated: vm,
			Meta:      meta,
			RegMap:    regMap,
			KeyMgr:    s.keyMgr,
		})
	}

	b, err := renderOnce()
	if err != nil {
		return nil, err
	}
	_ = registry.RecordPoll(s.store, agentID, req.GetKnownVersionToken())

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() && req.GetWaitSeconds() > 0 {
		waitDur := time.Duration(req.GetWaitSeconds()) * time.Second
		if waitDur > 60*time.Second {
			waitDur = 60 * time.Second
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()

		for {
			ch := s.waitChannel()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return &v1.FetchConfigResponse{Unchanged: true, VersionToken: b.GetVersionToken()}, nil
			case <-ch:
				// Throttle bundle re-render releases via 64-worker semaphore.
				select {
				case s.releaseSem <- struct{}{}:
					nb, rerr := renderOnce()
					<-s.releaseSem
					if rerr != nil {
						return nil, rerr
					}
					if nb.GetVersionToken() != req.GetKnownVersionToken() {
						_ = registry.RecordPoll(s.store, agentID, nb.GetVersionToken())
						return &v1.FetchConfigResponse{
							Unchanged:    false,
							VersionToken: nb.GetVersionToken(),
							Bundle:       nb,
						}, nil
					}
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
	}

	if req.GetKnownVersionToken() != "" && req.GetKnownVersionToken() == b.GetVersionToken() {
		return &v1.FetchConfigResponse{Unchanged: true, VersionToken: b.GetVersionToken()}, nil
	}
	_ = registry.RecordPoll(s.store, agentID, b.GetVersionToken())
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
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_CONFIG", err.Error(), nil)
	}

	if req.GetDryRun() {
		meta, _ := s.store.Meta()
		hash := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(vm.AgentPlans),
		})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyMeshConfig", req, res.MutationSeq, "OK", map[string]any{
		"generation":     res.Generation,
		"probe_count":    len(mesh.Probes),
		"listener_count": len(mesh.Listeners),
		"test_set_count": len(mesh.TestSets),
	})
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
	_, _, iYAML, iGen, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if req.GetIfKnownGeneration() != 0 && req.GetIfKnownGeneration() == iGen {
		return &v1.GetInventoryResponse{Unchanged: true, Generation: iGen}, nil
	}
	return &v1.GetInventoryResponse{Generation: iGen, YamlBytes: iYAML}, nil
}

func (s *Server) DiffInventory(_ context.Context, req *v1.DiffInventoryRequest) (*v1.DiffInventoryResponse, error) {
	proposed, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	_, _, curYAML, curGen, err := s.store.GetConfigs()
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

func (s *Server) ApplyInventory(ctx context.Context, req *v1.ApplyInventoryRequest) (*v1.ApplyInventoryResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	inv, err := config.ParseInventory(req.GetYamlBytes())
	if err != nil {
		return nil, auth.NewStatusError(codes.InvalidArgument, "INVALID_INVENTORY", err.Error(), nil)
	}
	mYAML, _, _, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			if _, err := config.ValidateMesh(mesh, inv); err != nil {
				return nil, auth.NewStatusError(codes.InvalidArgument, "MESH_VALIDATION_FAILED", err.Error(), nil)
			}
		}
	}

	if req.GetDryRun() {
		meta, _ := s.store.Meta()
		hash := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, meta.MutationSeq, "DRY_RUN", map[string]any{
			"dry_run":     true,
			"agent_count": len(inv.Agents),
		})
		return &v1.ApplyInventoryResponse{
			Receipt:    &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: meta.InventoryGen},
			Changed:    true,
			AgentCount: uint32(len(inv.Agents)),
		}, nil
	}

	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:          cluster.CmdApplyInventory,
		InventoryYAML: req.GetYamlBytes(),
		ExpectedGen:   req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	hash := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/ApplyInventory", req, res.MutationSeq, "OK", map[string]any{
		"generation":  res.Generation,
		"agent_count": len(inv.Agents),
	})
	return &v1.ApplyInventoryResponse{
		Receipt:    &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Changed:    res.Changed,
		AgentCount: uint32(len(inv.Agents)),
	}, nil
}

func (s *Server) DeleteInventoryAgent(ctx context.Context, req *v1.DeleteInventoryAgentRequest) (*v1.DeleteInventoryAgentResponse, error) {
	if err := s.checkMutable(ctx); err != nil {
		return nil, err
	}
	mYAML, _, iYAML, _, err := s.store.GetConfigs()
	if err != nil {
		return nil, err
	}
	if len(iYAML) == 0 {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", "inventory is empty", nil)
	}
	inv, err := config.ParseInventory(iYAML)
	if err != nil {
		return nil, err
	}
	if _, ok := inv.Agents[req.GetAgentId()]; !ok {
		return nil, auth.NewStatusError(codes.NotFound, "AGENT_NOT_FOUND", fmt.Sprintf("agent %q not in inventory", req.GetAgentId()), nil)
	}
	delete(inv.Agents, req.GetAgentId())
	if len(mYAML) > 0 {
		if mesh, err := config.ParseMeshConfig(mYAML); err == nil {
			if _, err := config.ValidateMesh(mesh, inv); err != nil {
				return nil, auth.NewStatusError(codes.FailedPrecondition, "REFERENCED_BY_MESH", err.Error(), nil)
			}
		}
	}
	newYAML, err := yaml.Marshal(inv)
	if err != nil {
		return nil, err
	}
	res, err := s.cluster.Apply(ctx, cluster.Command{
		Type:          cluster.CmdDeleteAgent,
		AgentID:       req.GetAgentId(),
		InventoryYAML: newYAML,
		ExpectedGen:   req.ExpectedGeneration,
	})
	if err != nil {
		return nil, auth.NewStatusError(codes.Unavailable, "RAFT_APPLY_FAILED", err.Error(), nil)
	}
	if res.Err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "GENERATION_CONFLICT", res.Err.Error(), nil)
	}
	hash := s.recordMutationAudit(ctx, "/routesight.v1.ControlPlane/DeleteInventoryAgent", req, res.MutationSeq, "OK", map[string]any{
		"agent_id":   req.GetAgentId(),
		"generation": res.Generation,
	})
	return &v1.DeleteInventoryAgentResponse{
		Receipt: &v1.MutationReceipt{MutationSeq: res.MutationSeq, AuditRequestHash: hash, Generation: res.Generation},
		Deleted: true,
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
	rtMap, _ := s.store.GetAgentRuntimeMap()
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.PSKService/RotatePSK", req, res.MutationSeq, "OK", map[string]any{
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"generation":      res.Generation,
		"reason":          req.GetReason(),
	})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.PSKService/EmergencyRevokePSK", req, res.MutationSeq, "OK", map[string]any{
		"key_id":          enc.KeyID,
		"psk_fingerprint": enc.Fingerprint,
		"generation":      res.Generation,
		"reason":          req.GetReason(),
	})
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
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/ApplyHostPolicy", req, meta.MutationSeq, "OK", map[string]any{
		"serial":  serial,
		"dry_run": req.GetDryRun(),
	})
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
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RevokeCert", req, meta.MutationSeq, "OK", map[string]any{
		"cert_serial": req.GetCertSerialHex(),
		"reason":      req.GetReason(),
	})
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
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/ResetHWM", req, meta.MutationSeq, "OK", map[string]any{
		"generation": cur,
		"reason":     req.GetReason(),
	})
	return &v1.ResetHWMResponse{
		Receipt:           &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash, Generation: cur},
		ResetToGeneration: cur,
	}, nil
}

func (s *Server) CompleteRecovery(ctx context.Context, req *v1.CompleteRecoveryRequest) (*v1.CompleteRecoveryResponse, error) {
	_ = s.store.SetLocalFlag(store.LocalKeyRecoveryPending, false)
	s.health.ClearSafeMode("recovery_pending")
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/CompleteRecovery", req, meta.MutationSeq, "OK", map[string]any{
		"reason": req.GetReason(),
	})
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

func (s *Server) BootstrapCluster(ctx context.Context, req *v1.BootstrapClusterRequest) (*v1.BootstrapClusterResponse, error) {
	epoch, err := s.cluster.Bootstrap(ctx)
	if err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "BOOTSTRAP_FAILED", err.Error(), nil)
	}
	if err := s.ensureInitialPSK(ctx); err != nil {
		return nil, err
	}
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/BootstrapCluster", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": s.cfg.NodeID,
	})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RecoverCluster", req, meta.MutationSeq, "OK", map[string]any{
		"reason": req.GetReason(),
	})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/JoinVoter", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetNodeId(),
	})
	return &v1.JoinVoterResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) RemoveServer(ctx context.Context, req *v1.RemoveServerRequest) (*v1.RemoveServerResponse, error) {
	if err := s.cluster.RemoveServer(req.GetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "REMOVE_FAILED", err.Error(), nil)
	}
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/RemoveServer", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetNodeId(),
	})
	return &v1.RemoveServerResponse{Receipt: &v1.MutationReceipt{MutationSeq: meta.MutationSeq, AuditRequestHash: hash}}, nil
}

func (s *Server) TransferLeadership(ctx context.Context, req *v1.TransferLeadershipRequest) (*v1.TransferLeadershipResponse, error) {
	if err := s.cluster.TransferLeadership(req.GetTargetNodeId()); err != nil {
		return nil, auth.NewStatusError(codes.FailedPrecondition, "TRANSFER_FAILED", err.Error(), nil)
	}
	lid, _ := s.cluster.LeaderAddress()
	meta, _ := s.store.Meta()
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TransferLeadership", req, meta.MutationSeq, "OK", map[string]any{
		"node_id": req.GetTargetNodeId(),
	})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/UpgradeFeatureLevel", req, res.MutationSeq, "OK", map[string]any{
		"feature_level": req.GetTargetFeatureLevel(),
	})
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
	hash := s.recordMutationAudit(ctx, "/routesight.v1.HostAdmin/TakeSnapshot", req, meta.MutationSeq, "OK", nil)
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
