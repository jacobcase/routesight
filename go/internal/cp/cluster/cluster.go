package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
	bolt "go.etcd.io/bbolt"
	"gopkg.in/yaml.v3"
)

// CmdType enumerates typed, deterministic Raft FSM commands.
type CmdType string

const (
	CmdSetClusterEpoch     CmdType = "set_cluster_epoch"
	CmdApplyMesh           CmdType = "apply_mesh"
	CmdApplyInventory      CmdType = "apply_inventory"
	CmdDeleteInvSource     CmdType = "delete_inventory_source"
	CmdDeleteAgent         CmdType = "delete_agent"
	CmdRotatePSK           CmdType = "rotate_psk"
	CmdEmergencyRevokePSK  CmdType = "emergency_revoke_psk"
	CmdUpgradeFeature      CmdType = "upgrade_feature"
	CmdEnsureAgent         CmdType = "ensure_agent"
	CmdBumpAgentEpoch      CmdType = "bump_agent_epoch"
	CmdApplyHostPolicy     CmdType = "apply_host_policy"
	CmdRevokeEntry         CmdType = "revoke_entry"
	CmdSetRecoveryFlags    CmdType = "set_recovery_flags"
	CmdCompleteRecovery    CmdType = "complete_recovery"
	CmdPruneAuditIntents   CmdType = "prune_audit_intents"
	CmdLiveState           CmdType = "live_state"
	CmdRegisterPendingJoin CmdType = "register_pending_join"
	CmdPromoteMember       CmdType = "promote_member"
	CmdRemoveMember        CmdType = "remove_member"
)

// Command is replicated via Raft log and applied deterministically to state.db.
type Command struct {
	Type               CmdType                  `json:"type"`
	LeaderTimeNS       int64                    `json:"leader_time_ns,omitempty"`
	ClusterEpoch       string                   `json:"cluster_epoch,omitempty"`
	KeyCheck           *store.KeyCheckRecord    `json:"key_check,omitempty"`
	MeshYAML           []byte                   `json:"mesh_yaml,omitempty"`
	InventoryYAML      []byte                   `json:"inventory_yaml,omitempty"`
	HostPolicyYAML     []byte                   `json:"host_policy_yaml,omitempty"`
	Source             string                   `json:"source,omitempty"`
	SourceYAML         []byte                   `json:"source_yaml,omitempty"`
	AgentID            string                   `json:"agent_id,omitempty"`
	ExpectedGen        *uint64                  `json:"expected_gen,omitempty"`
	NewPSK             *store.EncryptedPSK      `json:"new_psk,omitempty"`
	OverlapWindowNS    int64                    `json:"overlap_window_ns,omitempty"`
	MaxDriftGraceNS    int64                    `json:"max_drift_grace_ns,omitempty"`
	RevokedKeyID       uint32                   `json:"revoked_key_id,omitempty"`
	FeatureLevel       uint32                   `json:"feature_level,omitempty"`
	RevokeEntry        string                   `json:"revoke_entry,omitempty"`
	RevokeReason       string                   `json:"revoke_reason,omitempty"`
	Unrevoke           []string                 `json:"unrevoke,omitempty"`
	HostPolicyRequired *bool                    `json:"host_policy_required,omitempty"`
	RecoveryHold       *bool                    `json:"recovery_hold,omitempty"`
	AuditIntent        *store.AuditIntentRecord `json:"audit_intent,omitempty"`
	PruneIntentSeqs    []uint64                 `json:"prune_intent_seqs,omitempty"`
	MemberPin          *store.ClusterMemberPin  `json:"member_pin,omitempty"`
	PendingJoin        *store.PendingJoinRecord `json:"pending_join,omitempty"`
	RemoveNodeID       string                   `json:"remove_node_id,omitempty"`
}

// ApplyResult is returned from FSM.Apply for every committed Raft log entry.
type ApplyResult struct {
	MutationSeq      uint64
	Generation       uint64
	GenerationBefore uint64
	Changed          bool
	AgentReg         store.AgentRegRecord
	PSK              store.EncryptedPSK
	Err              error
}

// StatusView summarizes cluster consensus state without exposing hashicorp/raft types.
type StatusView struct {
	NodeID        string
	RaftState     string
	LeaderID      string
	LeaderAddress string
	Term          uint64
	LastIndex     uint64
	AppliedIndex  uint64
	ClusterEpoch  string
	FeatureLevel  uint32
	Members       []MemberView
}

// MemberView describes one server in the Raft configuration.
type MemberView struct {
	NodeID   string
	Address  string
	Suffrage string
	IsLeader bool
}

// Config configures one embedded Raft Node.
type Config struct {
	NodeID              string
	StateDir            string
	ClusterBind         string
	ClusterAdvertise    string
	ClusterIdentity     string
	ClusterTLS          *tls.Config
	InmemTransport      raft.Transport // optional test-only override
	Store               *store.Store
	Health              *health.State
	OnStateChange       func()
	OnHostPolicyApplied func(rawYAML []byte, gen uint64)
	OnFollowerApplied   func(intent store.AuditIntentRecord)
	OnHWMWriteFailure   func(err error)
	OnLeaderTimeSample  func(leaderTimeNS int64)
	OnFatalCommand      func(err error) // optional test override; defaults to os.Exit(1)
	OnLeaderChange      func(isLeader bool)
	SnapshotThreshold   uint64 // optional test override; defaults to 2048
	TrailingLogs        uint64 // optional test override; defaults to 256
	Logger              *slog.Logger
}

// InmemHub connects multiple in-memory Raft transports for multi-node tests
// outside internal/cp/cluster without leaking github.com/hashicorp/raft imports.
type InmemHub struct {
	mu    sync.Mutex
	addrs map[string]raft.ServerAddress
	trans map[string]*raft.InmemTransport
}

// NewInmemHub creates a new in-memory Raft transport hub for testing.
func NewInmemHub() *InmemHub {
	return &InmemHub{
		addrs: make(map[string]raft.ServerAddress),
		trans: make(map[string]*raft.InmemTransport),
	}
}

// Attach creates an in-memory transport for nodeID, attaches it to cfg, and
// interconnects it with all previously attached nodes in the hub.
func (h *InmemHub) Attach(cfg *Config) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	addr, tr := raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))
	for id, other := range h.trans {
		tr.Connect(h.addrs[id], other)
		other.Connect(addr, tr)
	}
	h.addrs[cfg.NodeID] = addr
	h.trans[cfg.NodeID] = tr
	cfg.InmemTransport = tr
	return string(addr)
}

// Node wraps embedded hashicorp/raft, custom bbolt raft.db, external snapshots,
// and our deterministic state.db FSM.
type Node struct {
	cfg         Config
	raftCfg     *raft.Config
	raft        *raft.Raft
	raftStore   *BoltRaftStore
	snapStore   raft.SnapshotStore
	transport   raft.Transport
	fsm         *fsm
	watchCancel context.CancelFunc
	shutdownCh  chan struct{}

	mu     sync.RWMutex
	closed bool
}

// NewNode constructs and starts the embedded Raft node.
func NewNode(cfg Config) (*Node, error) {
	if cfg.NodeID == "" || cfg.Store == nil {
		return nil, errors.New("cluster.NewNode requires NodeID and Store")
	}
	if cfg.StateDir == "" {
		return nil, errors.New("cluster.NewNode requires StateDir")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}

	// Check incomplete crash-interrupted fresh join (security-spec.md §783):
	// if `joining` stands on a non-empty store, move the partial store aside and fail startup for clean rejoin.
	if joining, jerr := cfg.Store.GetLocalFlag(store.LocalKeyJoining); jerr == nil && joining {
		if meta, merr := cfg.Store.Meta(); merr == nil && (meta.AppliedIndex > 0 || meta.TotalGeneration() > 0) {
			_ = cfg.Store.Close()
			_, _ = store.MoveAside(cfg.StateDir)
			return nil, errors.New("incomplete fresh join detected (joining flag on non-empty store); moved partial store aside for clean restart")
		}
	}

	// Enforce startup HWM anti-rollback check BEFORE starting Raft so a rolled-back
	// state.db cannot participate in consensus, vote, win elections, or catch up and
	// silently self-clear safe mode.
	if _, err := cfg.Store.CheckAndUpdateHWM(); err != nil {
		if cfg.Health == nil {
			return nil, fmt.Errorf("startup HWM violation: %w", err)
		}
		if errors.Is(err, store.ErrHWMWrite) {
			if cfg.OnHWMWriteFailure != nil {
				cfg.OnHWMWriteFailure(err)
			}
		} else {
			cfg.Health.SetSafeMode("hwm_violation", err.Error())
			return &Node{cfg: cfg, shutdownCh: make(chan struct{})}, nil
		}
	}

	n := &Node{cfg: cfg, shutdownCh: make(chan struct{})}
	if err := n.initRaftLocked(); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *Node) initRaftLocked() error {
	cfg := n.cfg
	rStore, err := OpenBoltRaftStore(filepath.Join(cfg.StateDir, "raft.db"))
	if err != nil {
		return err
	}

	snapDir := filepath.Join(cfg.StateDir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		_ = rStore.Close()
		return err
	}
	snapStore, err := raft.NewFileSnapshotStore(snapDir, 2, io.Discard)
	if err != nil {
		_ = rStore.Close()
		return err
	}

	var trans raft.Transport
	var closeTrans func()
	if cfg.InmemTransport != nil {
		trans = cfg.InmemTransport
	} else if cfg.ClusterBind != "" && cfg.ClusterTLS != nil {
		sl, err := NewMTLSStreamLayer(cfg.ClusterBind, cfg.ClusterAdvertise, cfg.ClusterTLS)
		if err != nil {
			_ = rStore.Close()
			return fmt.Errorf("cluster mTLS stream layer: %w", err)
		}
		nt := raft.NewNetworkTransport(sl, 4, 10*time.Second, io.Discard)
		trans = nt
		closeTrans = func() { _ = nt.Close() }
	} else {
		_, trans = raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))
	}

	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.NoSnapshotRestoreOnStart = true
	rc.SnapshotThreshold = 2048
	rc.TrailingLogs = 256
	if cfg.SnapshotThreshold > 0 {
		rc.SnapshotThreshold = cfg.SnapshotThreshold
	}
	if cfg.TrailingLogs > 0 {
		rc.TrailingLogs = cfg.TrailingLogs
	}
	rc.SnapshotInterval = 2 * time.Minute
	rc.LogOutput = io.Discard
	if cfg.InmemTransport != nil {
		rc.HeartbeatTimeout = 150 * time.Millisecond
		rc.ElectionTimeout = 150 * time.Millisecond
		rc.LeaderLeaseTimeout = 100 * time.Millisecond
	}

	f := &fsm{
		node:                n,
		store:               cfg.Store,
		health:              cfg.Health,
		onStateChange:       cfg.OnStateChange,
		onHostPolicyApplied: cfg.OnHostPolicyApplied,
		onFollowerApplied:   cfg.OnFollowerApplied,
		onHWMWriteFailure:   cfg.OnHWMWriteFailure,
		onLeaderTimeSample:  cfg.OnLeaderTimeSample,
		onFatalCommand:      cfg.OnFatalCommand,
		logger:              cfg.Logger,
	}

	r, err := raft.NewRaft(rc, f, rStore, rStore, snapStore, trans)
	if err != nil {
		if closeTrans != nil {
			closeTrans()
		}
		_ = rStore.Close()
		return fmt.Errorf("raft.NewRaft: %w", err)
	}

	n.raftCfg = rc
	n.raft = r
	n.raftStore = rStore
	n.snapStore = snapStore
	n.transport = trans
	n.fsm = f
	n.startLeaderWatcherLocked(r)
	return nil
}

// StartRaftAfterHWMReset starts embedded Raft on a node that was previously held
// in hwm_violation safe mode, enabling crash-safe ResetHWM ordering (start Raft ->
// elect leader -> commit recovery_hold/host_policy_required -> rewrite HWM file).
func (n *Node) StartRaftAfterHWMReset() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return errors.New("cluster node is closed")
	}
	if n.raft != nil {
		return nil
	}
	return n.initRaftLocked()
}

func (n *Node) startLeaderWatcherLocked(r *raft.Raft) {
	if n.watchCancel != nil {
		n.watchCancel()
		n.watchCancel = nil
	}
	if r == nil || n.cfg.OnLeaderChange == nil {
		return
	}
	wctx, wcancel := context.WithCancel(context.Background())
	n.watchCancel = wcancel
	lch := r.LeaderCh()
	cb := n.cfg.OnLeaderChange
	go func() {
		for {
			select {
			case <-wctx.Done():
				return
			case isLeader, ok := <-lch:
				if !ok {
					return
				}
				cb(isLeader)
			}
		}
	}()
}

// Bootstrap initializes a fresh single-node Raft cluster with a new cluster_epoch.
func (n *Node) Bootstrap(ctx context.Context) (string, error) {
	if n.raftHandle() == nil {
		return "", errors.New("raft is disabled while node is in HWM safe mode")
	}
	hasState, err := raft.HasExistingState(n.raftStore, n.raftStore, n.snapStore)
	if err == nil && hasState {
		meta, _ := n.cfg.Store.Meta()
		if meta.ClusterEpoch != "" {
			return meta.ClusterEpoch, nil
		}
	}

	addr := n.transport.LocalAddr()
	cfg := raft.Configuration{
		Servers: []raft.Server{
			{
				ID:       raft.ServerID(n.cfg.NodeID),
				Address:  addr,
				Suffrage: raft.Voter,
			},
		},
	}
	fut := n.raft.BootstrapCluster(cfg)
	if err := fut.Error(); err != nil && !errors.Is(err, raft.ErrCantBootstrap) {
		return "", fmt.Errorf("bootstrap cluster: %w", err)
	}

	if err := n.WaitForLeader(ctx, 10*time.Second); err != nil {
		return "", err
	}

	meta, err := n.cfg.Store.Meta()
	if err != nil {
		return "", err
	}
	if meta.ClusterEpoch != "" {
		return meta.ClusterEpoch, nil
	}
	epoch := uuid.NewString()
	res, err := n.Apply(ctx, Command{Type: CmdSetClusterEpoch, ClusterEpoch: epoch})
	if err != nil {
		return "", err
	}
	if res.Err != nil {
		return "", res.Err
	}
	return epoch, nil
}

// RecoverCluster forces single-node Raft quorum recovery from local state via
// raft.RecoverCluster and enters safe mode until CompleteRecovery is invoked.
func (n *Node) RecoverCluster(ctx context.Context) (string, error) {
	if n.cfg.Health != nil {
		n.cfg.Health.SetSafeMode("recovery_pending", "cluster recovered; run cp recovery-complete after verifying state")
	}
	_ = n.cfg.Store.SetLocalFlag(store.LocalKeyRecoveryPending, true)

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return "", errors.New("cluster node is closed")
	}
	if n.raft == nil {
		n.mu.Unlock()
		return "", errors.New("raft is disabled while node is in HWM safe mode; reset HWM and restart first")
	}
	if n.watchCancel != nil {
		n.watchCancel()
		n.watchCancel = nil
	}
	if err := n.raft.Shutdown().Error(); err != nil {
		n.mu.Unlock()
		return "", fmt.Errorf("shutdown raft before recovery: %w", err)
	}
	singleCfg := raft.Configuration{
		Servers: []raft.Server{
			{
				ID:       raft.ServerID(n.cfg.NodeID),
				Address:  n.transport.LocalAddr(),
				Suffrage: raft.Voter,
			},
		},
	}
	if err := raft.RecoverCluster(n.raftCfg, n.fsm, n.raftStore, n.raftStore, n.snapStore, n.transport, singleCfg); err != nil {
		n.mu.Unlock()
		return "", fmt.Errorf("raft.RecoverCluster: %w", err)
	}
	r, err := raft.NewRaft(n.raftCfg, n.fsm, n.raftStore, n.raftStore, n.snapStore, n.transport)
	if err != nil {
		n.mu.Unlock()
		return "", fmt.Errorf("restart raft after recovery: %w", err)
	}
	n.raft = r
	n.startLeaderWatcherLocked(r)
	n.mu.Unlock()
	if n.cfg.OnStateChange != nil {
		n.cfg.OnStateChange()
	}

	if err := n.WaitForLeader(ctx, 10*time.Second); err != nil {
		return "", err
	}
	meta, err := n.cfg.Store.Meta()
	if err != nil {
		return "", err
	}
	return meta.ClusterEpoch, nil
}

func (n *Node) raftHandle() *raft.Raft {
	n.mu.RLock()
	r := n.raft
	n.mu.RUnlock()
	return r
}

// WaitForLeader blocks until a leader is elected or timeout/ctx expires.
func (n *Node) WaitForLeader(ctx context.Context, timeout time.Duration) error {
	dl := time.NewTimer(timeout)
	defer dl.Stop()
	tk := time.NewTicker(25 * time.Millisecond)
	defer tk.Stop()
	for {
		r := n.raftHandle()
		if r == nil {
			return errors.New("raft is disabled while node is in HWM safe mode")
		}
		addr, id := r.LeaderWithID()
		if addr != "" && id != "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-dl.C:
			return errors.New("timed out waiting for raft leader election")
		case <-tk.C:
		}
	}
}

// IsLeader reports whether this node is currently the Raft leader.
func (n *Node) IsLeader() bool {
	r := n.raftHandle()
	return r != nil && r.State() == raft.Leader
}

// LeaderAddress returns the current leader's (id, address).
func (n *Node) LeaderAddress() (string, string) {
	r := n.raftHandle()
	if r == nil {
		return "", ""
	}
	addr, id := r.LeaderWithID()
	return string(id), string(addr)
}

// Apply proposes cmd through Raft consensus and returns the deterministic ApplyResult.
// Only hwm_violation blocks Raft commands here; recovery_hold and host_policy_required
// safe-mode gating is enforced at the RPC layer so recovery mutations can commit before
// CompleteRecovery (fixing C1 recovery deadlock).
func (n *Node) Apply(ctx context.Context, cmd Command) (ApplyResult, error) {
	if n.cfg.Health != nil && n.cfg.Health.HasSafeModeReason("hwm_violation") && cmd.Type != CmdSetRecoveryFlags {
		return ApplyResult{}, errors.New("cluster node is in safe mode (hwm_violation); mutations blocked")
	}
	if !n.IsLeader() {
		lid, laddr := n.LeaderAddress()
		return ApplyResult{}, fmt.Errorf("not leader (leader=%s addr=%s)", lid, laddr)
	}
	if cmd.LeaderTimeNS == 0 {
		cmd.LeaderTimeNS = time.Now().UnixNano()
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return ApplyResult{}, err
	}
	timeout := 10 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	r := n.raftHandle()
	if r == nil {
		return ApplyResult{}, errors.New("raft is disabled while node is in HWM safe mode")
	}
	f := r.Apply(raw, timeout)
	errCh := make(chan error, 1)
	go func() { errCh <- f.Error() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		if err != nil {
			return ApplyResult{}, err
		}
	case <-n.shutdownCh:
		return ApplyResult{}, errors.New("raft node shut down during apply")
	case <-ctx.Done():
		return ApplyResult{}, ctx.Err()
	case <-timer.C:
		return ApplyResult{}, errors.New("raft apply timed out waiting for commit")
	}
	res, ok := f.Response().(ApplyResult)
	if !ok {
		return ApplyResult{}, errors.New("unexpected FSM response type")
	}
	return res, nil
}

// AddNonvoter adds nodeID at address as a non-voting Raft member (Join stage 2).
func (n *Node) AddNonvoter(nodeID, address string) error {
	r := n.raftHandle()
	if r == nil {
		return errors.New("raft is disabled while node is in HWM safe mode")
	}
	return r.AddNonvoter(raft.ServerID(nodeID), raft.ServerAddress(address), 0, 10*time.Second).Error()
}

// LastContact returns the time this node last heard from the leader.
func (n *Node) LastContact() time.Time {
	r := n.raftHandle()
	if r == nil {
		return time.Time{}
	}
	return r.LastContact()
}

// RecoverClusterOffline performs offline quorum recovery on a stopped CP's stateDir,
// rewriting Raft membership to the named voters and writing a local recovery record
// that suppresses auto-rejoin and holds TCP closed until cp recovery-complete
// (docs/security-spec.md §Anti-rollback).
func RecoverClusterOffline(stateDir, nodeID, advertiseAddr string, voters []string, localUID uint32, reason string) error {
	if stateDir == "" || nodeID == "" {
		return errors.New("stateDir and nodeID are required")
	}
	st, err := store.Open(filepath.Join(stateDir, "state.db"))
	if err != nil {
		return fmt.Errorf("open state.db (ensure CP is stopped): %w", err)
	}
	defer func() { _ = st.Close() }()

	rStore, err := OpenBoltRaftStore(filepath.Join(stateDir, "raft.db"))
	if err != nil {
		return fmt.Errorf("open raft.db (ensure CP is stopped): %w", err)
	}
	defer func() { _ = rStore.Close() }()

	snapDir := filepath.Join(stateDir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return err
	}
	snapStore, err := raft.NewFileSnapshotStore(snapDir, 2, io.Discard)
	if err != nil {
		return err
	}

	if len(voters) == 0 {
		voters = []string{nodeID}
	}
	if !slices.Contains(voters, nodeID) {
		return fmt.Errorf("voter list %v must include this node %q", voters, nodeID)
	}
	addr := advertiseAddr
	if addr == "" {
		addr = nodeID
	}
	// Resolve known addresses from stored cluster members when available.
	addrByNode := map[string]string{nodeID: addr}
	if pins, perr := st.ListClusterMembers(); perr == nil {
		for _, p := range pins {
			if p.NodeID != nodeID && p.Address != "" {
				addrByNode[p.NodeID] = p.Address
			}
		}
	}
	var servers []raft.Server
	for _, v := range voters {
		a := addrByNode[v]
		if a == "" {
			a = v
		}
		servers = append(servers, raft.Server{
			ID:       raft.ServerID(v),
			Address:  raft.ServerAddress(a),
			Suffrage: raft.Voter,
		})
	}
	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(nodeID)
	rc.NoSnapshotRestoreOnStart = true
	rc.LogOutput = io.Discard
	_, trans := raft.NewInmemTransport(raft.ServerAddress(addr))
	f := &fsm{store: st}

	// After `cp store restore` (which removes stale raft.db/snapshots/), state.db
	// holds restored replicated state while raft.db and snapshots/ are empty. Seed
	// a baseline snapshot at max(AppliedIndex, 1) so raft.RecoverCluster can
	// rewrite cluster membership without trying to replay missing logs from index 1
	// (an empty state.db is still refused).
	if hasState, herr := raft.HasExistingState(rStore, rStore, snapStore); herr == nil && !hasState {
		meta, _ := st.Meta()
		if meta.AppliedIndex > 0 || meta.TotalGeneration() > 0 || meta.ClusterEpoch != "" {
			seedIdx := meta.AppliedIndex
			if seedIdx == 0 {
				seedIdx = 1
			}
			snapBytes, serr := st.ExportSnapshot()
			if serr != nil {
				return fmt.Errorf("export restored state.db snapshot: %w", serr)
			}
			sink, serr := snapStore.Create(raft.SnapshotVersionMax, seedIdx, 1, raft.Configuration{Servers: servers}, 1, trans)
			if serr != nil {
				return fmt.Errorf("create baseline raft snapshot: %w", serr)
			}
			if _, werr := sink.Write(snapBytes); werr != nil {
				_ = sink.Cancel()
				return fmt.Errorf("write baseline raft snapshot: %w", werr)
			}
			if cerr := sink.Close(); cerr != nil {
				return fmt.Errorf("close baseline raft snapshot: %w", cerr)
			}
		}
	}

	if err := raft.RecoverCluster(rc, f, rStore, rStore, snapStore, trans, raft.Configuration{Servers: servers}); err != nil {
		return fmt.Errorf("raft.RecoverCluster: %w", err)
	}
	if err := st.WriteLocalRecoveryRecord(store.OfflineRecoveryRecord{
		LocalUID:  localUID,
		Voters:    voters,
		Reason:    reason,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		return fmt.Errorf("write local recovery record: %w", err)
	}
	return st.Update(func(tx *bolt.Tx) error {
		mb := tx.Bucket(store.BucketMeta)
		_ = store.PutU64(mb, store.KeyRecoveryHold, 1)
		return store.PutU64(mb, store.KeyHostPolicyRequired, 1)
	})
}

// Barrier waits until all committed log entries up to now have been applied locally.
func (n *Node) Barrier(timeout time.Duration) error {
	r := n.raftHandle()
	if r == nil {
		return errors.New("raft is disabled while node is in HWM safe mode")
	}
	return r.Barrier(timeout).Error()
}

// JoinVoter adds nodeID at address as a voting member of the Raft cluster.
func (n *Node) JoinVoter(nodeID, address string) error {
	r := n.raftHandle()
	if r == nil {
		return errors.New("raft is disabled while node is in HWM safe mode")
	}
	return r.AddVoter(raft.ServerID(nodeID), raft.ServerAddress(address), 0, 10*time.Second).Error()
}

// RemoveServer removes nodeID from the Raft cluster.
func (n *Node) RemoveServer(nodeID string) error {
	r := n.raftHandle()
	if r == nil {
		return errors.New("raft is disabled while node is in HWM safe mode")
	}
	return r.RemoveServer(raft.ServerID(nodeID), 0, 10*time.Second).Error()
}

// TransferLeadership hands leadership to targetNodeID (or any eligible peer if empty).
func (n *Node) TransferLeadership(targetNodeID string) error {
	r := n.raftHandle()
	if r == nil {
		return errors.New("raft is disabled while node is in HWM safe mode")
	}
	if targetNodeID == "" {
		return r.LeadershipTransfer().Error()
	}
	cfgFut := r.GetConfiguration()
	if err := cfgFut.Error(); err != nil {
		return err
	}
	for _, s := range cfgFut.Configuration().Servers {
		if string(s.ID) == targetNodeID {
			return r.LeadershipTransferToServer(s.ID, s.Address).Error()
		}
	}
	return fmt.Errorf("target server %q not found in raft configuration", targetNodeID)
}

// MaxLeaderClockSkew is the release-qualification clock skew ceiling (5 s)
// above which an elected leader hands leadership to a healthy voter.
const MaxLeaderClockSkew = 5 * time.Second

// CheckClockSkewAndHandover transfers leadership away from this node if it is
// currently leader and its clock skew relative to quorum peers exceeds 5 s.
func (n *Node) CheckClockSkewAndHandover(skew time.Duration) (bool, error) {
	if skew < 0 {
		skew = -skew
	}
	if skew <= MaxLeaderClockSkew || !n.IsLeader() {
		return false, nil
	}
	if err := n.TransferLeadership(""); err != nil {
		return false, err
	}
	return true, nil
}

// HandoverOnAuditFailure steps down as Raft leader when the local audit sink
// fails (e.g. disk full) so another voter with a healthy disk can take over.
func (n *Node) HandoverOnAuditFailure() error {
	if !n.IsLeader() {
		return nil
	}
	return n.TransferLeadership("")
}

// TakeSnapshot triggers an immediate Raft snapshot.
func (n *Node) TakeSnapshot() (uint64, error) {
	r := n.raftHandle()
	if r == nil {
		return 0, errors.New("raft is disabled while node is in HWM safe mode")
	}
	fut := r.Snapshot()
	if err := fut.Error(); err != nil {
		return 0, err
	}
	return r.AppliedIndex(), nil
}

// Status returns a complete StatusView snapshot.
func (n *Node) Status() StatusView {
	r := n.raftHandle()
	meta, _ := n.cfg.Store.Meta()
	if r == nil {
		return StatusView{
			NodeID:       n.cfg.NodeID,
			RaftState:    "SafeMode",
			ClusterEpoch: meta.ClusterEpoch,
			FeatureLevel: meta.FeatureLevel,
		}
	}
	laddr, lid := r.LeaderWithID()
	var term uint64
	if ts := r.Stats()["term"]; ts != "" {
		term, _ = strconv.ParseUint(ts, 10, 64)
	}
	sv := StatusView{
		NodeID:        n.cfg.NodeID,
		RaftState:     r.State().String(),
		LeaderID:      string(lid),
		LeaderAddress: string(laddr),
		Term:          term,
		LastIndex:     r.LastIndex(),
		AppliedIndex:  r.AppliedIndex(),
		ClusterEpoch:  meta.ClusterEpoch,
		FeatureLevel:  meta.FeatureLevel,
	}
	if cfgFut := r.GetConfiguration(); cfgFut.Error() == nil {
		for _, s := range cfgFut.Configuration().Servers {
			suf := "voter"
			if s.Suffrage != raft.Voter {
				suf = "nonvoter"
			}
			sv.Members = append(sv.Members, MemberView{
				NodeID:   string(s.ID),
				Address:  string(s.Address),
				Suffrage: suf,
				IsLeader: s.ID == lid,
			})
		}
	}
	return sv
}

// Shutdown cleanly stops the Raft node, closes network transport, and closes raft.db.
func (n *Node) Shutdown() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	close(n.shutdownCh)
	r := n.raft
	wc := n.watchCancel
	n.watchCancel = nil
	trans := n.transport
	rStore := n.raftStore
	n.mu.Unlock()

	if wc != nil {
		wc()
	}
	var err error
	if r != nil {
		err = r.Shutdown().Error()
	}
	if nt, ok := trans.(*raft.NetworkTransport); ok && nt != nil {
		_ = nt.Close()
	}
	if rStore != nil {
		_ = rStore.Close()
	}
	return err
}

// fsm implements raft.FSM deterministically against state.db.
type fsm struct {
	node                *Node
	store               *store.Store
	health              *health.State
	onStateChange       func()
	onHostPolicyApplied func(rawYAML []byte, gen uint64)
	onFollowerApplied   func(intent store.AuditIntentRecord)
	onHWMWriteFailure   func(err error)
	onLeaderTimeSample  func(leaderTimeNS int64)
	onFatalCommand      func(err error)
	logger              *slog.Logger
}

func (f *fsm) Apply(log *raft.Log) any {
	var cmd Command
	if err := json.Unmarshal(log.Data, &cmd); err != nil {
		return ApplyResult{Err: fmt.Errorf("unmarshal fsm command: %w", err)}
	}
	if cmd.LeaderTimeNS > 0 && f.onLeaderTimeSample != nil {
		f.onLeaderTimeSample(cmd.LeaderTimeNS)
	}

	var (
		res           ApplyResult
		hpAppliedYAML []byte
		hpAppliedGen  uint64
		appliedIntent *store.AuditIntentRecord
		unknownCmdErr error
		skippedReplay bool
	)
	err := f.store.Update(func(tx *bolt.Tx) error {
		mb := tx.Bucket(store.BucketMeta)
		cb := tx.Bucket(store.BucketConfigs)

		// Replay idempotency guard (C9): skip log entries already persisted in state.db.
		persistedIdx := store.GetU64(mb, store.KeyAppliedIndex)
		if persistedIdx > 0 && log.Index <= persistedIdx {
			skippedReplay = true
			res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
			res.Changed = false
			return nil
		}
		_ = store.PutU64(mb, store.KeyAppliedIndex, log.Index)

		if cmd.LeaderTimeNS > 0 {
			if curMax := int64(store.GetU64(mb, store.KeyMaxLeaderTimeNS)); cmd.LeaderTimeNS > curMax {
				_ = store.PutU64(mb, store.KeyMaxLeaderTimeNS, uint64(cmd.LeaderTimeNS))
			}
		}

		// Piggybacked batched audit-intent pruning (security-spec.md §744).
		if len(cmd.PruneIntentSeqs) > 0 {
			if ab := tx.Bucket(store.BucketAuditIntents); ab != nil {
				for _, seq := range cmd.PruneIntentSeqs {
					_ = ab.Delete([]byte(strconv.FormatUint(seq, 10)))
				}
			}
		}

		loadCurrentHP := func() *config.HostPolicy {
			if hpb := tx.Bucket(store.BucketHostPolicy); hpb != nil {
				if raw := hpb.Get([]byte(store.KeyHostPolicyYAML)); len(raw) > 0 {
					if parsed, perr := config.ParseHostPolicy(raw); perr == nil {
						return parsed
					}
				}
			}
			return nil
		}

		recordIntent := func() error {
			if cmd.AuditIntent == nil || !res.Changed || res.Err != nil {
				return nil
			}
			intent := *cmd.AuditIntent
			intent.MutationSeq = res.MutationSeq
			intent.GenerationBefore = res.GenerationBefore
			intent.GenerationAfter = res.Generation
			rawIntent, merr := json.Marshal(intent)
			if merr != nil {
				return merr
			}
			if ab := tx.Bucket(store.BucketAuditIntents); ab != nil {
				if err := ab.Put([]byte(strconv.FormatUint(intent.MutationSeq, 10)), rawIntent); err != nil {
					return err
				}
			}
			appliedIntent = &intent
			return nil
		}

		switch cmd.Type {
		case CmdSetClusterEpoch:
			if mb.Get([]byte(store.KeyClusterEpoch)) == nil {
				if err := mb.Put([]byte(store.KeyClusterEpoch), []byte(cmd.ClusterEpoch)); err != nil {
					return err
				}
				res.Changed = true
			}
			if cmd.KeyCheck != nil {
				if kcb := tx.Bucket(store.BucketKeyCheck); kcb != nil && kcb.Get([]byte(store.KeyKeyCheckRecord)) == nil {
					if rawKC, merr := json.Marshal(cmd.KeyCheck); merr == nil {
						_ = kcb.Put([]byte(store.KeyKeyCheckRecord), rawKC)
					}
				}
			}
			if cmd.MemberPin != nil {
				if cmb := tx.Bucket(store.BucketClusterMembers); cmb != nil {
					if rawPin, merr := json.Marshal(cmd.MemberPin); merr == nil {
						_ = cmb.Put([]byte(cmd.MemberPin.NodeID), rawPin)
					}
				}
			}
			res.MutationSeq = bumpMutationSeq(mb)
			return recordIntent()

		case CmdApplyMesh:
			curGen := store.GetU64(mb, store.KeyMeshGen)
			res.GenerationBefore = curGen
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			curYAML := cb.Get([]byte(store.KeyMeshYAML))
			if string(curYAML) == string(cmd.MeshYAML) {
				res.Generation = curGen
				res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
				res.Changed = false
				return nil
			}
			// Authoritative FSM-side validation against current Inventory + HostPolicy (fixes C12 race).
			parsedMesh, merr := config.ParseMeshConfig(cmd.MeshYAML)
			if merr != nil {
				res.Err = merr
				return nil
			}
			var curInv *config.Inventory
			if iYAML := cb.Get([]byte(store.KeyInventoryYAML)); len(iYAML) > 0 {
				curInv, _ = config.ParseInventory(iYAML)
			}
			if _, verr := config.ValidateMeshWithHostPolicy(parsedMesh, curInv, loadCurrentHP(), true); verr != nil {
				res.Err = verr
				return nil
			}
			newGen := curGen + 1
			if err := cb.Put([]byte(store.KeyMeshYAML), cmd.MeshYAML); err != nil {
				return err
			}
			if err := store.PutU64(mb, store.KeyMeshGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdApplyInventory:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
			res.GenerationBefore = curGen
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			srcName := cmd.Source
			if srcName == "" {
				srcName = "default"
			}
			srcBytes := cmd.SourceYAML
			if len(srcBytes) == 0 {
				srcBytes = cmd.InventoryYAML
			}
			srcInv, err := config.ParseInventory(srcBytes)
			if err != nil {
				res.Err = err
				return nil
			}
			mergedInv, mergedYAML, err := mergeInventorySourcesTx(tx, srcName, srcInv, false)
			if err != nil {
				res.Err = err
				return nil
			}
			if mYAML := cb.Get([]byte(store.KeyMeshYAML)); len(mYAML) > 0 {
				if mesh, merr := config.ParseMeshConfig(mYAML); merr == nil {
					if _, verr := config.ValidateMeshWithHostPolicy(mesh, mergedInv, loadCurrentHP(), true); verr != nil {
						res.Err = verr
						return nil
					}
				}
			}

			var prevActive map[string]struct{}
			if curYAML := cb.Get([]byte(store.KeyInventoryYAML)); len(curYAML) > 0 {
				if prevInv, perr := config.ParseInventory(curYAML); perr == nil {
					prevActive = make(map[string]struct{}, len(prevInv.Agents))
					for aid := range prevInv.Agents {
						prevActive[aid] = struct{}{}
					}
				}
			}
			agentIDs := make([]string, 0, len(mergedInv.Agents))
			for aid := range mergedInv.Agents {
				agentIDs = append(agentIDs, aid)
			}
			slices.Sort(agentIDs)
			rb := tx.Bucket(store.BucketAgentRegistry)
			for _, aid := range agentIDs {
				existed := rb.Get([]byte(aid)) != nil
				if existed && prevActive != nil {
					if _, wasActive := prevActive[aid]; !wasActive {
						if _, err := store.BumpKeyEpochTx(tx, aid); err != nil {
							return err
						}
						continue
					}
				}
				if _, err := store.EnsureRegisteredTx(tx, aid); err != nil {
					return err
				}
			}

			sb := tx.Bucket(store.BucketInventorySources)
			curYAML := cb.Get([]byte(store.KeyInventoryYAML))
			curSrc := sb.Get([]byte(srcName))
			if string(curYAML) == string(mergedYAML) && string(curSrc) == string(srcBytes) {
				res.Generation = curGen
				res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
				res.Changed = false
				return nil
			}
			if err := sb.Put([]byte(srcName), srcBytes); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := cb.Put([]byte(store.KeyInventoryYAML), mergedYAML); err != nil {
				return err
			}
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdDeleteInvSource:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
			res.GenerationBefore = curGen
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			sb := tx.Bucket(store.BucketInventorySources)
			if sb.Get([]byte(cmd.Source)) == nil {
				res.Generation = curGen
				res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
				res.Changed = false
				return nil
			}
			_, mergedYAML, err := mergeInventorySourcesTx(tx, cmd.Source, nil, true)
			if err != nil {
				res.Err = err
				return nil
			}
			if err := sb.Delete([]byte(cmd.Source)); err != nil {
				return err
			}
			if err := cb.Put([]byte(store.KeyInventoryYAML), mergedYAML); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdDeleteAgent:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
			res.GenerationBefore = curGen
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			srcName := cmd.Source
			if srcName == "" {
				srcName = "default"
			}
			sb := tx.Bucket(store.BucketInventorySources)
			srcRaw := sb.Get([]byte(srcName))
			if len(srcRaw) == 0 {
				res.Err = fmt.Errorf("agent %q not in inventory source %q", cmd.AgentID, srcName)
				return nil
			}
			srcInv, err := config.ParseInventory(srcRaw)
			if err != nil {
				res.Err = err
				return nil
			}
			if _, ok := srcInv.Agents[cmd.AgentID]; !ok {
				res.Err = fmt.Errorf("agent %q not in inventory source %q", cmd.AgentID, srcName)
				return nil
			}
			delete(srcInv.Agents, cmd.AgentID)
			newSrcYAML, err := yaml.Marshal(srcInv)
			if err != nil {
				res.Err = err
				return nil
			}
			mergedInv, mergedYAML, err := mergeInventorySourcesTx(tx, srcName, srcInv, false)
			if err != nil {
				res.Err = err
				return nil
			}
			if mYAML := cb.Get([]byte(store.KeyMeshYAML)); len(mYAML) > 0 {
				if mesh, merr := config.ParseMeshConfig(mYAML); merr == nil {
					if _, verr := config.ValidateMeshWithHostPolicy(mesh, mergedInv, loadCurrentHP(), true); verr != nil {
						res.Err = verr
						return nil
					}
				}
			}
			if err := sb.Put([]byte(srcName), newSrcYAML); err != nil {
				return err
			}
			if err := cb.Put([]byte(store.KeyInventoryYAML), mergedYAML); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdApplyHostPolicy:
			curGen := store.GetU64(mb, store.KeyHostPolicyGen)
			res.GenerationBefore = curGen
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			hpb := tx.Bucket(store.BucketHostPolicy)
			curRaw := hpb.Get([]byte(store.KeyHostPolicyYAML))
			hpReq := store.GetU64(mb, store.KeyHostPolicyRequired) == 1
			if !hpReq && string(curRaw) == string(cmd.HostPolicyYAML) {
				res.Generation = curGen
				res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
				res.Changed = false
				return nil
			}
			if err := hpb.Put([]byte(store.KeyHostPolicyYAML), cmd.HostPolicyYAML); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyHostPolicyGen, newGen); err != nil {
				return err
			}
			if hpReq {
				_ = store.PutU64(mb, store.KeyHostPolicyRequired, 0)
			}
			hpAppliedYAML = append([]byte(nil), cmd.HostPolicyYAML...)
			hpAppliedGen = newGen
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdRevokeEntry:
			curGen := store.GetU64(mb, store.KeyHostPolicyGen)
			res.GenerationBefore = curGen
			hpb := tx.Bucket(store.BucketHostPolicy)
			curRaw := hpb.Get([]byte(store.KeyHostPolicyYAML))
			if len(curRaw) > 0 {
				if hp, perr := config.ParseHostPolicy(curRaw); perr == nil {
					found := false
					for i := range hp.DenyList {
						if hp.DenyList[i].Entry == cmd.RevokeEntry {
							hp.DenyList[i].Reason = cmd.RevokeReason
							found = true
							break
						}
					}
					if !found && (len(cmd.RevokeEntry) > 0) {
						if err := config.ValidateDenyListEntry(config.DenyListEntry{Entry: cmd.RevokeEntry, Reason: cmd.RevokeReason}); err == nil {
							hp.DenyList = append(hp.DenyList, config.DenyListEntry{Entry: cmd.RevokeEntry, Reason: cmd.RevokeReason})
						}
					}
					if updated, merr := yaml.Marshal(hp); merr == nil {
						_ = hpb.Put([]byte(store.KeyHostPolicyYAML), updated)
						hpAppliedYAML = updated
					}
				}
			}
			// Always persist entry in BucketLocalRevocations too (supports legacy hex serials as well).
			if lrb := tx.Bucket(store.BucketLocalRevocations); lrb != nil && cmd.RevokeEntry != "" {
				_ = lrb.Put([]byte(cmd.RevokeEntry), []byte(cmd.RevokeReason))
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyHostPolicyGen, newGen); err != nil {
				return err
			}
			hpAppliedGen = newGen
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdSetRecoveryFlags:
			if cmd.HostPolicyRequired != nil {
				v := uint64(0)
				if *cmd.HostPolicyRequired {
					v = 1
				}
				_ = store.PutU64(mb, store.KeyHostPolicyRequired, v)
			}
			if cmd.RecoveryHold != nil {
				v := uint64(0)
				if *cmd.RecoveryHold {
					v = 1
				}
				_ = store.PutU64(mb, store.KeyRecoveryHold, v)
			}
			if cmd.KeyCheck != nil {
				if kcb := tx.Bucket(store.BucketKeyCheck); kcb != nil && kcb.Get([]byte(store.KeyKeyCheckRecord)) == nil {
					if rawKC, merr := json.Marshal(cmd.KeyCheck); merr == nil {
						_ = kcb.Put([]byte(store.KeyKeyCheckRecord), rawKC)
					}
				}
			}
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdCompleteRecovery:
			_ = store.PutU64(mb, store.KeyRecoveryHold, 0)
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdPruneAuditIntents, CmdLiveState:
			res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
			res.Changed = false
			return nil

		case CmdRegisterPendingJoin:
			if cmd.PendingJoin != nil {
				if pjb := tx.Bucket(store.BucketPendingJoins); pjb != nil {
					if raw, merr := json.Marshal(cmd.PendingJoin); merr == nil {
						_ = pjb.Put([]byte(cmd.PendingJoin.NodeID), raw)
					}
				}
			}
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdPromoteMember:
			if cmd.MemberPin != nil {
				if cmb := tx.Bucket(store.BucketClusterMembers); cmb != nil {
					if raw, merr := json.Marshal(cmd.MemberPin); merr == nil {
						_ = cmb.Put([]byte(cmd.MemberPin.NodeID), raw)
					}
				}
				if pjb := tx.Bucket(store.BucketPendingJoins); pjb != nil {
					_ = pjb.Delete([]byte(cmd.MemberPin.NodeID))
				}
			}
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdRemoveMember:
			if cmd.RemoveNodeID != "" {
				if cmb := tx.Bucket(store.BucketClusterMembers); cmb != nil {
					_ = cmb.Delete([]byte(cmd.RemoveNodeID))
				}
				if pjb := tx.Bucket(store.BucketPendingJoins); pjb != nil {
					_ = pjb.Delete([]byte(cmd.RemoveNodeID))
				}
			}
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		case CmdRotatePSK:
			curGen := store.GetU64(mb, store.KeyPSKGen)
			res.GenerationBefore = curGen
			if cmd.NewPSK == nil {
				res.Err = errors.New("missing NewPSK")
				return nil
			}
			// Allow idempotent retry even if expected_gen mismatches when token matches newest.
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen && cmd.NewPSK.IdempotencyToken == "" {
				res.Err = fmt.Errorf("psk generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			newGen, pskRec, changed, err := store.ApplyRotatePSKTx(tx, *cmd.NewPSK, time.Duration(cmd.OverlapWindowNS), time.Duration(cmd.MaxDriftGraceNS), cmd.LeaderTimeNS)
			if err != nil {
				res.Err = err
				return nil
			}
			if changed && cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("psk generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			res.Generation = newGen
			res.PSK = pskRec
			res.Changed = changed
			if changed {
				res.MutationSeq = bumpMutationSeq(mb)
				return recordIntent()
			}
			res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
			return nil

		case CmdEmergencyRevokePSK:
			curGen := store.GetU64(mb, store.KeyPSKGen)
			res.GenerationBefore = curGen
			if cmd.NewPSK == nil {
				res.Err = errors.New("missing replacement NewPSK")
				return nil
			}
			newGen, pskRec, changed, err := store.ApplyEmergencyRevokePSKTx(tx, cmd.RevokedKeyID, *cmd.NewPSK, cmd.LeaderTimeNS)
			if err != nil {
				res.Err = err
				return nil
			}
			res.Generation = newGen
			res.PSK = pskRec
			res.Changed = changed
			if changed {
				res.MutationSeq = bumpMutationSeq(mb)
				return recordIntent()
			}
			res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
			return nil

		case CmdUpgradeFeature:
			cur := uint32(store.GetU64(mb, store.KeyFeatureLevel))
			res.GenerationBefore = uint64(cur)
			if cmd.FeatureLevel < cur {
				res.Err = fmt.Errorf("cannot downgrade feature_level %d -> %d", cur, cmd.FeatureLevel)
				return nil
			}
			if err := store.PutU64(mb, store.KeyFeatureLevel, uint64(cmd.FeatureLevel)); err != nil {
				return err
			}
			res.Generation = uint64(cmd.FeatureLevel)
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = cmd.FeatureLevel > cur
			return recordIntent()

		case CmdEnsureAgent:
			rec, err := store.EnsureRegisteredTx(tx, cmd.AgentID)
			if err != nil {
				return err
			}
			res.AgentReg = rec
			res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
			res.Changed = true
			return nil

		case CmdBumpAgentEpoch:
			rec, err := store.BumpKeyEpochTx(tx, cmd.AgentID)
			if err != nil {
				return err
			}
			res.AgentReg = rec
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return recordIntent()

		default:
			unknownCmdErr = fmt.Errorf("unsupported fsm command %q at raft index %d", cmd.Type, log.Index)
			return unknownCmdErr
		}
	})
	if unknownCmdErr != nil {
		// Per docs/security-spec.md §835: stop applying and exit non-zero on unsupported FSM command.
		if f.logger != nil {
			f.logger.Error("fatal unsupported raft FSM command; halting node", "err", unknownCmdErr)
		}
		if f.onFatalCommand != nil {
			f.onFatalCommand(unknownCmdErr)
			return ApplyResult{Err: unknownCmdErr}
		}
		os.Exit(1)
	}
	if err != nil {
		return ApplyResult{Err: err}
	}
	if skippedReplay {
		return res
	}
	// Do not touch external HWM during CmdSetRecoveryFlags (ResetHWM rewrites HWM AFTER audit fsync).
	if cmd.Type != CmdSetRecoveryFlags {
		if _, hwmErr := f.store.CheckAndUpdateHWM(); hwmErr != nil {
			if errors.Is(hwmErr, store.ErrHWMWrite) {
				if f.onHWMWriteFailure != nil {
					f.onHWMWriteFailure(hwmErr)
				}
				res.Err = hwmErr
			} else if f.health != nil {
				f.health.SetSafeMode("hwm_violation", hwmErr.Error())
			}
		}
	}
	if len(hpAppliedYAML) > 0 && f.onHostPolicyApplied != nil {
		f.onHostPolicyApplied(hpAppliedYAML, hpAppliedGen)
	}
	if appliedIntent != nil && f.onFollowerApplied != nil && (f.node == nil || !f.node.IsLeader()) {
		f.onFollowerApplied(*appliedIntent)
	}
	if res.Changed && f.onStateChange != nil {
		f.onStateChange()
	}
	return res
}

func (f *fsm) Snapshot() (raft.FSMSnapshot, error) {
	data, err := f.store.ExportSnapshot()
	if err != nil {
		return nil, err
	}
	return &bytesSnapshot{data: data}, nil
}

func (f *fsm) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	if err := f.store.RestoreSnapshot(data); err != nil {
		return err
	}
	if _, hwmErr := f.store.CheckAndUpdateHWM(); hwmErr != nil {
		if errors.Is(hwmErr, store.ErrHWMWrite) {
			if f.onHWMWriteFailure != nil {
				f.onHWMWriteFailure(hwmErr)
			}
			return hwmErr
		}
		if f.health != nil {
			f.health.SetSafeMode("hwm_violation", hwmErr.Error())
		}
	}
	// Clear crash-safe joining flag only after snapshot + HWM update succeed (security-spec.md §783).
	_ = f.store.SetLocalFlag(store.LocalKeyJoining, false)
	if rawHP, gen, err := f.store.GetHostPolicy(); err == nil && len(rawHP) > 0 && f.onHostPolicyApplied != nil {
		f.onHostPolicyApplied(rawHP, gen)
	}
	if f.onStateChange != nil {
		f.onStateChange()
	}
	return nil
}

type bytesSnapshot struct{ data []byte }

func (b *bytesSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(b.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (b *bytesSnapshot) Release() {}

func bumpMutationSeq(mb *bolt.Bucket) uint64 {
	seq := store.GetU64(mb, store.KeyMutationSeq) + 1
	_ = store.PutU64(mb, store.KeyMutationSeq, seq)
	return seq
}

func mergeInventorySourcesTx(tx *bolt.Tx, source string, override *config.Inventory, deleteSource bool) (*config.Inventory, []byte, error) {
	sb := tx.Bucket(store.BucketInventorySources)
	srcs := make(map[string][]byte)
	if sb != nil {
		if err := sb.ForEach(func(k, v []byte) error {
			srcs[string(k)] = append([]byte(nil), v...)
			return nil
		}); err != nil {
			return nil, nil, err
		}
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
		aids := make([]string, 0, len(inv.Agents))
		for aid := range inv.Agents {
			aids = append(aids, aid)
		}
		slices.Sort(aids)
		for _, aid := range aids {
			if prev, dup := owners[aid]; dup {
				return nil, nil, fmt.Errorf("agent %q defined in multiple inventory sources (%q and %q)", aid, prev, n)
			}
			owners[aid] = n
			merged.Agents[aid] = inv.Agents[aid]
		}
	}
	mergedYAML, err := yaml.Marshal(merged)
	if err != nil {
		return nil, nil, err
	}
	return merged, mergedYAML, nil
}
