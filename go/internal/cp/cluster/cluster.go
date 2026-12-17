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
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
	bolt "go.etcd.io/bbolt"
)

// CmdType enumerates typed, deterministic Raft FSM commands.
type CmdType string

const (
	CmdSetClusterEpoch    CmdType = "set_cluster_epoch"
	CmdApplyMesh          CmdType = "apply_mesh"
	CmdApplyInventory     CmdType = "apply_inventory"
	CmdDeleteInvSource    CmdType = "delete_inventory_source"
	CmdDeleteAgent        CmdType = "delete_agent"
	CmdRotatePSK          CmdType = "rotate_psk"
	CmdEmergencyRevokePSK CmdType = "emergency_revoke_psk"
	CmdUpgradeFeature     CmdType = "upgrade_feature"
	CmdEnsureAgent        CmdType = "ensure_agent"
	CmdBumpAgentEpoch     CmdType = "bump_agent_epoch"
)

// Command is replicated via Raft log and applied deterministically to state.db.
type Command struct {
	Type           CmdType             `json:"type"`
	ClusterEpoch   string              `json:"cluster_epoch,omitempty"`
	MeshYAML       []byte              `json:"mesh_yaml,omitempty"`
	InventoryYAML  []byte              `json:"inventory_yaml,omitempty"`
	Source         string              `json:"source,omitempty"`
	SourceYAML     []byte              `json:"source_yaml,omitempty"`
	AgentID        string              `json:"agent_id,omitempty"`
	ExpectedGen    *uint64             `json:"expected_gen,omitempty"`
	NewPSK         *store.EncryptedPSK `json:"new_psk,omitempty"`
	RevokedKeyID   uint32              `json:"revoked_key_id,omitempty"`
	FeatureLevel   uint32              `json:"feature_level,omitempty"`
}

// ApplyResult is returned from FSM.Apply for every committed Raft log entry.
type ApplyResult struct {
	MutationSeq uint64
	Generation  uint64
	Changed     bool
	AgentReg    store.AgentRegRecord
	Err         error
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
	NodeID           string
	StateDir         string
	ClusterBind      string
	ClusterAdvertise string
	ClusterTLS       *tls.Config
	InmemTransport   raft.Transport // optional test-only override
	Store            *store.Store
	Health           *health.State
	OnStateChange    func()
	Logger           *slog.Logger
}

// Node wraps embedded hashicorp/raft, custom bbolt raft.db, external snapshots,
// and our deterministic state.db FSM.
type Node struct {
	cfg       Config
	raft      *raft.Raft
	raftStore *BoltRaftStore
	snapStore raft.SnapshotStore
	transport raft.Transport
	fsm       *fsm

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

	rStore, err := OpenBoltRaftStore(filepath.Join(cfg.StateDir, "raft.db"))
	if err != nil {
		return nil, err
	}

	snapDir := filepath.Join(cfg.StateDir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		_ = rStore.Close()
		return nil, err
	}
	snapStore, err := raft.NewFileSnapshotStore(snapDir, 3, io.Discard)
	if err != nil {
		_ = rStore.Close()
		return nil, err
	}

	var trans raft.Transport
	if cfg.InmemTransport != nil {
		trans = cfg.InmemTransport
	} else if cfg.ClusterBind != "" && cfg.ClusterTLS != nil {
		sl, err := NewMTLSStreamLayer(cfg.ClusterBind, cfg.ClusterAdvertise, cfg.ClusterTLS)
		if err != nil {
			_ = rStore.Close()
			return nil, fmt.Errorf("cluster mTLS stream layer: %w", err)
		}
		trans = raft.NewNetworkTransport(sl, 4, 10*time.Second, io.Discard)
	} else {
		_, trans = raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))
	}

	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.SnapshotThreshold = 2048
	rc.TrailingLogs = 256
	rc.SnapshotInterval = 2 * time.Minute
	rc.LogOutput = io.Discard
	if cfg.InmemTransport != nil {
		rc.HeartbeatTimeout = 150 * time.Millisecond
		rc.ElectionTimeout = 150 * time.Millisecond
		rc.LeaderLeaseTimeout = 100 * time.Millisecond
	}

	f := &fsm{
		store:         cfg.Store,
		health:        cfg.Health,
		onStateChange: cfg.OnStateChange,
	}

	r, err := raft.NewRaft(rc, f, rStore, rStore, snapStore, trans)
	if err != nil {
		_ = rStore.Close()
		return nil, fmt.Errorf("raft.NewRaft: %w", err)
	}

	n := &Node{
		cfg:       cfg,
		raft:      r,
		raftStore: rStore,
		snapStore: snapStore,
		transport: trans,
		fsm:       f,
	}

	// Enforce startup HWM check.
	if _, err := cfg.Store.CheckAndUpdateHWM(); err != nil && cfg.Health != nil {
		cfg.Health.SetSafeMode("hwm_violation", err.Error())
	}

	return n, nil
}

// Bootstrap initializes a fresh single-node Raft cluster with a new cluster_epoch.
func (n *Node) Bootstrap(ctx context.Context) (string, error) {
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

// RecoverCluster forces single-node cluster recovery from local state and
// enters safe mode until CompleteRecovery is invoked.
func (n *Node) RecoverCluster(ctx context.Context) (string, error) {
	if n.cfg.Health != nil {
		n.cfg.Health.SetSafeMode("recovery_pending", "cluster recovered; run cp recovery-complete after verifying state")
	}
	_ = n.cfg.Store.SetLocalFlag(store.LocalKeyRecoveryPending, true)
	meta, err := n.cfg.Store.Meta()
	if err != nil {
		return "", err
	}
	return meta.ClusterEpoch, nil
}

// WaitForLeader blocks until a leader is elected or timeout/ctx expires.
func (n *Node) WaitForLeader(ctx context.Context, timeout time.Duration) error {
	dl := time.NewTimer(timeout)
	defer dl.Stop()
	tk := time.NewTicker(25 * time.Millisecond)
	defer tk.Stop()
	for {
		addr, id := n.raft.LeaderWithID()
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
	return n.raft.State() == raft.Leader
}

// LeaderAddress returns the current leader's (id, address).
func (n *Node) LeaderAddress() (string, string) {
	addr, id := n.raft.LeaderWithID()
	return string(id), string(addr)
}

// Apply proposes cmd through Raft consensus and returns the deterministic ApplyResult.
func (n *Node) Apply(ctx context.Context, cmd Command) (ApplyResult, error) {
	if !n.IsLeader() {
		lid, laddr := n.LeaderAddress()
		return ApplyResult{}, fmt.Errorf("not leader (leader=%s addr=%s)", lid, laddr)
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
	f := n.raft.Apply(raw, timeout)
	if err := f.Error(); err != nil {
		return ApplyResult{}, err
	}
	res, ok := f.Response().(ApplyResult)
	if !ok {
		return ApplyResult{}, errors.New("unexpected FSM response type")
	}
	return res, nil
}

// Barrier waits until all committed log entries up to now have been applied locally.
func (n *Node) Barrier(timeout time.Duration) error {
	return n.raft.Barrier(timeout).Error()
}

// JoinVoter adds nodeID at address as a voting member of the Raft cluster.
func (n *Node) JoinVoter(nodeID, address string) error {
	return n.raft.AddVoter(raft.ServerID(nodeID), raft.ServerAddress(address), 0, 10*time.Second).Error()
}

// RemoveServer removes nodeID from the Raft cluster.
func (n *Node) RemoveServer(nodeID string) error {
	return n.raft.RemoveServer(raft.ServerID(nodeID), 0, 10*time.Second).Error()
}

// TransferLeadership hands leadership to targetNodeID (or any eligible peer if empty).
func (n *Node) TransferLeadership(targetNodeID string) error {
	if targetNodeID == "" {
		return n.raft.LeadershipTransfer().Error()
	}
	cfgFut := n.raft.GetConfiguration()
	if err := cfgFut.Error(); err != nil {
		return err
	}
	for _, s := range cfgFut.Configuration().Servers {
		if string(s.ID) == targetNodeID {
			return n.raft.LeadershipTransferToServer(s.ID, s.Address).Error()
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
	fut := n.raft.Snapshot()
	if err := fut.Error(); err != nil {
		return 0, err
	}
	return n.raft.AppliedIndex(), nil
}

// Status returns a complete StatusView snapshot.
func (n *Node) Status() StatusView {
	laddr, lid := n.raft.LeaderWithID()
	meta, _ := n.cfg.Store.Meta()
	sv := StatusView{
		NodeID:        n.cfg.NodeID,
		RaftState:     n.raft.State().String(),
		LeaderID:      string(lid),
		LeaderAddress: string(laddr),
		LastIndex:     n.raft.LastIndex(),
		AppliedIndex:  n.raft.AppliedIndex(),
		ClusterEpoch:  meta.ClusterEpoch,
		FeatureLevel:  meta.FeatureLevel,
	}
	if cfgFut := n.raft.GetConfiguration(); cfgFut.Error() == nil {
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

// Shutdown cleanly stops the Raft node and closes raft.db.
func (n *Node) Shutdown() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	n.mu.Unlock()

	err := n.raft.Shutdown().Error()
	_ = n.raftStore.Close()
	return err
}

// fsm implements raft.FSM deterministically against state.db.
type fsm struct {
	store         *store.Store
	health        *health.State
	onStateChange func()
}

func (f *fsm) Apply(log *raft.Log) any {
	var cmd Command
	if err := json.Unmarshal(log.Data, &cmd); err != nil {
		return ApplyResult{Err: fmt.Errorf("unmarshal fsm command: %w", err)}
	}
	var res ApplyResult
	err := f.store.Update(func(tx *bolt.Tx) error {
		mb := tx.Bucket(store.BucketMeta)
		cb := tx.Bucket(store.BucketConfigs)
		_ = store.PutU64(mb, store.KeyAppliedIndex, log.Index)

		switch cmd.Type {
		case CmdSetClusterEpoch:
			if mb.Get([]byte(store.KeyClusterEpoch)) == nil {
				if err := mb.Put([]byte(store.KeyClusterEpoch), []byte(cmd.ClusterEpoch)); err != nil {
					return err
				}
				res.Changed = true
			}
			res.MutationSeq = bumpMutationSeq(mb)
			return nil

		case CmdApplyMesh:
			curGen := store.GetU64(mb, store.KeyMeshGen)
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
			return nil

		case CmdApplyInventory:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			inv, err := config.ParseInventory(cmd.InventoryYAML)
			if err != nil {
				res.Err = err
				return nil
			}
			for aid := range inv.Agents {
				if _, err := store.EnsureRegisteredTx(tx, aid); err != nil {
					return err
				}
			}
			srcName := cmd.Source
			if srcName == "" {
				srcName = "default"
			}
			srcBytes := cmd.SourceYAML
			if len(srcBytes) == 0 {
				srcBytes = cmd.InventoryYAML
			}
			sb := tx.Bucket(store.BucketInventorySources)
			curYAML := cb.Get([]byte(store.KeyInventoryYAML))
			curSrc := sb.Get([]byte(srcName))
			if string(curYAML) == string(cmd.InventoryYAML) && string(curSrc) == string(srcBytes) {
				res.Generation = curGen
				res.MutationSeq = store.GetU64(mb, store.KeyMutationSeq)
				res.Changed = false
				return nil
			}
			if err := sb.Put([]byte(srcName), srcBytes); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := cb.Put([]byte(store.KeyInventoryYAML), cmd.InventoryYAML); err != nil {
				return err
			}
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return nil

		case CmdDeleteInvSource:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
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
			if err := sb.Delete([]byte(cmd.Source)); err != nil {
				return err
			}
			if err := cb.Put([]byte(store.KeyInventoryYAML), cmd.InventoryYAML); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return nil

		case CmdDeleteAgent:
			curGen := store.GetU64(mb, store.KeyInventoryGen)
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			if cmd.Source != "" && len(cmd.SourceYAML) > 0 {
				if err := tx.Bucket(store.BucketInventorySources).Put([]byte(cmd.Source), cmd.SourceYAML); err != nil {
					return err
				}
			}
			if err := cb.Put([]byte(store.KeyInventoryYAML), cmd.InventoryYAML); err != nil {
				return err
			}
			newGen := curGen + 1
			if err := store.PutU64(mb, store.KeyInventoryGen, newGen); err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return nil

		case CmdRotatePSK:
			curGen := store.GetU64(mb, store.KeyPSKGen)
			if cmd.ExpectedGen != nil && *cmd.ExpectedGen != curGen {
				res.Err = fmt.Errorf("psk generation conflict: expected %d, current %d", *cmd.ExpectedGen, curGen)
				return nil
			}
			if cmd.NewPSK == nil {
				res.Err = errors.New("missing NewPSK")
				return nil
			}
			newGen, err := store.ApplyRotatePSKTx(tx, *cmd.NewPSK)
			if err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return nil

		case CmdEmergencyRevokePSK:
			if cmd.NewPSK == nil {
				res.Err = errors.New("missing replacement NewPSK")
				return nil
			}
			newGen, err := store.ApplyEmergencyRevokePSKTx(tx, cmd.RevokedKeyID, *cmd.NewPSK)
			if err != nil {
				return err
			}
			res.Generation = newGen
			res.MutationSeq = bumpMutationSeq(mb)
			res.Changed = true
			return nil

		case CmdUpgradeFeature:
			cur := uint32(store.GetU64(mb, store.KeyFeatureLevel))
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
			return nil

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
			return nil

		default:
			res.Err = fmt.Errorf("unknown fsm command %q", cmd.Type)
			return nil
		}
	})
	if err != nil {
		return ApplyResult{Err: err}
	}
	if _, hwmErr := f.store.CheckAndUpdateHWM(); hwmErr != nil && f.health != nil {
		f.health.SetSafeMode("hwm_violation", hwmErr.Error())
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
	if _, hwmErr := f.store.CheckAndUpdateHWM(); hwmErr != nil && f.health != nil {
		f.health.SetSafeMode("hwm_violation", hwmErr.Error())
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
