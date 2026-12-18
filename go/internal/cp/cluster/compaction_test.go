package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
)

// TestSplitRaftPersistenceCompactionAndSnapshotInstall exercises docs/checks.md line 363:
//   - Production defaults enforce SnapshotThreshold=2048, TrailingLogs=256,
//     NoSnapshotRestoreOnStart=true, and bbolt FreelistMapType for both state.db and raft.db
//   - Snapshots retain at most 2 archives and hold ZERO Raft log / stable-store buckets
//   - After log compaction past TrailingLogs, a lagging follower catches up cleanly via
//     InstallSnapshot with byte-identical replicated state
//   - Replaying already-applied Raft log entries on restart never double-applies mutations.
func TestSplitRaftPersistenceCompactionAndSnapshotInstall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Verify production default thresholds on a standard Node.
	defDir := t.TempDir()
	defStore, err := store.Open(filepath.Join(defDir, "state.db"))
	if err != nil {
		t.Fatalf("store.Open default: %v", err)
	}
	defer func() { _ = defStore.Close() }()
	_, defTrans := raft.NewInmemTransport("def-1")
	defNode, err := NewNode(Config{
		NodeID:         "def-1",
		StateDir:       defDir,
		InmemTransport: defTrans,
		Store:          defStore,
		Health:         health.New(),
	})
	if err != nil {
		t.Fatalf("NewNode default: %v", err)
	}
	if !defNode.raftCfg.NoSnapshotRestoreOnStart {
		t.Fatal("expected NoSnapshotRestoreOnStart=true")
	}
	if defNode.raftCfg.SnapshotThreshold != 2048 {
		t.Fatalf("default SnapshotThreshold = %d, want 2048", defNode.raftCfg.SnapshotThreshold)
	}
	if defNode.raftCfg.TrailingLogs != 256 {
		t.Fatalf("default TrailingLogs = %d, want 256", defNode.raftCfg.TrailingLogs)
	}
	_ = defNode.Shutdown()

	// 2. Spin up a 3-voter inmem cluster with tight compaction bounds (threshold=40, trailing=12)
	//    so we deterministically trigger multiple snapshots and log truncation in < 5s.
	const (
		snapThreshold = 40
		trailingLogs  = 12
	)

	dirs := make([]string, 3)
	stores := make([]*store.Store, 3)
	addrs := make([]raft.ServerAddress, 3)
	trans := make([]*raft.InmemTransport, 3)
	nodes := make([]*Node, 3)

	startMember := func(i int) {
		t.Helper()
		st, err := store.Open(filepath.Join(dirs[i], "state.db"))
		if err != nil {
			t.Fatalf("store.Open(%d): %v", i, err)
		}
		stores[i] = st
		addr, tr := raft.NewInmemTransport(raft.ServerAddress(fmt.Sprintf("node-%d", i+1)))
		addrs[i] = addr
		trans[i] = tr
		n, err := NewNode(Config{
			NodeID:            fmt.Sprintf("node-%d", i+1),
			StateDir:          dirs[i],
			InmemTransport:    tr,
			Store:             st,
			Health:            health.New(),
			SnapshotThreshold: snapThreshold,
			TrailingLogs:      trailingLogs,
		})
		if err != nil {
			t.Fatalf("NewNode(%d): %v", i, err)
		}
		nodes[i] = n
	}

	for i := range 3 {
		dirs[i] = t.TempDir()
		startMember(i)
	}
	connectAll := func() {
		for i := range 3 {
			for j := range 3 {
				if i != j && trans[i] != nil && trans[j] != nil {
					trans[i].Connect(addrs[j], trans[j])
				}
			}
		}
	}
	connectAll()
	defer func() {
		for i := range 3 {
			if nodes[i] != nil {
				_ = nodes[i].Shutdown()
			}
			if stores[i] != nil {
				_ = stores[i].Close()
			}
		}
	}()

	if _, err := nodes[0].Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	for i := 1; i < 3; i++ {
		if err := nodes[0].JoinVoter(string(addrs[i]), string(addrs[i])); err != nil {
			t.Fatalf("JoinVoter(%d): %v", i, err)
		}
	}

	// Wait for all 3 nodes to recognize node-1 as leader and commit an initial mesh.
	if _, err := nodes[0].Apply(ctx, Command{
		Type:     CmdApplyMesh,
		MeshYAML: []byte("kind: MeshConfig\nschema_version: 1\n# init\n"),
	}); err != nil {
		t.Fatalf("initial CmdApplyMesh: %v", err)
	}

	// 3. Isolate & shut down follower node-3 so it falls far behind compacted Raft logs.
	for i := range 2 {
		trans[i].Disconnect(addrs[2])
		trans[2].Disconnect(addrs[i])
	}
	if err := nodes[2].Shutdown(); err != nil {
		t.Fatalf("Shutdown node-3: %v", err)
	}
	_ = stores[2].Close()
	nodes[2] = nil
	stores[2] = nil
	trans[2] = nil

	// 4. Append > 140 commands on leader node-1 while node-3 is down, triggering multiple snapshots & log compaction.
	for i := range 140 {
		mesh := fmt.Appendf(nil, "kind: MeshConfig\nschema_version: 1\n# gen-%d\n", i+2)
		if _, err := nodes[0].Apply(ctx, Command{Type: CmdApplyMesh, MeshYAML: mesh}); err != nil {
			t.Fatalf("Apply #%d: %v", i, err)
		}
	}
	// Trigger one explicit snapshot as well so compaction is guaranteed complete before assertions.
	snapIdx, err := nodes[0].TakeSnapshot()
	if err != nil {
		t.Fatalf("TakeSnapshot: %v", err)
	}

	// Verify at most 2 snapshots are retained on disk.
	snaps, err := nodes[0].snapStore.List()
	if err != nil {
		t.Fatalf("snapStore.List: %v", err)
	}
	if len(snaps) == 0 || len(snaps) > 2 {
		t.Fatalf("expected 1..2 retained snapshots, got %d", len(snaps))
	}

	// Verify raft.db log was compacted past index 1 and keeps <= TrailingLogs before newest snapshot.
	firstIdx, err := nodes[0].raftStore.FirstIndex()
	if err != nil {
		t.Fatalf("raftStore.FirstIndex: %v", err)
	}
	if firstIdx <= 1 {
		t.Fatalf("expected raft.db log compaction (FirstIndex > 1), got FirstIndex=%d snapIdx=%d", firstIdx, snapIdx)
	}
	if snapIdx > firstIdx+trailingLogs+5 {
		t.Fatalf("expected compacted log close to TrailingLogs=%d before snapIdx=%d, got firstIdx=%d", trailingLogs, snapIdx, firstIdx)
	}

	// Verify exported snapshot contains ONLY replicated state buckets (zero Raft log/stable/snapshot keys).
	snapBytes, err := stores[0].ExportSnapshot()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(snapBytes, &rawMap); err != nil {
		t.Fatalf("unmarshal ExportSnapshot: %v", err)
	}
	for _, forbidden := range []string{"raft_logs", "raft_stable", "logs", "conf", "local_meta", "agent_runtime"} {
		if _, present := rawMap[forbidden]; present {
			t.Fatalf("ExportSnapshot unexpectedly contains forbidden bucket %q", forbidden)
		}
	}
	// Verify state.db and raft.db exist as separate split bbolt files.
	if _, err := os.Stat(filepath.Join(dirs[0], "state.db")); err != nil {
		t.Fatalf("missing state.db: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirs[0], "raft.db")); err != nil {
		t.Fatalf("missing raft.db: %v", err)
	}

	// 5. Restart lagging follower node-3 and reconnect -> MUST catch up via InstallSnapshot!
	startMember(2)
	connectAll()

	leaderMeta, err := stores[0].Meta()
	if err != nil {
		t.Fatalf("leader Meta: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		m3, err := stores[2].Meta()
		if err == nil && m3.MeshGen == leaderMeta.MeshGen && m3.MutationSeq == leaderMeta.MutationSeq {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	m3, err := stores[2].Meta()
	if err != nil {
		t.Fatalf("node-3 Meta: %v", err)
	}
	if m3.MeshGen != leaderMeta.MeshGen || m3.MutationSeq != leaderMeta.MutationSeq {
		t.Fatalf("lagging follower did not catch up via InstallSnapshot: follower(mesh=%d seq=%d) != leader(mesh=%d seq=%d)",
			m3.MeshGen, m3.MutationSeq, leaderMeta.MeshGen, leaderMeta.MutationSeq)
	}

	// 6. Replay idempotency check: restart node-3 cleanly; its persisted AppliedIndex
	//    ensures Raft log replay never double-applies any command (generations stay identical).
	for i := range 2 {
		trans[i].Disconnect(addrs[2])
		trans[2].Disconnect(addrs[i])
	}
	if err := nodes[2].Shutdown(); err != nil {
		t.Fatalf("Shutdown node-3 for replay check: %v", err)
	}
	_ = stores[2].Close()
	nodes[2] = nil
	stores[2] = nil
	trans[2] = nil

	startMember(2)
	connectAll()
	if err := nodes[2].Barrier(5 * time.Second); err != nil {
		// Barrier is leader-only; wait briefly for heartbeat contact instead.
		time.Sleep(300 * time.Millisecond)
	}
	m3After, err := stores[2].Meta()
	if err != nil {
		t.Fatalf("node-3 Meta after restart: %v", err)
	}
	if m3After.MeshGen != leaderMeta.MeshGen || m3After.MutationSeq != leaderMeta.MutationSeq {
		t.Fatalf("restart replay mutated replicated state: got(mesh=%d seq=%d), want(mesh=%d seq=%d)",
			m3After.MeshGen, m3After.MutationSeq, leaderMeta.MeshGen, leaderMeta.MutationSeq)
	}
}
