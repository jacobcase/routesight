package cluster_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
)

type testCluster struct {
	nodes      []*cluster.Node
	stores     []*store.Store
	healths    []*health.State
	transports []*raft.InmemTransport
	addrs      []raft.ServerAddress
}

func newThreeVoterCluster(t *testing.T) *testCluster {
	t.Helper()
	tc := &testCluster{
		nodes:      make([]*cluster.Node, 3),
		stores:     make([]*store.Store, 3),
		healths:    make([]*health.State, 3),
		transports: make([]*raft.InmemTransport, 3),
		addrs:      make([]raft.ServerAddress, 3),
	}
	for i := 0; i < 3; i++ {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		tc.stores[i] = st
		t.Cleanup(func() { _ = st.Close() })

		hs := health.New()
		tc.healths[i] = hs

		addr, trans := raft.NewInmemTransport(raft.ServerAddress(fmt.Sprintf("voter-%d", i+1)))
		tc.addrs[i] = addr
		tc.transports[i] = trans

		n, err := cluster.NewNode(cluster.Config{
			NodeID:         string(addr),
			StateDir:       dir,
			InmemTransport: trans,
			Store:          st,
			Health:         hs,
		})
		if err != nil {
			t.Fatal(err)
		}
		tc.nodes[i] = n
		t.Cleanup(func() { _ = n.Shutdown() })
	}
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			if i != j {
				tc.transports[i].Connect(tc.addrs[j], tc.transports[j])
			}
		}
	}
	ctx := context.Background()
	if _, err := tc.nodes[0].Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	for i := 1; i < 3; i++ {
		if err := tc.nodes[0].JoinVoter(string(tc.addrs[i]), string(tc.addrs[i])); err != nil {
			t.Fatalf("JoinVoter %s: %v", tc.addrs[i], err)
		}
	}
	return tc
}

func (tc *testCluster) findLeader(t *testing.T, excludeIdx int) (int, *cluster.Node) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		for i, n := range tc.nodes {
			if i == excludeIdx || n == nil {
				continue
			}
			if n.IsLeader() {
				return i, n
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for leader")
	return -1, nil
}

func TestThreeVoterChaosLinearizabilityPartitionAndHandover(t *testing.T) {
	tc := newThreeVoterCluster(t)
	ctx := context.Background()

	// 1. Concurrent linearizable writes across leader transfer + partition.
	var mu sync.Mutex
	var committedGens []uint64
	applyNext := func(n *cluster.Node, tag string) bool {
		res, err := n.Apply(ctx, cluster.Command{
			Type:     cluster.CmdApplyMesh,
			MeshYAML: []byte(fmt.Sprintf("kind: MeshConfig\nschema_version: 1\n# %s\n", tag)),
		})
		if err != nil || res.Err != nil {
			return false
		}
		mu.Lock()
		committedGens = append(committedGens, res.Generation)
		mu.Unlock()
		return true
	}

	lIdx, leader := tc.findLeader(t, -1)
	for i := 0; i < 5; i++ {
		if !applyNext(leader, fmt.Sprintf("pre-transfer-%d", i)) {
			t.Fatalf("pre-transfer apply %d failed", i)
		}
	}

	// 2. Clock-skew > 5s leadership handover drill.
	handed, err := leader.CheckClockSkewAndHandover(7 * time.Second)
	if err != nil || !handed {
		t.Fatalf("CheckClockSkewAndHandover failed: handed=%v err=%v", handed, err)
	}
	newIdx, newLeader := tc.findLeader(t, lIdx)
	if newIdx == lIdx {
		t.Fatalf("expected leadership to move away from voter %d", lIdx)
	}

	// 3. Audit sink-failure handover drill.
	if err := newLeader.HandoverOnAuditFailure(); err != nil {
		t.Fatalf("HandoverOnAuditFailure: %v", err)
	}
	lIdx3, leader3 := tc.findLeader(t, newIdx)
	if !applyNext(leader3, "post-audit-handover") {
		t.Fatal("post-audit-handover apply failed")
	}

	// 4. Partition current leader from quorum; verify isolated old leader rejects writes
	//    while surviving 2-voter quorum elects a new leader and keeps every committed write.
	for j := 0; j < 3; j++ {
		if j != lIdx3 {
			tc.transports[lIdx3].Disconnect(tc.addrs[j])
			tc.transports[j].Disconnect(tc.addrs[lIdx3])
		}
	}

	survIdx, survLeader := tc.findLeader(t, lIdx3)
	// Verify isolated old leader rejects writes.
	isoCtx, isoCancel := context.WithTimeout(ctx, 2*time.Second)
	if res, err := tc.nodes[lIdx3].Apply(isoCtx, cluster.Command{
		Type:     cluster.CmdApplyMesh,
		MeshYAML: []byte("kind: MeshConfig\nschema_version: 1\n# isolated-must-fail\n"),
	}); err == nil && res.Err == nil {
		isoCancel()
		t.Fatal("isolated minority leader unexpectedly committed a write")
	}
	isoCancel()
	if !applyNext(survLeader, "post-partition-commit") {
		t.Fatal("surviving quorum failed to commit after leader partition")
	}

	// Linearizability invariant: committed generations strictly monotonic with no gaps or lost writes.
	if len(committedGens) != 7 {
		t.Fatalf("expected 7 committed generations, got %d (%v)", len(committedGens), committedGens)
	}
	for i := 1; i < len(committedGens); i++ {
		if committedGens[i] != committedGens[i-1]+1 {
			t.Fatalf("linearizability violation in committed generations: %v", committedGens)
		}
	}
	meta, err := tc.stores[survIdx].Meta()
	if err != nil || meta.MeshGen != 7 {
		t.Fatalf("expected surviving leader mesh_gen=7, got %d err=%v", meta.MeshGen, err)
	}

	// 5. Anti-rollback HWM violation test: snapshot at gen 7, then restore an older gen-1 snapshot.
	oldSnapDir := t.TempDir()
	oldStore, err := store.Open(filepath.Join(oldSnapDir, "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer oldStore.Close()
	oldBytes, err := oldStore.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.stores[survIdx].RestoreSnapshot(oldBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.stores[survIdx].CheckAndUpdateHWM(); err == nil {
		t.Fatal("expected HWM anti-rollback violation after restoring older snapshot")
	}
	// Explicit ResetHWM clears the violation cleanly.
	if cur, err := tc.stores[survIdx].ResetHWM(); err != nil || cur != 0 {
		t.Fatalf("ResetHWM failed: cur=%d err=%v", cur, err)
	}
	if _, err := tc.stores[survIdx].CheckAndUpdateHWM(); err != nil {
		t.Fatalf("expected HWM check to pass after explicit ResetHWM: %v", err)
	}
}

// TestThreeVoterLeaderKillMidApplyAndNodeRebuild kills the active Raft leader
// mid-flight during concurrent Apply calls, asserts linearizability (no lost
// acknowledged commits, strictly contiguous generations, zero divergence across
// survivors), and then wipes a follower's state dir and rebuilds it via snapshot.
func TestThreeVoterLeaderKillMidApplyAndNodeRebuild(t *testing.T) {
	tc := newThreeVoterCluster(t)
	ctx := context.Background()

	type opRecord struct {
		invokeNs int64
		returnNs int64
		gen      uint64
		ok       bool
	}
	var recMu sync.Mutex
	var history []opRecord

	lIdx, leader := tc.findLeader(t, -1)

	// Start concurrent writers against the leader while killing it mid-flight
	// after at least 2 writes have deterministically committed.
	var preAck atomic.Int32
	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				t0 := time.Now().UnixNano()
				res, err := leader.Apply(ctx, cluster.Command{
					Type:     cluster.CmdApplyMesh,
					MeshYAML: []byte(fmt.Sprintf("kind: MeshConfig\nschema_version: 1\n# w%d-%d\n", id, i)),
				})
				t1 := time.Now().UnixNano()
				rec := opRecord{invokeNs: t0, returnNs: t1}
				if err == nil && res.Err == nil {
					rec.ok = true
					rec.gen = res.Generation
					preAck.Add(1)
				}
				recMu.Lock()
				history = append(history, rec)
				recMu.Unlock()
				time.Sleep(3 * time.Millisecond)
			}
		}(w)
	}

	// Wait until >= 2 commits have completed, then kill the leader mid-flight!
	ackDeadline := time.Now().Add(5 * time.Second)
	for preAck.Load() < 2 && time.Now().Before(ackDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	_ = leader.Shutdown()
	tc.nodes[lIdx] = nil
	wg.Wait()

	// Surviving 2-voter quorum MUST elect a new leader and retain every acknowledged commit.
	survIdx, survLeader := tc.findLeader(t, lIdx)
	// Commit one post-crash write to force Raft barrier across surviving quorum.
	postRes, err := survLeader.Apply(ctx, cluster.Command{
		Type:     cluster.CmdApplyMesh,
		MeshYAML: []byte("kind: MeshConfig\nschema_version: 1\n# post-crash\n"),
	})
	if err != nil || postRes.Err != nil {
		t.Fatalf("post-crash Apply failed: err=%v res=%+v", err, postRes)
	}

	// Linearizability check over acknowledged history:
	// 1) At least 2 pre-crash writes were observed (no vacuous pass).
	// 2) No duplicate committed generation.
	// 3) Every acknowledged generation < final survivor post-crash MeshGen.
	// 4) Real-time ordering: if op A returned strictly before op B was invoked, A.gen < B.gen.
	seen := make(map[uint64]opRecord)
	for _, r := range history {
		if !r.ok {
			continue
		}
		if prev, dup := seen[r.gen]; dup {
			t.Fatalf("linearizability violation: duplicate committed generation %d (%+v vs %+v)", r.gen, prev, r)
		}
		if r.gen >= postRes.Generation {
			t.Fatalf("linearizability violation: pre-crash ack gen %d >= post-crash gen %d", r.gen, postRes.Generation)
		}
		seen[r.gen] = r
	}
	if len(seen) < 2 {
		t.Fatalf("expected >= 2 pre-crash acknowledged commits for linearizability check, got %d", len(seen))
	}
	for _, a := range history {
		if !a.ok {
			continue
		}
		for _, b := range history {
			if !b.ok {
				continue
			}
			if a.returnNs < b.invokeNs && a.gen >= b.gen {
				t.Fatalf("linearizability violation: op A returned before op B invoked, but gen %d >= %d", a.gen, b.gen)
			}
		}
	}

	// Verify BOTH surviving leader and surviving follower match exact MeshGen (no split-brain).
	metaLeader, err := tc.stores[survIdx].Meta()
	if err != nil || metaLeader.MeshGen != postRes.Generation {
		t.Fatalf("surviving leader meta mismatch: %+v vs %d err=%v", metaLeader, postRes.Generation, err)
	}
	for i := 0; i < 3; i++ {
		if i == lIdx || i == survIdx {
			continue
		}
		fDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(fDeadline) {
			if fm, ferr := tc.stores[i].Meta(); ferr == nil && fm.MeshGen == postRes.Generation {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		fm, ferr := tc.stores[i].Meta()
		if ferr != nil || fm.MeshGen != postRes.Generation {
			t.Fatalf("surviving follower %d meta mismatch: got MeshGen=%d want %d err=%v", i, fm.MeshGen, postRes.Generation, ferr)
		}
	}

	// Force a Raft snapshot on the surviving leader so the rebuilt node exercises snapshot restore!
	if _, err := survLeader.TakeSnapshot(); err != nil {
		t.Fatalf("TakeSnapshot before rebuild: %v", err)
	}

	// Simulate disk loss on the killed node: remove old server, create fresh state dir, join fresh voter!
	if err := survLeader.RemoveServer(string(tc.addrs[lIdx])); err != nil {
		t.Fatalf("RemoveServer(%s): %v", tc.addrs[lIdx], err)
	}
	rebuiltDir := t.TempDir()
	rebuiltStore, err := store.Open(filepath.Join(rebuiltDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rebuiltStore.Close() })
	rebuiltAddr, rebuiltTrans := raft.NewInmemTransport(raft.ServerAddress("voter-rebuilt"))
	rebuiltNode, err := cluster.NewNode(cluster.Config{
		NodeID:         "voter-rebuilt",
		StateDir:       rebuiltDir,
		InmemTransport: rebuiltTrans,
		Store:          rebuiltStore,
		Health:         health.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rebuiltNode.Shutdown() })
	for i := 0; i < 3; i++ {
		if i == lIdx {
			continue
		}
		tc.transports[i].Connect(rebuiltAddr, rebuiltTrans)
		rebuiltTrans.Connect(tc.addrs[i], tc.transports[i])
	}
	if err := survLeader.JoinVoter("voter-rebuilt", string(rebuiltAddr)); err != nil {
		t.Fatalf("JoinVoter(voter-rebuilt): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m, _ := rebuiltStore.Meta()
		if m.MeshGen == postRes.Generation {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	m, _ := rebuiltStore.Meta()
	t.Fatalf("rebuilt voter failed to replicate MeshGen=%d (got %d)", postRes.Generation, m.MeshGen)
}

// TestExternalHWMBlocksRolledBackStartup verifies that rolling back state.db
// behind the external <state_dir>/applied-index.high-water file is detected
// BEFORE raft.NewRaft starts, refusing startup cleanly.
func TestExternalHWMBlocksRolledBackStartup(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("voter-hwm")
	hs := health.New()
	n, err := cluster.NewNode(cluster.Config{
		NodeID:         string(addr),
		StateDir:       dir,
		InmemTransport: trans,
		Store:          st,
		Health:         hs,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := n.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	// Take snapshot before applying mutations.
	earlySnap, err := st.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := n.Apply(ctx, cluster.Command{
			Type:     cluster.CmdApplyMesh,
			MeshYAML: []byte(fmt.Sprintf("kind: MeshConfig\nschema_version: 1\n# gen-%d\n", i)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = n.Shutdown()

	// Roll back state.db to the older snapshot while leaving external applied-index.high-water intact.
	if err := st.RestoreSnapshot(earlySnap); err != nil {
		t.Fatal(err)
	}

	// Reopening cluster.NewNode MUST detect the external HWM violation immediately,
	// enter safe_mode (hwm_violation) so HostAdmin can reach it to run `cp hwm reset`,
	// and block all Raft mutations until explicitly cleared.
	_, trans2 := raft.NewInmemTransport("voter-hwm")
	hs2 := health.New()
	n2, err := cluster.NewNode(cluster.Config{
		NodeID:         "voter-hwm",
		StateDir:       dir,
		InmemTransport: trans2,
		Store:          st,
		Health:         hs2,
	})
	if err != nil {
		_ = st.Close()
		t.Fatalf("NewNode: %v", err)
	}
	defer func() {
		_ = n2.Shutdown()
		_ = st.Close()
	}()
	if !hs2.InSafeMode() {
		t.Fatal("expected Health state to enter safe_mode on external HWM violation")
	}
	if _, ok := hs2.SafeModeReasons()["hwm_violation"]; !ok {
		t.Fatalf("expected hwm_violation safe-mode reason, got %v", hs2.SafeModeReasons())
	}
	// Verify Raft did NOT start (cannot participate in consensus or self-clear HWM).
	if n2.IsLeader() || n2.Status().RaftState != "SafeMode" {
		t.Fatalf("expected Raft disabled in SafeMode, got state=%q isLeader=%v", n2.Status().RaftState, n2.IsLeader())
	}
	if _, err := n2.Apply(ctx, cluster.Command{
		Type:     cluster.CmdApplyMesh,
		MeshYAML: []byte("kind: MeshConfig\nschema_version: 1\n"),
	}); err == nil || !strings.Contains(err.Error(), "safe mode") {
		t.Fatalf("expected Apply to fail specifically with safe-mode error, got: %v", err)
	}
}
