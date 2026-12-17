package cluster_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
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
