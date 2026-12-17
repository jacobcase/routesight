package cluster_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
)

func TestThreeNodeRaftReplicationAndFailover(t *testing.T) {
	ctx := context.Background()
	nodes := make([]*cluster.Node, 3)
	stores := make([]*store.Store, 3)
	transports := make([]*raft.InmemTransport, 3)
	addrs := make([]raft.ServerAddress, 3)

	for i := 0; i < 3; i++ {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = st
		defer st.Close()

		addr, trans := raft.NewInmemTransport(raft.ServerAddress("node-" + string(rune('1'+i))))
		addrs[i] = addr
		transports[i] = trans

		n, err := cluster.NewNode(cluster.Config{
			NodeID:         string(addr),
			StateDir:       dir,
			InmemTransport: trans,
			Store:          st,
			Health:         health.New(),
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = n
		defer n.Shutdown()
	}

	// Wire full mesh of in-memory Raft transports.
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			if i != j {
				transports[i].Connect(addrs[j], transports[j])
			}
		}
	}

	// Bootstrap node-1 and join node-2 + node-3 as voters.
	epoch, err := nodes[0].Bootstrap(ctx)
	if err != nil || epoch == "" {
		t.Fatalf("Bootstrap: epoch=%q err=%v", epoch, err)
	}
	for i := 1; i < 3; i++ {
		if err := nodes[0].JoinVoter(string(addrs[i]), string(addrs[i])); err != nil {
			t.Fatalf("JoinVoter %s: %v", addrs[i], err)
		}
	}

	// Replicate a MeshConfig apply through the 3-node cluster.
	meshBytes := []byte("kind: MeshConfig\nschema_version: 1\n")
	res, err := nodes[0].Apply(ctx, cluster.Command{
		Type:     cluster.CmdApplyMesh,
		MeshYAML: meshBytes,
	})
	if err != nil || res.Err != nil || res.Generation != 1 {
		t.Fatalf("Apply mesh failed: res=%+v err=%v", res, err)
	}

	// Wait for followers to apply.
	deadline := time.Now().Add(3 * time.Second)
	for i := 1; i < 3; i++ {
		for time.Now().Before(deadline) {
			meta, _ := stores[i].Meta()
			if meta.MeshGen == 1 && meta.ClusterEpoch == epoch {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		meta, _ := stores[i].Meta()
		if meta.MeshGen != 1 || meta.ClusterEpoch != epoch {
			t.Fatalf("follower %d did not replicate mesh_gen=1 epoch=%s (got gen=%d epoch=%s)", i+1, epoch, meta.MeshGen, meta.ClusterEpoch)
		}
	}

	// Shut down leader node-1 and verify remaining 2 nodes elect a new leader and accept writes.
	_ = nodes[0].Shutdown()
	var newLeader *cluster.Node
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i := 1; i < 3; i++ {
			if nodes[i].IsLeader() {
				newLeader = nodes[i]
				break
			}
		}
		if newLeader != nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if newLeader == nil {
		t.Fatal("failed to elect new leader after node-1 shutdown")
	}

	res2, err := newLeader.Apply(ctx, cluster.Command{
		Type:     cluster.CmdApplyMesh,
		MeshYAML: []byte("kind: MeshConfig\nschema_version: 1\n# v2\n"),
	})
	if err != nil || res2.Err != nil || res2.Generation != 2 {
		t.Fatalf("post-failover Apply failed: res=%+v err=%v", res2, err)
	}
}
