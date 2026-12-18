package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/cli/cmd"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func dialUnixClusterService(t *testing.T, sock string) v1.ClusterServiceClient {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return v1.NewClusterServiceClient(conn)
}

// TestClusterReadyPredicateUnit verifies all positive and negative cases of
// `cp cluster status --ready` (docs/checks.md §Cluster lifecycle).
func TestClusterReadyPredicateUnit(t *testing.T) {
	baseVoterMembers := []*v1.ClusterMember{
		{NodeId: "cp-1", Suffrage: "voter", IsLeader: true},
		{NodeId: "cp-2", Suffrage: "voter", IsLeader: false},
		{NodeId: "cp-3", Suffrage: "nonvoter", IsLeader: false},
	}

	readyLeader := &v1.GetClusterStatusResponse{
		NodeId:       "cp-1",
		RaftState:    "Leader",
		LeaderId:     "cp-1",
		Serving:      true,
		LastIndex:    10,
		AppliedIndex: 10,
		Members:      baseVoterMembers,
	}
	if err := cmd.CheckClusterReady(readyLeader); err != nil {
		t.Fatalf("expected serving leader to be ready, got: %v", err)
	}

	readyFollower := &v1.GetClusterStatusResponse{
		NodeId:              "cp-2",
		RaftState:           "Follower",
		LeaderId:            "cp-1",
		Serving:             false, // followers never serve TCP API
		LastIndex:           10,
		AppliedIndex:        10,
		LeaderLastContactMs: 120,
		Members:             baseVoterMembers,
	}
	if err := cmd.CheckClusterReady(readyFollower); err != nil {
		t.Fatalf("expected caught-up voter follower to be ready, got: %v", err)
	}

	notReadyCases := []struct {
		name string
		resp *v1.GetClusterStatusResponse
	}{
		{"nil_response", nil},
		{"no_leader", &v1.GetClusterStatusResponse{NodeId: "cp-1", RaftState: "Candidate", Serving: false}},
		{"leader_safe_mode", &v1.GetClusterStatusResponse{NodeId: "cp-1", RaftState: "Leader", LeaderId: "cp-1", Serving: true, SafeMode: true}},
		{"leader_audit_blocked", &v1.GetClusterStatusResponse{NodeId: "cp-1", RaftState: "Leader", LeaderId: "cp-1", Serving: true, AuditMutationsBlocked: true}},
		{"leader_cert_expired", &v1.GetClusterStatusResponse{NodeId: "cp-1", RaftState: "Leader", LeaderId: "cp-1", Serving: true, ServerCertExpired: true}},
		{"leader_not_serving", &v1.GetClusterStatusResponse{NodeId: "cp-1", RaftState: "Leader", LeaderId: "cp-1", Serving: false}},
		{"non_voter_follower", &v1.GetClusterStatusResponse{NodeId: "cp-3", RaftState: "Follower", LeaderId: "cp-1", LastIndex: 10, AppliedIndex: 10, LeaderLastContactMs: 50, Members: baseVoterMembers}},
		{"follower_stale_contact", &v1.GetClusterStatusResponse{NodeId: "cp-2", RaftState: "Follower", LeaderId: "cp-1", LastIndex: 10, AppliedIndex: 10, LeaderLastContactMs: 5500, Members: baseVoterMembers}},
		{"follower_never_contacted", &v1.GetClusterStatusResponse{NodeId: "cp-2", RaftState: "Follower", LeaderId: "cp-1", LastIndex: 10, AppliedIndex: 10, LeaderLastContactMs: -1, Members: baseVoterMembers}},
		{"follower_lagging", &v1.GetClusterStatusResponse{NodeId: "cp-2", RaftState: "Follower", LeaderId: "cp-1", LastIndex: 10, AppliedIndex: 7, LeaderLastContactMs: 50, Members: baseVoterMembers}},
		{"hwm_safe_mode_node", &v1.GetClusterStatusResponse{NodeId: "cp-2", RaftState: "SafeMode", LeaderId: "cp-1", SafeMode: true}},
	}
	for _, tc := range notReadyCases {
		t.Run(tc.name, func(t *testing.T) {
			err := cmd.CheckClusterReady(tc.resp)
			if err == nil {
				t.Fatalf("case %s: expected NOT_READY error, got nil", tc.name)
			}
			if code, _ := exitcode.FromError(err); code != exitcode.Unavailable {
				t.Fatalf("case %s: exit code = %d, want %d (err=%v)", tc.name, code, exitcode.Unavailable, err)
			}
		})
	}
}

// TestThreeVoterRollingRestartGracefulHandoverAndReadyGateE2E exercises
// docs/checks.md lines 360-361:
//   - `cp cluster status --ready` passes on serving leader AND caught-up voter followers
//   - Graceful `Stop()` of the leader hands leadership to a healthy voter before Raft
//     shutdown and writes `cp:cluster:leadership_transferred` (`reason="shutdown"`)
//   - Rolling restart of all 3 voters gated by `--ready` keeps quorum + commits new
//     mutations while each node is down, and a live agent reconciles seamlessly.
func TestThreeVoterRollingRestartGracefulHandoverAndReadyGateE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsroll-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	clusterCA := newTestCA(t, baseDir, "cluster")
	apiCA := newTestCA(t, baseDir, "api")

	type rollingNode struct {
		id          string
		clusterAddr string
		apiAddr     string
		adminSock   string
		stateDir    string
		hpPath      string
		clCert      string
		clKey       string
		apiCert     string
		apiKey      string
		srv         *cp.Server
		running     bool
	}

	nodes := make([]*rollingNode, 3)
	for i := range 3 {
		id := fmt.Sprintf("cp-%d", i+1)
		clCert, clKey := clusterCA.issueLeaf(t, baseDir, id+"-cluster", int64(20+i),
			[]string{id + ".cluster.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		apiCert, apiKey := apiCA.issueLeaf(t, baseDir, id+"-api", int64(30+i),
			[]string{"cp.routesight.example", id + ".api.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		nodes[i] = &rollingNode{
			id:          id,
			clusterAddr: pickFreeAddr(t),
			apiAddr:     pickFreeAddr(t),
			adminSock:   filepath.Join(runDir, id+".sock"),
			stateDir:    filepath.Join(baseDir, id+"-state"),
			hpPath:      filepath.Join(baseDir, id+"-host-policy.yaml"),
			clCert:      clCert,
			clKey:       clKey,
			apiCert:     apiCert,
			apiKey:      apiKey,
		}
	}

	uid := os.Geteuid()
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
cluster_peers:
  - node_id: cp-1
    address: %q
    san: "dns:cp-1.cluster.example"
  - node_id: cp-2
    address: %q
    san: "dns:cp-2.cluster.example"
  - node_id: cp-3
    address: %q
    san: "dns:cp-3.cluster.example"
principals:
  admins: ["dns:admin.example"]
  agents: ["dns:{name}.agents.example"]
`, uid, nodes[0].clusterAddr, nodes[1].clusterAddr, nodes[2].clusterAddr)

	for _, n := range nodes {
		if err := os.WriteFile(n.hpPath, []byte(hpYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startNode := func(n *rollingNode) {
		t.Helper()
		srv, err := cp.New(cp.Options{
			Config: &config.CPConfig{
				Kind:             config.KindCPConfig,
				SchemaVersion:    1,
				NodeID:           n.id,
				StateDir:         n.stateDir,
				RuntimeDir:       runDir,
				MasterKeyPath:    mkPath,
				HostPolicyPath:   n.hpPath,
				ClusterBind:      n.clusterAddr,
				ClusterAdvertise: n.clusterAddr,
				ClusterCertPath:  n.clCert,
				ClusterKeyPath:   n.clKey,
				ClusterTrustPath: clusterCA.pemPath,
				CertPath:         n.apiCert,
				KeyPath:          n.apiKey,
				TrustBundlePath:  apiCA.pemPath,
				APIListeners: []config.APIListenerConfig{
					{
						Name:            "host-admin",
						Network:         "unix",
						Address:         n.adminSock,
						AuthMode:        "local_uid",
						AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
						SocketMode:      "0600",
					},
					{
						Name:            "api-mtls",
						Network:         "tcp",
						Address:         n.apiAddr,
						AuthMode:        "mtls",
						AllowedServices: []string{"routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					},
				},
			},
			SkipWatchdog: true,
		})
		if err != nil {
			t.Fatalf("cp.New(%s): %v", n.id, err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("cp.Start(%s): %v", n.id, err)
		}
		n.srv = srv
		n.running = true
	}

	for _, n := range nodes {
		startNode(n)
		nc := n
		t.Cleanup(func() {
			if nc.running && nc.srv != nil {
				_ = nc.srv.Stop()
				nc.running = false
			}
		})
	}

	// Helper to dial a fresh HostAdmin client (needed after a node restarts its unix socket).
	getStatus := func(n *rollingNode) (*v1.GetClusterStatusResponse, error) {
		conn, err := grpc.NewClient("unix://"+n.adminSock, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return nil, err
		}
		defer func() { _ = conn.Close() }()
		rpcCtx, rpcCancel := context.WithTimeout(ctx, 2*time.Second)
		defer rpcCancel()
		return v1.NewHostAdminClient(conn).GetClusterStatus(rpcCtx, &v1.GetClusterStatusRequest{})
	}

	waitReady := func(n *rollingNode, timeout time.Duration) *v1.GetClusterStatusResponse {
		t.Helper()
		deadline := time.Now().Add(timeout)
		var lastErr error
		for time.Now().Before(deadline) {
			st, err := getStatus(n)
			if err == nil {
				if rerr := cmd.CheckClusterReady(st); rerr == nil {
					return st
				} else {
					lastErr = rerr
				}
			} else {
				lastErr = err
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("node %s did not become ready within %s: %v", n.id, timeout, lastErr)
		return nil
	}

	findLeader := func(excludeIdx int, timeout time.Duration) int {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			for i, n := range nodes {
				if i == excludeIdx || !n.running {
					continue
				}
				st, err := getStatus(n)
				if err == nil && st.GetRaftState() == "Leader" && st.GetServing() {
					return i
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no serving leader elected (exclude=%d) within %s", excludeIdx, timeout)
		return -1
	}

	// Bootstrap cp-1 and join cp-2, cp-3.
	_, ha0 := dialUnixHostAdmin(t, nodes[0].adminSock)
	if _, err := ha0.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}
	for i := 1; i < 3; i++ {
		if _, err := ha0.JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: nodes[i].id, Address: nodes[i].clusterAddr}); err != nil {
			t.Fatalf("JoinVoter(%s): %v", nodes[i].id, err)
		}
	}

	// Verify all 3 nodes pass `cp cluster status --ready` (1 leader + 2 caught-up voters).
	for _, n := range nodes {
		st := waitReady(n, 15*time.Second)
		t.Logf("initial ready: node=%s state=%s serving=%v applied=%d", st.GetNodeId(), st.GetRaftState(), st.GetServing(), st.GetAppliedIndex())
	}

	// Apply initial inventory + mesh config (gen 1) via admin mTLS.
	adminCert, adminKey := apiCA.issueLeaf(t, baseDir, "admin", 10, []string{"admin.example"}, nil, nil)
	edge1Cert, edge1Key := apiCA.issueLeaf(t, baseDir, "edge-1", 11, []string{"edge-1.agents.example"}, nil, nil)

	applyMesh := func(leaderIdx int, tag string) uint64 {
		t.Helper()
		conn := dialMTLS(t, nodes[leaderIdx].apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
		cpCl := v1.NewControlPlaneClient(conn)
		meshYAML := fmt.Sprintf(`kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
probes:
  p1:
    type: icmp
    interval: 30s
    timeout: 500ms
test_sets:
  ts1:
    sources: ["edge-1"]
    target_selector: {role: edge}
    probes: ["p1"]
    labels:
      roll_step: %q
`, tag)
		resp, err := cpCl.ApplyMeshConfig(ctx, &v1.ApplyMeshConfigRequest{
			YamlBytes: []byte(meshYAML),
			Reason:    "rolling-step-" + tag,
		})
		if err != nil {
			t.Fatalf("ApplyMeshConfig(%s) on %s: %v", tag, nodes[leaderIdx].id, err)
		}
		return resp.GetReceipt().GetGeneration()
	}

	leaderIdx := findLeader(-1, 10*time.Second)
	{
		conn := dialMTLS(t, nodes[leaderIdx].apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
		invYAML := "kind: Inventory\nschema_version: 1\nagents:\n  edge-1:\n    labels: {role: edge}\n    advertised_endpoints: {default: {address: \"10.1.0.1\"}}\n"
		if _, err := v1.NewControlPlaneClient(conn).ApplyInventory(ctx, &v1.ApplyInventoryRequest{
			YamlBytes: []byte(invYAML),
			Reason:    "register-edge-1",
		}); err != nil {
			t.Fatalf("ApplyInventory: %v", err)
		}
	}
	gen := applyMesh(leaderIdx, "init")
	if gen != 1 {
		t.Fatalf("initial config gen = %d, want 1", gen)
	}

	// Start live agent pointed at all 3 CP endpoints.
	agentState := filepath.Join(baseDir, "edge-1-state")
	rt, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:            config.KindAgentCfg,
			SchemaVersion:   1,
			AgentID:         "edge-1",
			StateDir:        agentState,
			RuntimeDir:      runDir,
			AdminSocket:     filepath.Join(runDir, "edge-1.sock"),
			CPEndpoints:     []string{nodes[0].apiAddr, nodes[1].apiAddr, nodes[2].apiAddr},
			ServerName:      "cp.routesight.example",
			CertPath:        edge1Cert,
			KeyPath:         edge1Key,
			TrustBundlePath: apiCA.pemPath,
		},
		SkipPrivilegeCheck: true,
		SkipWatchdog:       true,
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("agent.Start: %v", err)
	}
	defer func() { _ = rt.Stop() }()

	waitAgentGen := func(wantGen uint64, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if st := rt.StatusSnapshot(); st.ConfigGeneration >= wantGen {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("agent did not reach config gen %d (current=%d) within %s", wantGen, rt.StatusSnapshot().ConfigGeneration, timeout)
	}
	waitAgentGen(1, 10*time.Second)

	// Rolling restart order: start with the current leader (to exercise graceful shutdown handover),
	// then roll the remaining two voters, gating each restart on `cp cluster status --ready`.
	rollOrder := []int{leaderIdx, (leaderIdx + 1) % 3, (leaderIdx + 2) % 3}
	for stepIdx, idx := range rollOrder {
		target := nodes[idx]
		stBefore, err := getStatus(target)
		if err != nil {
			t.Fatalf("status before stopping %s: %v", target.id, err)
		}
		wasLeader := stBefore.GetRaftState() == "Leader"

		stopStart := time.Now()
		if err := target.srv.Stop(); err != nil {
			t.Fatalf("Stop(%s): %v", target.id, err)
		}
		target.running = false

		// Verify surviving 2 voters have an elected serving leader promptly.
		newLeader := findLeader(idx, 10*time.Second)
		if wasLeader {
			handoverDur := time.Since(stopStart)
			t.Logf("graceful leader %s stop -> new leader %s in %s", target.id, nodes[newLeader].id, handoverDur)
			// Verify `cp:cluster:leadership_transferred` audit line with reason=shutdown on old leader.
			auditRaw, rerr := os.ReadFile(filepath.Join(target.stateDir, "audit", "audit.jsonl"))
			if rerr != nil {
				t.Fatalf("read old leader audit log: %v", rerr)
			}
			foundHandover := false
			for _, line := range strings.Split(strings.TrimSpace(string(auditRaw)), "\n") {
				if line == "" {
					continue
				}
				var rec map[string]any
				if json.Unmarshal([]byte(line), &rec) == nil && rec["action"] == "cp:cluster:leadership_transferred" {
					if attrs, ok := rec["attrs"].(map[string]any); ok && attrs["reason"] == "shutdown" {
						foundHandover = true
						break
					}
				}
			}
			if !foundHandover {
				t.Fatalf("old leader %s audit.jsonl missing cp:cluster:leadership_transferred (reason=shutdown)", target.id)
			}
		}

		// Commit a mutation while target is down (verifying quorum remains healthy).
		wantGen := applyMesh(newLeader, fmt.Sprintf("roll-%d-down-%s", stepIdx, target.id))
		waitAgentGen(wantGen, 12*time.Second)

		// Restart target node and gate on `cp cluster status --ready` before rolling the next node.
		startNode(target)
		stAfter := waitReady(target, 15*time.Second)
		t.Logf("restarted & ready: node=%s state=%s applied=%d", stAfter.GetNodeId(), stAfter.GetRaftState(), stAfter.GetAppliedIndex())
	}

	// Final sanity: all 3 nodes are ready simultaneously and agent is at latest generation (>= 4).
	for _, n := range nodes {
		waitReady(n, 10*time.Second)
	}
	if st := rt.StatusSnapshot(); st.ConfigGeneration < 4 {
		t.Fatalf("agent final ConfigGeneration = %d, want >= 4", st.ConfigGeneration)
	}
}

// TestTwoStageAnnounceJoinAndCloneGuardE2E exercises docs/checks.md line 362:
//   - Empty unbootstrapped node never auto-bootstraps silently
//   - ClusterService.Announce rejects unregistered nodes (`NOT_PENDING_JOIN`) and
//     mismatched master-key fingerprints (`MASTER_KEY_MISMATCH`)
//   - 2-stage flow: HostAdmin.JoinVoter registers pending identity pin -> ClusterService.Announce
//     promotes node via AddNonvoter + JoinVoter + CmdPromoteMember
//   - 1-minute clone guard refuses another address claiming an active voter's identity
//     (`CLONE_GUARD_ACTIVE`) while keeping the original voter intact.
func TestTwoStageAnnounceJoinAndCloneGuardE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsjoin-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	clusterCA := newTestCA(t, baseDir, "cluster")
	apiCA := newTestCA(t, baseDir, "api")

	cp1Cluster := pickFreeAddr(t)
	cp2Cluster := pickFreeAddr(t)
	cp1API := pickFreeAddr(t)
	cp2API := pickFreeAddr(t)
	cp1Sock := filepath.Join(runDir, "cp-1.sock")
	cp2Sock := filepath.Join(runDir, "cp-2.sock")

	uid := os.Geteuid()
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
cluster_peers:
  - node_id: cp-1
    address: %q
    san: "dns:cp-1.cluster.example"
  - node_id: cp-2
    address: %q
    san: "dns:cp-2.cluster.example"
principals:
  admins: ["dns:admin.example"]
`, uid, cp1Cluster, cp2Cluster)

	hp1 := filepath.Join(baseDir, "cp1-hp.yaml")
	hp2 := filepath.Join(baseDir, "cp2-hp.yaml")
	if err := os.WriteFile(hp1, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hp2, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startCP := func(id, stateDir, hpPath, clAddr, apiAddr, sock string, serialBase int64) *cp.Server {
		t.Helper()
		clCert, clKey := clusterCA.issueLeaf(t, baseDir, id+"-cluster", serialBase,
			[]string{id + ".cluster.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		apiCert, apiKey := apiCA.issueLeaf(t, baseDir, id+"-api", serialBase+10,
			[]string{"cp.routesight.example", id + ".api.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		srv, err := cp.New(cp.Options{
			Config: &config.CPConfig{
				Kind:             config.KindCPConfig,
				SchemaVersion:    1,
				NodeID:           id,
				StateDir:         stateDir,
				RuntimeDir:       runDir,
				MasterKeyPath:    mkPath,
				HostPolicyPath:   hpPath,
				ClusterBind:      clAddr,
				ClusterAdvertise: clAddr,
				ClusterCertPath:  clCert,
				ClusterKeyPath:   clKey,
				ClusterTrustPath: clusterCA.pemPath,
				CertPath:         apiCert,
				KeyPath:          apiKey,
				TrustBundlePath:  apiCA.pemPath,
				APIListeners: []config.APIListenerConfig{
					{
						Name:            "host-admin",
						Network:         "unix",
						Address:         sock,
						AuthMode:        "local_uid",
						AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ClusterService", "routesight.v1.ControlPlane"},
						SocketMode:      "0600",
					},
					{
						Name:            "api-mtls",
						Network:         "tcp",
						Address:         apiAddr,
						AuthMode:        "mtls",
						AllowedServices: []string{"routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					},
				},
			},
			SkipWatchdog: true,
		})
		if err != nil {
			t.Fatalf("cp.New(%s): %v", id, err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("cp.Start(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = srv.Stop() })
		return srv
	}

	_ = startCP("cp-1", filepath.Join(baseDir, "cp1-state"), hp1, cp1Cluster, cp1API, cp1Sock, 20)
	_ = startCP("cp-2", filepath.Join(baseDir, "cp2-state"), hp2, cp2Cluster, cp2API, cp2Sock, 21)

	_, ha1 := dialUnixHostAdmin(t, cp1Sock)
	_, ha2 := dialUnixHostAdmin(t, cp2Sock)
	clSvc1 := dialUnixClusterService(t, cp1Sock)

	// 1. Neither empty node auto-bootstraps silently.
	st2, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
	if err != nil {
		t.Fatalf("GetClusterStatus cp-2: %v", err)
	}
	if st2.GetRaftState() == "Leader" || st2.GetLeaderId() != "" {
		t.Fatalf("unbootstrapped cp-2 auto-bootstrapped unexpectedly: state=%s leader=%s", st2.GetRaftState(), st2.GetLeaderId())
	}
	if code, _ := exitcode.FromError(cmd.CheckClusterReady(st2)); code != exitcode.Unavailable {
		t.Fatalf("unbootstrapped cp-2 ready check code=%d, want exit 69", code)
	}

	// 2. Bootstrap cp-1 explicitly and confirm second bootstrap fails with FailedPrecondition.
	if _, err := ha1.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster cp-1: %v", err)
	}
	if _, err := ha1.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second BootstrapCluster code = %v, want FailedPrecondition", status.Code(err))
	}

	// Wait for cp-1 to become serving leader.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st1, err := ha1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cmd.CheckClusterReady(st1) == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 3. Announce BEFORE HostAdmin.JoinVoter pending registration -> PermissionDenied (NOT_PENDING_JOIN).
	if _, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:         "cp-2",
		Identity:       "dns:cp-2.cluster.example",
		ClusterAddress: cp2Cluster,
	}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "not registered as a pending join") {
		t.Fatalf("unregistered Announce err = %v, want PermissionDenied(NOT_PENDING_JOIN)", err)
	}

	// 4. Announce with wrong master-key fingerprint -> FailedPrecondition (MASTER_KEY_MISMATCH).
	if _, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:                    "cp-2",
		Identity:                  "dns:cp-2.cluster.example",
		ClusterAddress:            cp2Cluster,
		MasterKeyCheckFingerprint: "deadbeef00000000",
	}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("mismatched master key Announce err = %v, want FailedPrecondition(MASTER_KEY_MISMATCH)", err)
	}

	// 5. CheckRejoinOnly for unregistered node returns RejoinEligible=false.
	rejCheck, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:          "cp-2",
		Identity:        "dns:cp-2.cluster.example",
		CheckRejoinOnly: true,
	})
	if err != nil || rejCheck.GetRejoinEligible() {
		t.Fatalf("CheckRejoinOnly before join: resp=%+v err=%v, want RejoinEligible=false", rejCheck, err)
	}

	// 6. Stage 1: Register cp-2 as pending join (identity pin, empty address).
	if _, err := ha1.JoinVoter(ctx, &v1.JoinVoterRequest{
		NodeId:   "cp-2",
		Identity: "dns:cp-2.cluster.example",
		Reason:   "pending-join-cp2",
	}); err != nil {
		t.Fatalf("HostAdmin.JoinVoter pending registration: %v", err)
	}

	// 7. Stage 2: cp-2 announces -> promoted via AddNonvoter + JoinVoter + CmdPromoteMember.
	annResp, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:         "cp-2",
		Identity:       "dns:cp-2.cluster.example",
		ClusterAddress: cp2Cluster,
	})
	if err != nil {
		t.Fatalf("Announce after pending registration: %v", err)
	}
	if !annResp.GetPromoted() || annResp.GetRole() != "voter" {
		t.Fatalf("Announce response = %+v, want Promoted=true Role=voter", annResp)
	}

	// Wait for cp-2 to replicate and become ready.
	deadline = time.Now().Add(10 * time.Second)
	var cp2Ready bool
	for time.Now().Before(deadline) {
		st, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cmd.CheckClusterReady(st) == nil {
			cp2Ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !cp2Ready {
		t.Fatal("cp-2 did not become ready after 2-stage Announce promotion")
	}

	// 8. Clone guard: another address claiming cp-2's identity within 1 minute MUST be refused.
	impostorAddr := pickFreeAddr(t)
	if _, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:         "cp-2-clone",
		Identity:       "dns:cp-2.cluster.example",
		ClusterAddress: impostorAddr,
	}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "recently active") {
		t.Fatalf("clone-guard Announce err = %v, want FailedPrecondition(CLONE_GUARD_ACTIVE)", err)
	}

	// Original cp-2 stays a voting, ready member, and CheckRejoinOnly recognizes it.
	rejAfter, err := clSvc1.Announce(ctx, &v1.AnnounceRequest{
		NodeId:          "cp-2",
		Identity:        "dns:cp-2.cluster.example",
		CheckRejoinOnly: true,
	})
	if err != nil || !rejAfter.GetRejoinEligible() || rejAfter.GetRole() != "voter" {
		t.Fatalf("CheckRejoinOnly after join: resp=%+v err=%v, want RejoinEligible=true Role=voter", rejAfter, err)
	}
	st2After, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
	if err != nil || cmd.CheckClusterReady(st2After) != nil {
		t.Fatalf("cp-2 lost readiness after clone-guard rejection: err=%v status=%+v", err, st2After)
	}
}

// TestClusterDNSAdvertiseNamePreservedE2E exercises docs/checks.md line 364:
// DNS-named cluster_advertise addresses (e.g. localhost:<port>) are preserved in
// Raft membership instead of being collapsed to static IPs, and dynamically
// re-resolved across node restarts.
func TestClusterDNSAdvertiseNamePreservedE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsdns-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	clusterCA := newTestCA(t, baseDir, "cluster")
	apiCA := newTestCA(t, baseDir, "api")

	cp1Bind := pickFreeAddr(t)
	cp2Bind := pickFreeAddr(t)
	_, cp1Port, _ := net.SplitHostPort(cp1Bind)
	_, cp2Port, _ := net.SplitHostPort(cp2Bind)
	cp1Adv := net.JoinHostPort("localhost", cp1Port)
	cp2Adv := net.JoinHostPort("localhost", cp2Port)

	cp1Sock := filepath.Join(runDir, "cp-1.sock")
	cp2Sock := filepath.Join(runDir, "cp-2.sock")

	uid := os.Geteuid()
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
cluster_peers:
  - node_id: cp-1
    address: %q
    san: "dns:cp-1.cluster.example"
  - node_id: cp-2
    address: %q
    san: "dns:cp-2.cluster.example"
principals:
  admins: ["dns:admin.example"]
`, uid, cp1Adv, cp2Adv)

	hp1 := filepath.Join(baseDir, "cp1-hp.yaml")
	hp2 := filepath.Join(baseDir, "cp2-hp.yaml")
	if err := os.WriteFile(hp1, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hp2, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	makeSrv := func(id, stateDir, hpPath, bindAddr, advAddr, sock string, serialBase int64) *cp.Server {
		t.Helper()
		clCert, clKey := clusterCA.issueLeaf(t, baseDir, id+"-cluster", serialBase,
			[]string{id + ".cluster.example", "localhost"}, nil, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
		apiCert, apiKey := apiCA.issueLeaf(t, baseDir, id+"-api", serialBase+10,
			[]string{"cp.routesight.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		srv, err := cp.New(cp.Options{
			Config: &config.CPConfig{
				Kind:             config.KindCPConfig,
				SchemaVersion:    1,
				NodeID:           id,
				StateDir:         stateDir,
				RuntimeDir:       runDir,
				MasterKeyPath:    mkPath,
				HostPolicyPath:   hpPath,
				ClusterBind:      bindAddr,
				ClusterAdvertise: advAddr,
				ClusterCertPath:  clCert,
				ClusterKeyPath:   clKey,
				ClusterTrustPath: clusterCA.pemPath,
				CertPath:         apiCert,
				KeyPath:          apiKey,
				TrustBundlePath:  apiCA.pemPath,
				APIListeners: []config.APIListenerConfig{
					{
						Name:            "host-admin",
						Network:         "unix",
						Address:         sock,
						AuthMode:        "local_uid",
						AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane"},
						SocketMode:      "0600",
					},
				},
			},
			SkipWatchdog: true,
		})
		if err != nil {
			t.Fatalf("cp.New(%s): %v", id, err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("cp.Start(%s): %v", id, err)
		}
		return srv
	}

	srv1 := makeSrv("cp-1", filepath.Join(baseDir, "cp1-state"), hp1, cp1Bind, cp1Adv, cp1Sock, 40)
	t.Cleanup(func() { _ = srv1.Stop() })
	srv2 := makeSrv("cp-2", filepath.Join(baseDir, "cp2-state"), hp2, cp2Bind, cp2Adv, cp2Sock, 41)
	srv2Running := true
	t.Cleanup(func() {
		if srv2Running {
			_ = srv2.Stop()
		}
	})

	_, ha1 := dialUnixHostAdmin(t, cp1Sock)
	if _, err := ha1.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}
	if _, err := ha1.JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: "cp-2", Address: cp2Adv}); err != nil {
		t.Fatalf("JoinVoter(cp-2 at %s): %v", cp2Adv, err)
	}

	// Verify Raft membership preserved DNS names `localhost:<port>`, NOT static `127.0.0.1:<port>`.
	st1, err := ha1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
	if err != nil {
		t.Fatalf("GetClusterStatus cp-1: %v", err)
	}
	addrByNode := make(map[string]string)
	for _, m := range st1.GetMembers() {
		addrByNode[m.GetNodeId()] = m.GetAddress()
	}
	if addrByNode["cp-1"] != cp1Adv || addrByNode["cp-2"] != cp2Adv {
		t.Fatalf("expected DNS advertise addresses (%s, %s), got %+v", cp1Adv, cp2Adv, addrByNode)
	}

	// Restart cp-2 and verify it rejoins and catches up via DNS-named cluster dial.
	if err := srv2.Stop(); err != nil {
		t.Fatalf("Stop cp-2: %v", err)
	}
	srv2Running = false
	srv2 = makeSrv("cp-2", filepath.Join(baseDir, "cp2-state"), hp2, cp2Bind, cp2Adv, cp2Sock, 42)
	srv2Running = true

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := grpc.NewClient("unix://"+cp2Sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err == nil {
			st2, serr := v1.NewHostAdminClient(conn).GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			_ = conn.Close()
			if serr == nil && cmd.CheckClusterReady(st2) == nil {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("cp-2 did not become ready after restart with DNS-named cluster_advertise")
}

// TestWholeClusterSnapshotRestoreAndRejoinE2E exercises docs/checks.md line 354:
//   - Take a live `cp cluster snapshot` (written mode 0600 with audit line)
//   - Restore onto a brand-new stopped node via `store.RestoreFile` (`cp store restore`)
//     and `cluster.RecoverClusterOffline` (`cp cluster recover`)
//   - Start restored node -> held in safe mode (`host_policy_required` + `recovery_hold`)
//   - Run recovery tail (`ApplyHostPolicy` -> `RotatePSK` -> `CompleteRecovery`) ->
//     node serves restored MeshConfig + Inventory, and 2 fresh empty nodes join as ready voters.
func TestWholeClusterSnapshotRestoreAndRejoinE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsrest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	clusterCA := newTestCA(t, baseDir, "cluster")
	apiCA := newTestCA(t, baseDir, "api")
	uid := os.Geteuid()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Run original seed cluster, apply host policy + inventory + mesh config, then take snapshot.
	origCluster := pickFreeAddr(t)
	origAPI := pickFreeAddr(t)
	origSock := filepath.Join(runDir, "orig.sock")
	origState := filepath.Join(baseDir, "orig-state")
	origHP := filepath.Join(baseDir, "orig-hp.yaml")

	origHPYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
cluster_peers:
  - node_id: orig-1
    address: %q
    san: "dns:orig-1.cluster.example"
principals:
  admins: ["dns:admin.example"]
`, uid, origCluster)
	if err := os.WriteFile(origHP, []byte(origHPYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	origClCert, origClKey := clusterCA.issueLeaf(t, baseDir, "orig-1-cluster", 10,
		[]string{"orig-1.cluster.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
	origAPICert, origAPIKey := apiCA.issueLeaf(t, baseDir, "orig-1-api", 11,
		[]string{"cp.routesight.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
	adminCert, adminKey := apiCA.issueLeaf(t, baseDir, "admin", 12, []string{"admin.example"}, nil, nil)

	origSrv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:             config.KindCPConfig,
			SchemaVersion:    1,
			NodeID:           "orig-1",
			StateDir:         origState,
			RuntimeDir:       runDir,
			MasterKeyPath:    mkPath,
			HostPolicyPath:   origHP,
			ClusterBind:      origCluster,
			ClusterAdvertise: origCluster,
			ClusterCertPath:  origClCert,
			ClusterKeyPath:   origClKey,
			ClusterTrustPath: clusterCA.pemPath,
			CertPath:         origAPICert,
			KeyPath:          origAPIKey,
			TrustBundlePath:  apiCA.pemPath,
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "host-admin",
					Network:         "unix",
					Address:         origSock,
					AuthMode:        "local_uid",
					AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					SocketMode:      "0600",
				},
				{
					Name:            "api-mtls",
					Network:         "tcp",
					Address:         origAPI,
					AuthMode:        "mtls",
					AllowedServices: []string{"routesight.v1.ControlPlane", "routesight.v1.PSKService"},
				},
			},
		},
		SkipWatchdog: true,
	})
	if err != nil {
		t.Fatalf("cp.New(orig): %v", err)
	}
	if err := origSrv.Start(ctx); err != nil {
		t.Fatalf("origSrv.Start: %v", err)
	}
	origStopped := false
	t.Cleanup(func() {
		if !origStopped {
			_ = origSrv.Stop()
		}
	})

	_, haOrig := dialUnixHostAdmin(t, origSock)
	if _, err := haOrig.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster(orig): %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := haOrig.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cmd.CheckClusterReady(st) == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	origConn := dialMTLS(t, origAPI, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	origCP := v1.NewControlPlaneClient(origConn)
	invYAML := "kind: Inventory\nschema_version: 1\nagents:\n  edge-restore:\n    labels: {role: edge}\n    advertised_endpoints: {default: {address: \"10.9.0.1\"}}\n"
	if _, err := origCP.ApplyInventory(ctx, &v1.ApplyInventoryRequest{YamlBytes: []byte(invYAML), Reason: "seed-inv"}); err != nil {
		t.Fatalf("ApplyInventory: %v", err)
	}
	meshYAML := `kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
probes:
  p_restore:
    type: icmp
    interval: 30s
    timeout: 500ms
test_sets:
  ts_restore:
    sources: ["edge-restore"]
    target_selector: {role: edge}
    probes: ["p_restore"]
`
	if _, err := origCP.ApplyMeshConfig(ctx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML), Reason: "seed-mesh"}); err != nil {
		t.Fatalf("ApplyMeshConfig: %v", err)
	}

	// Take snapshot and write mode 0600 archive file.
	snapResp, err := haOrig.TakeSnapshot(ctx, &v1.TakeSnapshotRequest{Reason: "backup-before-loss"})
	if err != nil {
		t.Fatalf("TakeSnapshot: %v", err)
	}
	if len(snapResp.GetArchiveBytes()) == 0 {
		t.Fatal("TakeSnapshot returned empty ArchiveBytes")
	}
	snapPath := filepath.Join(baseDir, "cluster-backup.snap")
	if err := platform.WriteFileAtomic(snapPath, snapResp.GetArchiveBytes(), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic snapshot: %v", err)
	}
	fi, err := os.Stat(snapPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot file mode = %#o (err=%v), want 0600", fi.Mode().Perm(), err)
	}

	// Shut down original cluster (simulating total loss).
	if err := origSrv.Stop(); err != nil {
		t.Fatalf("Stop orig: %v", err)
	}
	origStopped = true

	// Verify TakeSnapshot audit line was written on original node.
	origAudit, err := os.ReadFile(filepath.Join(origState, "audit", "audit.jsonl"))
	if err != nil || !strings.Contains(string(origAudit), "/routesight.v1.HostAdmin/TakeSnapshot") {
		t.Fatalf("expected TakeSnapshot audit line in orig audit.jsonl (err=%v)", err)
	}

	// 2. Restore snapshot onto brand-new 3-node cluster (cp-r1 restored, cp-r2 & cp-r3 empty).
	rClusters := []string{pickFreeAddr(t), pickFreeAddr(t), pickFreeAddr(t)}
	rAPIs := []string{pickFreeAddr(t), pickFreeAddr(t), pickFreeAddr(t)}
	rSocks := []string{
		filepath.Join(runDir, "cp-r1.sock"),
		filepath.Join(runDir, "cp-r2.sock"),
		filepath.Join(runDir, "cp-r3.sock"),
	}
	rStates := []string{
		filepath.Join(baseDir, "cp-r1-state"),
		filepath.Join(baseDir, "cp-r2-state"),
		filepath.Join(baseDir, "cp-r3-state"),
	}

	// Offline restore + offline recover on cp-r1 before starting it.
	if err := store.RestoreFile(snapPath, rStates[0]); err != nil {
		t.Fatalf("store.RestoreFile: %v", err)
	}
	if err := cluster.RecoverClusterOffline(rStates[0], "cp-r1", rClusters[0], nil, uint32(uid), "whole-cluster snapshot restore"); err != nil {
		t.Fatalf("RecoverClusterOffline: %v", err)
	}

	newHPYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 2
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
cluster_peers:
  - node_id: cp-r1
    address: %q
    san: "dns:cp-r1.cluster.example"
  - node_id: cp-r2
    address: %q
    san: "dns:cp-r2.cluster.example"
  - node_id: cp-r3
    address: %q
    san: "dns:cp-r3.cluster.example"
principals:
  admins: ["dns:admin.example"]
`, uid, rClusters[0], rClusters[1], rClusters[2])

	joinHPPath := filepath.Join(baseDir, "join-hp.yaml")
	if err := os.WriteFile(joinHPPath, []byte(newHPYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	startRestoredNode := func(i int) *cp.Server {
		t.Helper()
		id := fmt.Sprintf("cp-r%d", i+1)
		clCert, clKey := clusterCA.issueLeaf(t, baseDir, id+"-cluster", int64(50+i),
			[]string{id + ".cluster.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		apiCert, apiKey := apiCA.issueLeaf(t, baseDir, id+"-api", int64(60+i),
			[]string{"cp.routesight.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		var hpPath string
		if i > 0 {
			hpPath = joinHPPath
		}
		srv, err := cp.New(cp.Options{
			Config: &config.CPConfig{
				Kind:             config.KindCPConfig,
				SchemaVersion:    1,
				NodeID:           id,
				StateDir:         rStates[i],
				RuntimeDir:       runDir,
				MasterKeyPath:    mkPath,
				HostPolicyPath:   hpPath,
				ClusterBind:      rClusters[i],
				ClusterAdvertise: rClusters[i],
				ClusterCertPath:  clCert,
				ClusterKeyPath:   clKey,
				ClusterTrustPath: clusterCA.pemPath,
				CertPath:         apiCert,
				KeyPath:          apiKey,
				TrustBundlePath:  apiCA.pemPath,
				APIListeners: []config.APIListenerConfig{
					{
						Name:            "host-admin",
						Network:         "unix",
						Address:         rSocks[i],
						AuthMode:        "local_uid",
						AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
						SocketMode:      "0600",
					},
					{
						Name:            "api-mtls",
						Network:         "tcp",
						Address:         rAPIs[i],
						AuthMode:        "mtls",
						AllowedServices: []string{"routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					},
				},
			},
			SkipWatchdog: true,
		})
		if err != nil {
			t.Fatalf("cp.New(%s): %v", id, err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("cp.Start(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = srv.Stop() })
		return srv
	}

	_ = startRestoredNode(0)
	_, haR1 := dialUnixHostAdmin(t, rSocks[0])

	// Verify cp-r1 starts held in hwm_violation + host_policy_required + recovery_hold safe mode
	// (because applied-index.high-water is absent beside the restored state.db).
	stSafe, err := haR1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
	if err != nil || !stSafe.GetSafeMode() || stSafe.GetServing() {
		t.Fatalf("expected restored cp-r1 held in safe mode (serving=false), got st=%+v err=%v", stSafe, err)
	}
	if _, ok := stSafe.GetSafeModeReasons()["hwm_violation"]; !ok {
		t.Fatalf("expected hwm_violation safe-mode reason before ResetHWM, got %v", stSafe.GetSafeModeReasons())
	}

	// Recovery tail (docs/checks.md line 354):
	// cp hwm-reset -> cp host apply (serial=2) -> emergency PSK rotation -> cp recovery-complete.
	if _, err := haR1.ResetHWM(ctx, &v1.ResetHWMRequest{Confirm: true, Reason: "whole-cluster restore"}); err != nil {
		t.Fatalf("ResetHWM on restored cp-r1: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := haR1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && st.GetRaftState() == "Leader" && st.GetSafeMode() {
			if _, hasHWM := st.GetSafeModeReasons()["hwm_violation"]; !hasHWM {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Recovery tail: ApplyHostPolicy (serial=2) -> RotatePSK -> CompleteRecovery.
	if _, err := haR1.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: []byte(newHPYAML), Reason: "restore-hp"}); err != nil {
		t.Fatalf("ApplyHostPolicy on restored cp-r1: %v", err)
	}
	r1UnixConn, err := grpc.NewClient("unix://"+rSocks[0], grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r1UnixConn.Close() })
	if _, err := v1.NewPSKServiceClient(r1UnixConn).RotatePSK(ctx, &v1.RotatePSKRequest{Reason: "post-restore emergency rotation"}); err != nil {
		t.Fatalf("RotatePSK during recovery tail: %v", err)
	}
	if _, err := haR1.CompleteRecovery(ctx, &v1.CompleteRecoveryRequest{Reason: "restored snapshot verified"}); err != nil {
		t.Fatalf("CompleteRecovery: %v", err)
	}

	// Wait for cp-r1 to serve and confirm restored MeshConfig & Inventory survived intact!
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := haR1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cmd.CheckClusterReady(st) == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	r1APIConn := dialMTLS(t, rAPIs[0], adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	r1CP := v1.NewControlPlaneClient(r1APIConn)
	gotMesh, err := r1CP.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
	if err != nil || !strings.Contains(string(gotMesh.GetYamlBytes()), "p_restore") {
		t.Fatalf("restored MeshConfig missing p_restore: err=%v yaml=%s", err, string(gotMesh.GetYamlBytes()))
	}
	gotInv, err := r1CP.GetInventory(ctx, &v1.GetInventoryRequest{})
	if err != nil || !strings.Contains(string(gotInv.GetYamlBytes()), "edge-restore") {
		t.Fatalf("restored Inventory missing edge-restore: err=%v yaml=%s", err, string(gotInv.GetYamlBytes()))
	}

	// 3. Join two fresh empty nodes (cp-r2, cp-r3) as voters -> all 3 nodes ready!
	_ = startRestoredNode(1)
	_ = startRestoredNode(2)
	for i := 1; i < 3; i++ {
		if _, err := haR1.JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: fmt.Sprintf("cp-r%d", i+1), Address: rClusters[i]}); err != nil {
			st1, _ := haR1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			_, haPeer := dialUnixHostAdmin(t, rSocks[i])
			stPeer, _ := haPeer.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			t.Fatalf("JoinVoter cp-r%d: %v (cp-r1=%+v peer=%+v)", i+1, err, st1, stPeer)
		}
		_, haPeer := dialUnixHostAdmin(t, rSocks[i])
		deadline = time.Now().Add(10 * time.Second)
		var peerReady bool
		var lastPeerSt *v1.GetClusterStatusResponse
		for time.Now().Before(deadline) {
			st, serr := haPeer.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			lastPeerSt = st
			if serr == nil && cmd.CheckClusterReady(st) == nil {
				peerReady = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !peerReady {
			st1, _ := haR1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			t.Fatalf("joined peer cp-r%d did not become ready (cp-r1=%+v peer=%+v)", i+1, st1, lastPeerSt)
		}
	}
	for i := range 3 {
		_, ha := dialUnixHostAdmin(t, rSocks[i])
		deadline = time.Now().Add(10 * time.Second)
		var ready bool
		for time.Now().Before(deadline) {
			st, err := ha.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
			if err == nil && cmd.CheckClusterReady(st) == nil {
				ready = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("restored cluster member cp-r%d did not become ready", i+1)
		}
	}
}
