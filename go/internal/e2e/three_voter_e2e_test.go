package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	pemPath string
}

func newTestCA(t *testing.T, dir, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name+".ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pemPath: p}
}

func (ca *testCA) issueLeaf(t *testing.T, dir, fileBase string, serial int64, dnsNames []string, uris []string, ips []net.IP) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var parsedURIs []*url.URL
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsedURIs = append(parsedURIs, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fileBase},
		NotBefore:    time.Now().Add(-10 * time.Minute),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		URIs:         parsedURIs,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, fileBase+".crt.pem")
	keyPath := filepath.Join(dir, fileBase+".key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func pickFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func dialUnixHostAdmin(t *testing.T, sock string) (*grpc.ClientConn, v1.HostAdminClient) {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, v1.NewHostAdminClient(conn)
}

func dialMTLS(t *testing.T, target, certPath, keyPath, caPath, serverName string) *grpc.ClientConn {
	t.Helper()
	rc, err := tlsutil.NewReloadingCert(certPath, keyPath, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := tlsutil.NewReloadingTrustBundle(caPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tcfg, err := tlsutil.Outbound(tb.Pool(), rc, serverName)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(tcfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestThreeVoterReleaseQualificationE2E exercises the full release-qualification
// 3-voter cluster checklist (docs/release-qualification.md):
//   - Dedicated cluster mTLS CA + separate API mTLS CA across 3 real CP servers
//   - Named inventory sources + RBAC denials (exit 65) + audit logging + dangling refs + capacity ceiling (exit 73)
//   - Live agent multi-endpoint failover across TransferLeadership with ZERO redundant bundle resends
//   - Leader crash failover + interleaved mutations + linearizability + non-gapping per-node audit seq
func TestThreeVoterReleaseQualificationE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rs3v-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	// 1. Shared master.key + separate Cluster CA and API CA.
	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	clusterCA := newTestCA(t, baseDir, "cluster")
	apiCA := newTestCA(t, baseDir, "api")

	type cpNode struct {
		id          string
		clusterAddr string
		apiAddr     string
		adminSock   string
		stateDir    string
		hpPath      string
		srv         *cp.Server
		stopped     bool
	}

	nodes := make([]*cpNode, 3)
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("cp-%d", i+1)
		nodes[i] = &cpNode{
			id:          id,
			clusterAddr: pickFreeAddr(t),
			apiAddr:     pickFreeAddr(t),
			adminSock:   filepath.Join(runDir, id+".sock"),
			stateDir:    filepath.Join(baseDir, id+"-state"),
			hpPath:      filepath.Join(baseDir, id+"-host-policy.yaml"),
		}
	}

	uid := os.Geteuid()
	hpTemplate := fmt.Sprintf(`kind: HostPolicy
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
  inventory: ["uri:spiffe://corp.example/inventory/{name}"]
  agents: ["dns:{name}.agents.example"]
`, uid, nodes[0].clusterAddr, nodes[1].clusterAddr, nodes[2].clusterAddr)

	// Issue client certs for admin, pop-west, pop-east, and edge-1 agent.
	adminCert, adminKey := apiCA.issueLeaf(t, baseDir, "admin", 10, []string{"admin.example"}, nil, nil)
	westCert, westKey := apiCA.issueLeaf(t, baseDir, "pop-west", 11, nil, []string{"spiffe://corp.example/inventory/pop-west"}, nil)
	eastCert, eastKey := apiCA.issueLeaf(t, baseDir, "pop-east", 12, nil, []string{"spiffe://corp.example/inventory/pop-east"}, nil)
	edge1Cert, edge1Key := apiCA.issueLeaf(t, baseDir, "edge-1", 13, []string{"edge-1.agents.example"}, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start all 3 CP nodes.
	for i, n := range nodes {
		if err := os.WriteFile(n.hpPath, []byte(hpTemplate), 0o600); err != nil {
			t.Fatal(err)
		}
		clCert, clKey := clusterCA.issueLeaf(t, baseDir, n.id+"-cluster", int64(20+i),
			[]string{n.id + ".cluster.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
		apiCert, apiKey := apiCA.issueLeaf(t, baseDir, n.id+"-api", int64(30+i),
			[]string{"cp.routesight.example", n.id + ".api.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})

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
		})
		if err != nil {
			t.Fatalf("cp.New(%s): %v", n.id, err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("cp.Start(%s): %v", n.id, err)
		}
		n.srv = srv
		nodeCopy := n
		t.Cleanup(func() {
			if !nodeCopy.stopped {
				nodeCopy.srv.Stop()
			}
		})
	}

	// 2. Bootstrap cp-1 and join cp-2 and cp-3 as voters via real HostAdmin RPCs (dial once per node).
	haClients := make([]v1.HostAdminClient, 3)
	for i := 0; i < 3; i++ {
		_, haClients[i] = dialUnixHostAdmin(t, nodes[i].adminSock)
	}
	if _, err := haClients[0].BootstrapCluster(ctx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster cp-1: %v", err)
	}
	for i := 1; i < 3; i++ {
		if _, err := haClients[0].JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: nodes[i].id, Address: nodes[i].clusterAddr}); err != nil {
			t.Fatalf("JoinVoter %s: %v", nodes[i].id, err)
		}
	}

	findLeaderIdx := func(exclude int) int {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			for i, n := range nodes {
				if i == exclude || n.stopped {
					continue
				}
				cs, err := haClients[i].GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
				if err == nil && cs.GetRaftState() == "Leader" && cs.GetServing() {
					return i
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("timed out waiting for 3-voter leader")
		return -1
	}

	leaderIdx := findLeaderIdx(-1)
	leaderAddr := nodes[leaderIdx].apiAddr

	// Dial mTLS clients against current leader.
	adminConn := dialMTLS(t, leaderAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	westConn := dialMTLS(t, leaderAddr, westCert, westKey, apiCA.pemPath, "cp.routesight.example")
	eastConn := dialMTLS(t, leaderAddr, eastCert, eastKey, apiCA.pemPath, "cp.routesight.example")

	adminCP := v1.NewControlPlaneClient(adminConn)
	adminPSK := v1.NewPSKServiceClient(adminConn)
	westCP := v1.NewControlPlaneClient(westConn)
	westPSK := v1.NewPSKServiceClient(westConn)
	eastCP := v1.NewControlPlaneClient(eastConn)

	// 3. Named Inventory Sources & RBAC on 3-voter cluster (release-qualification.md).
	// 3a. Admin applies MeshConfig at zero dynamic agents with selector TestSet + named ref + tight cap=2.
	meshYAML := `kind: MeshConfig
schema_version: 1
limits:
  max_instances_per_agent: 4
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
probes:
  p1:
    type: icmp
    interval: 30s
    timeout: 500ms
test_sets:
  edge_mesh:
    source_selector: {role: edge}
    target_selector: {role: edge}
    probes: [p1]
  named_ref:
    sources: [west-1]
    target_selector: {role: edge}
    probes: [p1]
`
	mResp1, err := adminCP.ApplyMeshConfig(ctx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)})
	if err != nil {
		t.Fatalf("admin ApplyMeshConfig at zero agents failed: %v", err)
	}
	if mResp1.GetReceipt().GetGeneration() != 1 {
		t.Fatalf("expected mesh gen 1, got %d", mResp1.GetReceipt().GetGeneration())
	}

	// 3b. pop-west & pop-east apply their own inventory sources cleanly.
	westInv := `kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.1"}}
  west-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.2"}}
`
	eastInv := `kind: Inventory
schema_version: 1
agents:
  east-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.2.0.1"}}
`
	if _, err := westCP.ApplyInventory(ctx, &v1.ApplyInventoryRequest{Source: "pop-west", YamlBytes: []byte(westInv)}); err != nil {
		t.Fatalf("west ApplyInventory(pop-west): %v", err)
	}
	if _, err := eastCP.ApplyInventory(ctx, &v1.ApplyInventoryRequest{Source: "pop-east", YamlBytes: []byte(eastInv)}); err != nil {
		t.Fatalf("east ApplyInventory(pop-east): %v", err)
	}

	// 3c. Inventory cert refused with exit 65 across all forbidden operations.
	assertExit65 := func(label, wantReason string, err error) {
		t.Helper()
		code, reason := exitcode.FromError(err)
		if code != exitcode.AuthzDenied {
			t.Fatalf("%s: expected exit 65 (AuthzDenied), got code=%d reason=%q err=%v", label, code, reason, err)
		}
		if wantReason != "" && reason != wantReason {
			t.Fatalf("%s: expected reason %q, got %q", label, wantReason, reason)
		}
	}
	_, err = westCP.ApplyMeshConfig(ctx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)})
	assertExit65("inventory ApplyMeshConfig", "", err)
	_, err = westCP.ApplyInventory(ctx, &v1.ApplyInventoryRequest{Source: "pop-east", YamlBytes: []byte(westInv)})
	assertExit65("inventory cross-source ApplyInventory", "SOURCE_NOT_OWNED", err)
	_, err = westCP.DeleteInventorySource(ctx, &v1.DeleteInventorySourceRequest{Source: "pop-east"})
	assertExit65("inventory cross-source DeleteInventorySource", "SOURCE_NOT_OWNED", err)
	_, err = westCP.DeleteInventoryAgent(ctx, &v1.DeleteInventoryAgentRequest{Source: "pop-east", AgentId: "east-1"})
	assertExit65("inventory cross-source DeleteInventoryAgent", "SOURCE_NOT_OWNED", err)
	_, err = westPSK.RotatePSK(ctx, &v1.RotatePSKRequest{})
	assertExit65("inventory RotatePSK", "", err)
	_, err = westCP.GetHostPolicy(ctx, &v1.GetHostPolicyRequest{})
	assertExit65("inventory GetHostPolicy", "", err)

	// 3d. Deleting named agent west-1 commits without blocking, warns unknown_agent, and updates dangling_references.
	delResp, err := westCP.DeleteInventoryAgent(ctx, &v1.DeleteInventoryAgentRequest{Source: "pop-west", AgentId: "west-1"})
	if err != nil || !delResp.GetDeleted() {
		t.Fatalf("DeleteInventoryAgent(west-1) failed: resp=%+v err=%v", delResp, err)
	}
	if len(delResp.GetWarnings()) == 0 || !strings.Contains(delResp.GetWarnings()[0], "unknown_agent:west-1") {
		t.Fatalf("expected unknown_agent:west-1 warning, got %v", delResp.GetWarnings())
	}
	stResp, err := adminCP.GetStatus(ctx, &v1.GetStatusRequest{})
	if err != nil || len(stResp.GetDanglingReferences()) == 0 {
		t.Fatalf("expected dangling_references in GetStatus, got %+v err=%v", stResp, err)
	}

	// 3e. Pushing past max_instances_per_agent=4 fails loudly with exit 73 (CAPACITY_EXCEEDED).
	overCapWest := `kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.1"}}
  west-2:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.2"}}
  west-3:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.3"}}
  west-4:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.4"}}
  west-5:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.5"}}
`
	_, err = westCP.ApplyInventory(ctx, &v1.ApplyInventoryRequest{Source: "pop-west", YamlBytes: []byte(overCapWest)})
	if code, reason := exitcode.FromError(err); code != exitcode.CapExceeded || reason != "CAPACITY_EXCEEDED" {
		t.Fatalf("expected CAPACITY_EXCEEDED (exit 73), got code=%d reason=%q err=%v", code, reason, err)
	}

	// 4. Start live agent edge-1 configured with all 3 CP endpoints.
	agRuntime, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:            config.KindAgentCfg,
			SchemaVersion:   1,
			AgentID:         "edge-1",
			CPEndpoints:     []string{nodes[0].apiAddr, nodes[1].apiAddr, nodes[2].apiAddr},
			StateDir:        filepath.Join(baseDir, "edge1-state"),
			RuntimeDir:      runDir,
			AdminSocket:     filepath.Join(runDir, "edge1.sock"),
			CertPath:        edge1Cert,
			KeyPath:         edge1Key,
			TrustBundlePath: apiCA.pemPath,
			ServerName:      "cp.routesight.example",
		},
		SkipWatchdog:       true,
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("agent.New(edge-1): %v", err)
	}
	if err := agRuntime.Start(ctx); err != nil {
		t.Fatalf("agent.Start(edge-1): %v", err)
	}
	defer func() { _ = agRuntime.Stop() }()

	// Wait for initial bundle delivery to edge-1.
	waitAgent := func(cond func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for agent condition: %s (snap=%+v reconciles=%d)", desc, agRuntime.StatusSnapshot(), agRuntime.ReconcileCount())
	}
	waitAgent(func() bool {
		s := agRuntime.StatusSnapshot()
		return s.CPConnected && s.ConfigGeneration == 1 && s.BundleVersionToken != ""
	}, "initial bundle delivery gen=1")

	reconcilesBeforeTransfer := agRuntime.ReconcileCount()
	tokBeforeTransfer := agRuntime.StatusSnapshot().BundleVersionToken

	// 5. Real `cp cluster transfer-leadership` drill: leadership moves to another voter;
	//    held agent long-poll MUST fail over to the new leader within < 15s with NO bundle resent!
	targetIdx := (leaderIdx + 1) % 3
	if _, err := haClients[leaderIdx].TransferLeadership(ctx, &v1.TransferLeadershipRequest{TargetNodeId: nodes[targetIdx].id}); err != nil {
		t.Fatalf("TransferLeadership(%s -> %s): %v", nodes[leaderIdx].id, nodes[targetIdx].id, err)
	}
	newLeaderIdx := findLeaderIdx(leaderIdx)
	if newLeaderIdx == leaderIdx {
		t.Fatal("leadership did not move away from old leader")
	}

	// Prove via new leader's host-local agentRuntime (ListAgents) that edge-1 ACTUALLY
	// failed over to nodes[newLeaderIdx] with tokBeforeTransfer (eliminates false-pass race).
	newAdminConn := dialMTLS(t, nodes[newLeaderIdx].apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	newAdminCP := v1.NewControlPlaneClient(newAdminConn)
	newAdminPSK := v1.NewPSKServiceClient(newAdminConn)

	waitAgent(func() bool {
		la, lerr := newAdminCP.ListAgents(ctx, &v1.ListAgentsRequest{})
		if lerr != nil {
			return false
		}
		for _, a := range la.GetAgents() {
			if a.GetAgentId() == "edge-1" && a.GetLastSeenVersionToken() == tokBeforeTransfer {
				return agRuntime.StatusSnapshot().CPConnected
			}
		}
		return false
	}, "edge-1 actually polled new leader with unchanged token")
	// Give pollLoop a brief window to confirm no spurious re-reconciliation occurred.
	time.Sleep(500 * time.Millisecond)
	if agRuntime.ReconcileCount() != reconcilesBeforeTransfer {
		t.Fatalf("bundle was redundantly resent across leadership transfer: reconciles %d -> %d", reconcilesBeforeTransfer, agRuntime.ReconcileCount())
	}
	if agRuntime.StatusSnapshot().BundleVersionToken != tokBeforeTransfer {
		t.Fatalf("bundle version token drifted across leadership transfer without mutations")
	}

	// 6. Interleave mutations (RotatePSK + ApplyHostPolicy + ApplyMeshConfig) on new leader,
	//    then hard-crash the leader and verify surviving 2-voter quorum + agent failover!
	pskResp, err := newAdminPSK.RotatePSK(ctx, &v1.RotatePSKRequest{})
	if err != nil || pskResp.GetReceipt().GetGeneration() < 2 {
		t.Fatalf("RotatePSK on new leader failed: resp=%+v err=%v", pskResp, err)
	}

	// Apply HostPolicy serial=2 on new leader via HostAdmin.
	hpSerial2 := strings.Replace(hpTemplate, "serial: 1", "serial: 2", 1)
	if _, err := haClients[newLeaderIdx].ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: []byte(hpSerial2)}); err != nil {
		t.Fatalf("ApplyHostPolicy serial=2: %v", err)
	}

	// Crash current leader hard!
	nodes[newLeaderIdx].srv.Stop()
	nodes[newLeaderIdx].stopped = true

	// Surviving 2-voter quorum MUST elect a leader and accept MeshConfig gen 2!
	survLeaderIdx := findLeaderIdx(newLeaderIdx)
	survAdminConn := dialMTLS(t, nodes[survLeaderIdx].apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	survAdminCP := v1.NewControlPlaneClient(survAdminConn)
	meshYAML2 := `kind: MeshConfig
schema_version: 1
limits:
  max_instances_per_agent: 4
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
probes:
  p1:
    type: icmp
    interval: 25s
    timeout: 500ms
test_sets:
  edge_mesh:
    source_selector: {role: edge}
    target_selector: {role: edge}
    probes: [p1]
`
	mResp2, err := survAdminCP.ApplyMeshConfig(ctx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML2)})
	if err != nil {
		t.Fatalf("ApplyMeshConfig gen 2 on surviving quorum failed: %v", err)
	}
	if mResp2.GetReceipt().GetGeneration() != 2 {
		t.Fatalf("linearizability violation: expected mesh gen 2, got %d", mResp2.GetReceipt().GetGeneration())
	}

	// Live agent edge-1 MUST fail over to surviving leader and receive gen 2 within 15s!
	waitAgent(func() bool {
		s := agRuntime.StatusSnapshot()
		return s.CPConnected && s.ConfigGeneration == 2 && s.PSKGeneration == pskResp.GetReceipt().GetGeneration()
	}, "agent failover after leader crash to gen=2 + rotated PSK")

	// 7. Audit integrity check across ALL 3 CP nodes:
	//    - Every node's audit seq MUST start at 1 and be strictly contiguous (1, 2, 3, ...).
	//    - RBAC denials (Allowed==false) MUST be recorded.
	//    - Every committed mutation RPC MUST appear in the cluster audit logs.
	var totalDenies int
	auditedRPCs := make(map[string]int)
	for _, n := range nodes {
		recs, err := audit.Inspect(filepath.Join(n.stateDir, "audit"), audit.InspectFilter{})
		if err != nil {
			t.Fatalf("audit.Inspect(%s): %v", n.id, err)
		}
		var prevSeq uint64
		for _, r := range recs {
			if r.Seq != prevSeq+1 {
				t.Fatalf("node %s audit seq gap or non-1 start: prev=%d cur=%d", n.id, prevSeq, r.Seq)
			}
			prevSeq = r.Seq
			if !r.Allowed {
				totalDenies++
			} else {
				auditedRPCs[r.RPC]++
			}
		}
	}
	if totalDenies < 6 {
		t.Fatalf("expected >= 6 audited RBAC denials across cluster, got %d", totalDenies)
	}
	for rpc, minCount := range map[string]int{
		"/routesight.v1.ControlPlane/ApplyMeshConfig":      2,
		"/routesight.v1.ControlPlane/ApplyInventory":       2,
		"/routesight.v1.ControlPlane/DeleteInventoryAgent": 1,
		"/routesight.v1.PSKService/RotatePSK":              1,
		"/routesight.v1.HostAdmin/ApplyHostPolicy":         1,
		"/routesight.v1.HostAdmin/TransferLeadership":      1,
	} {
		if auditedRPCs[rpc] < minCount {
			t.Fatalf("expected >= %d audited commits for %s, got %d (all=%v)", minCount, rpc, auditedRPCs[rpc], auditedRPCs)
		}
	}
	_ = adminPSK
}
