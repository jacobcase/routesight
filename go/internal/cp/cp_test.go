package cp_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

func TestControlPlaneEndToEndLifecycle(t *testing.T) {
	dir := t.TempDir()
	mkPath := filepath.Join(dir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	hpPath := filepath.Join(dir, "host-policy.yaml")
	hpYAML := `kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, 501]
egress_relaxable: ["10.0.0.0/8"]
principals:
  admins: ["dns:admin.example"]
  operators: ["dns:ops.example"]
  agents: ["dns:{name}.agents.example"]
`
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	runDir, err := os.MkdirTemp("/tmp", "rscp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	srv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-1",
			StateDir:       filepath.Join(dir, "state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
		},
	})
	if err != nil {
		t.Fatalf("cp.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	hostAdminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: "uid:0", AuthType: "local_uid"})
	if _, err := srv.BootstrapCluster(hostAdminCtx, &v1.BootstrapClusterRequest{Reason: "test bootstrap"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	adminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleAdmin, Identity: "admin.example", AuthType: "tls"})

	// 1. Apply Inventory with 2 agents.
	invYAML := `kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: edge}
    advertised_endpoints:
      udp_main: {address: "10.0.0.1", port: 9400}
  edge-2:
    labels: {role: edge}
    advertised_endpoints:
      udp_main: {address: "10.0.0.2", port: 9400}
`
	invResp, err := srv.ApplyInventory(adminCtx, &v1.ApplyInventoryRequest{YamlBytes: []byte(invYAML)})
	if err != nil {
		t.Fatalf("ApplyInventory: %v", err)
	}
	if !invResp.GetChanged() || invResp.GetAgentCount() != 2 || invResp.GetReceipt().GetMutationSeq() == 0 {
		t.Fatalf("unexpected ApplyInventory resp: %+v", invResp)
	}

	// 2. Apply MeshConfig.
	meshYAML := `kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
listeners:
  udp_main:
    protocol: udp
    bind: "0.0.0.0"
    port: 9400
    auth: hmac
    agent_selector: {role: edge}
probes:
  udp_base:
    type: udp_twoway
    interval: 1s
    timeout: 500ms
    auth: hmac
    listener_ref: udp_main
test_sets:
  full_mesh:
    source_selector: {role: edge}
    target_selector: {role: edge}
    probes: [udp_base]
`
	meshResp, err := srv.ApplyMeshConfig(adminCtx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)})
	if err != nil {
		t.Fatalf("ApplyMeshConfig: %v", err)
	}
	if !meshResp.GetChanged() || meshResp.GetAffectedAgents() != 2 {
		t.Fatalf("unexpected ApplyMeshConfig resp: %+v", meshResp)
	}

	// 3. Agent FetchConfig receives bundle with scoped HKDF pair keys (2 keys: outbound + inbound).
	agentCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleAgent, Identity: "edge-1", AuthType: "tls"})
	fc1, err := srv.FetchConfig(agentCtx, &v1.FetchConfigRequest{AgentId: "edge-1"})
	if err != nil {
		t.Fatalf("FetchConfig initial: %v", err)
	}
	if fc1.GetUnchanged() || fc1.GetBundle() == nil {
		t.Fatalf("expected full bundle on initial fetch")
	}
	if len(fc1.GetBundle().GetProbes()) != 1 || len(fc1.GetBundle().GetListeners()) != 1 {
		t.Fatalf("expected 1 probe and 1 listener, got %d/%d", len(fc1.GetBundle().GetProbes()), len(fc1.GetBundle().GetListeners()))
	}
	if len(fc1.GetBundle().GetKeys()) != 2 {
		t.Fatalf("expected 2 directional pair keys (edge-1->edge-2 and edge-2->edge-1), got %d", len(fc1.GetBundle().GetKeys()))
	}

	// 4. Long-poll FetchConfig wakes up immediately when PSK is rotated.
	pollDone := make(chan *v1.FetchConfigResponse, 1)
	go func() {
		r, perr := srv.FetchConfig(agentCtx, &v1.FetchConfigRequest{
			AgentId:           "edge-1",
			KnownVersionToken: fc1.GetVersionToken(),
			WaitSeconds:       10,
		})
		if perr == nil {
			pollDone <- r
		}
	}()
	time.Sleep(50 * time.Millisecond)

	rotResp, err := srv.RotatePSK(adminCtx, &v1.RotatePSKRequest{Reason: "scheduled rotation"})
	if err != nil {
		t.Fatalf("RotatePSK: %v", err)
	}
	if rotResp.GetNewPrimary().GetKeyId() < 2 {
		t.Fatalf("expected rotated key_id >= 2, got %d", rotResp.GetNewPrimary().GetKeyId())
	}

	select {
	case fc2 := <-pollDone:
		if fc2.GetUnchanged() || fc2.GetVersionToken() == fc1.GetVersionToken() {
			t.Fatalf("expected new bundle after PSK rotation")
		}
		// 2-gen overlap: primary + secondary -> 4 directional pair keys.
		if len(fc2.GetBundle().GetKeys()) != 4 {
			t.Fatalf("expected 4 pair keys during 2-gen rotation window, got %d", len(fc2.GetBundle().GetKeys()))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for long-poll wakeup on RotatePSK")
	}

	// 5. Operator GetAgentBundle redacts raw pair_key material.
	opBundle, err := srv.GetAgentBundle(adminCtx, &v1.GetAgentBundleRequest{AgentId: "edge-1"})
	if err != nil {
		t.Fatalf("GetAgentBundle: %v", err)
	}
	for _, k := range opBundle.GetBundle().GetKeys() {
		if len(k.GetPairKey()) != 0 {
			t.Fatal("operator GetAgentBundle must redact PairKey bytes")
		}
	}

	// 6. ExplainEgress denies cloud metadata and allows 10.0.0.1.
	egMeta, err := srv.ExplainEgress(adminCtx, &v1.ExplainEgressRequest{Address: "169.254.169.254"})
	if err != nil || egMeta.GetDecision().GetAllowed() {
		t.Fatalf("expected 169.254.169.254 denied, got %+v err=%v", egMeta, err)
	}
	egOK, err := srv.ExplainEgress(adminCtx, &v1.ExplainEgressRequest{Address: "10.0.0.1"})
	if err != nil || !egOK.GetDecision().GetAllowed() {
		t.Fatalf("expected 10.0.0.1 allowed, got %+v err=%v", egOK, err)
	}

	// 7. InspectAudit shows recorded mutations.
	aud, err := srv.InspectAudit(adminCtx, &v1.InspectAuditRequest{Limit: 20})
	if err != nil || len(aud.GetRecords()) < 3 {
		t.Fatalf("expected >= 3 audit records, got %d err=%v", len(aud.GetRecords()), err)
	}
}
