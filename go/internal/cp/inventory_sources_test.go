package cp_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

func TestNamedInventorySourcesRBACDanglingRefsAndCapacityExit73(t *testing.T) {
	dir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsinv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(dir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	hpPath := filepath.Join(dir, "host-policy.yaml")
	hpYAML := `kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0]
egress_relaxable: ["10.0.0.0/8"]
principals:
  admins: ["dns:admin.example"]
  inventory: ["uri:spiffe://corp.example/inventory/{name}"]
  agents: ["dns:{name}.agents.example"]
`
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-inv",
			StateDir:       filepath.Join(dir, "state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	hostAdminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: "uid:0", AuthType: "local_uid"})
	if _, err := srv.BootstrapCluster(hostAdminCtx, &v1.BootstrapClusterRequest{Reason: "test bootstrap"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	adminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleAdmin, Identity: "admin.example", AuthType: "tls"})
	westCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleInventory, Identity: "pop-west", AuthType: "tls"})
	eastCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleInventory, Identity: "pop-east", AuthType: "tls"})

	// 1. Bootstrap mesh with zero dynamic agents (selector-based TestSet + tight max_instances_per_agent=2).
	meshYAML := `kind: MeshConfig
schema_version: 1
limits:
  max_instances_per_agent: 2
egress_policy:
  egress_denylist_exclude: ["10.0.0.0/8"]
  allow: ["@all"]
probes:
  p1:
    type: icmp
    interval: 1s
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
	if _, err := srv.ApplyMeshConfig(adminCtx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)}); err != nil {
		t.Fatalf("ApplyMeshConfig at zero agents should succeed: %v", err)
	}

	// 2. pop-west cert applies source "pop-west"; pop-east cert applies source "pop-east".
	westInv := `kind: Inventory
schema_version: 1
agents:
  west-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.1"}}
`
	eastInv := `kind: Inventory
schema_version: 1
agents:
  east-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.2.0.1"}}
`
	if _, err := srv.ApplyInventory(westCtx, &v1.ApplyInventoryRequest{Source: "pop-west", YamlBytes: []byte(westInv)}); err != nil {
		t.Fatalf("west ApplyInventory: %v", err)
	}
	if _, err := srv.ApplyInventory(eastCtx, &v1.ApplyInventoryRequest{Source: "pop-east", YamlBytes: []byte(eastInv)}); err != nil {
		t.Fatalf("east ApplyInventory: %v", err)
	}

	// 3. Cross-source write by pop-west targeting pop-east MUST fail with SOURCE_NOT_OWNED (exit 65) and be audited.
	_, err = srv.ApplyInventory(westCtx, &v1.ApplyInventoryRequest{Source: "pop-east", YamlBytes: []byte(westInv)})
	code, reason := exitcode.FromError(err)
	if code != exitcode.AuthzDenied || reason != "SOURCE_NOT_OWNED" {
		t.Fatalf("expected SOURCE_NOT_OWNED (exit 65), got code=%d reason=%q err=%v", code, reason, err)
	}
	srcs, err := srv.ListInventorySources(adminCtx, &v1.ListInventorySourcesRequest{})
	if err != nil || len(srcs.GetSources()) != 2 {
		t.Fatalf("expected 2 inventory sources, got %+v err=%v", srcs, err)
	}

	// 4. Deleting named agent west-1 commits without blocking and records unknown_agent warning + GetStatus dangling_references.
	delResp, err := srv.DeleteInventoryAgent(westCtx, &v1.DeleteInventoryAgentRequest{Source: "pop-west", AgentId: "west-1"})
	if err != nil || !delResp.GetDeleted() {
		t.Fatalf("DeleteInventoryAgent west-1 should commit without blocking: resp=%+v err=%v", delResp, err)
	}
	if len(delResp.GetWarnings()) == 0 || !strings.Contains(delResp.GetWarnings()[0], "unknown_agent:west-1") {
		t.Fatalf("expected unknown_agent:west-1 warning, got %v", delResp.GetWarnings())
	}
	st, err := srv.GetStatus(adminCtx, &v1.GetStatusRequest{})
	if err != nil || len(st.GetDanglingReferences()) == 0 {
		t.Fatalf("expected dangling_references in GetStatus, got %+v err=%v", st, err)
	}

	// 5. Adding 3 more agents into pop-west pushes east-1 to 3 instances (> max_instances_per_agent=2) -> fails with exit 73!
	bigWest := `kind: Inventory
schema_version: 1
agents:
  west-1:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.1"}}
  west-2:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.2"}}
  west-3:
    labels: {role: edge}
    advertised_endpoints: {default: {address: "10.1.0.3"}}
`
	_, err = srv.ApplyInventory(westCtx, &v1.ApplyInventoryRequest{Source: "pop-west", YamlBytes: []byte(bigWest)})
	code, reason = exitcode.FromError(err)
	if code != exitcode.CapExceeded || reason != "CAPACITY_EXCEEDED" {
		t.Fatalf("expected CAPACITY_EXCEEDED (exit 73), got code=%d reason=%q err=%v", code, reason, err)
	}
}
