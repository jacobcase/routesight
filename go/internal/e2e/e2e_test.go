package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cli/cmd"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc"
)

type directCPFetch struct {
	srv     *cp.Server
	agentID string
}

func (d directCPFetch) FetchConfig(ctx context.Context, req *v1.FetchConfigRequest, _ ...grpc.CallOption) (*v1.FetchConfigResponse, error) {
	actx := auth.WithPrincipal(ctx, auth.Principal{
		Role:     auth.RoleAgent,
		Identity: d.agentID,
		AuthType: "tls",
	})
	return d.srv.FetchConfig(actx, req)
}

func execCLI(args ...string) (string, string, int) {
	var outBuf, errBuf bytes.Buffer
	streams := &output.Streams{Out: &outBuf, Err: &errBuf}
	root := cmd.NewRootCmd(streams)
	root.SetArgs(args)
	err := root.Execute()
	if err != nil {
		errBuf.WriteString(err.Error())
	}
	code, _ := exitcode.FromError(err)
	return outBuf.String(), errBuf.String(), code
}

func TestFullStackControlPlaneCLIAgentAndPSKRotation(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rse2e-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	// 1. Generate master.key and HostPolicy authorizing current UID.
	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	uid := os.Geteuid()
	hpPath := filepath.Join(baseDir, "host-policy.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["10.99.0.0/16"]
principals:
  admins: ["dns:admin.example"]
  operators: ["dns:ops.example"]
  agents: ["dns:{name}.agents.example"]
`, uid)
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cpSock := filepath.Join(runDir, "cp.sock")
	agSock := filepath.Join(runDir, "ag.sock")

	// 2. Start live Control Plane over Unix socket with local_uid auth.
	cpSrv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-e2e-1",
			StateDir:       filepath.Join(baseDir, "cp-state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "host-admin",
					Network:         "unix",
					Address:         cpSock,
					AuthMode:        "local_uid",
					AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					SocketMode:      "0600",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("cp.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cpSrv.Start(ctx); err != nil {
		t.Fatalf("cpSrv.Start: %v", err)
	}
	defer cpSrv.Stop()

	haCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: fmt.Sprintf("uid:%d", uid), AuthType: "unix"})
	if _, err := cpSrv.BootstrapCluster(haCtx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	// 3. Apply Inventory + MeshConfig via real CLI over Unix gRPC.
	invPath := filepath.Join(baseDir, "inventory.yaml")
	invYAML := `kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: edge}
    advertised_endpoints:
      udp_main: {address: "10.99.0.1", port: 9400}
  edge-2:
    labels: {role: edge}
    advertised_endpoints:
      udp_main: {address: "10.99.0.2", port: 9400}
`
	if err := os.WriteFile(invPath, []byte(invYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := execCLI("--host-admin-socket", cpSock, "inventory", "apply", "-f", invPath)
	if code != 0 {
		t.Fatalf("cli inventory apply failed (code=%d): out=%q err=%q", code, out, errOut)
	}

	meshPath := filepath.Join(baseDir, "mesh.yaml")
	meshYAML := `kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["10.99.0.0/16"]
  allow: ["@all"]
listeners:
  udp_main:
    protocol: udp
    bind: "127.0.0.1"
    port: 19400
    auth: hmac
    agent_selector: {role: edge}
probes:
  udp_probe:
    type: udp_twoway
    interval: 10s
    timeout: 1s
    auth: hmac
    listener_ref: udp_main
test_sets:
  edge_mesh:
    source_selector: {role: edge}
    target_selector: {role: edge}
    probes: [udp_probe]
`
	if err := os.WriteFile(meshPath, []byte(meshYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = execCLI("--host-admin-socket", cpSock, "apply", "-f", meshPath)
	if code != 0 {
		t.Fatalf("cli apply failed (code=%d): out=%q err=%q", code, out, errOut)
	}

	// Diff against identical file must exit 0 ("no changes").
	out, _, code = execCLI("--host-admin-socket", cpSock, "diff", "-f", meshPath)
	if code != 0 || !strings.Contains(out, "no changes") {
		t.Fatalf("expected no diff (code 0), got code=%d out=%q", code, out)
	}

	// 4. Start live Agent polling CP and exposing AgentAdmin Unix socket.
	ag, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:          config.KindAgentCfg,
			SchemaVersion: 1,
			AgentID:       "edge-1",
			StateDir:      filepath.Join(baseDir, "ag-state"),
			RuntimeDir:    runDir,
			AdminSocket:   agSock,
		},
		FetchClient:        directCPFetch{srv: cpSrv, agentID: "edge-1"},
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := ag.Start(ctx); err != nil {
		t.Fatalf("agent.Start: %v", err)
	}
	defer ag.Stop()

	// Wait for agent to pull config_generation=1 & psk_generation=1.
	deadline := time.Now().Add(4 * time.Second)
	var tok1 string
	for time.Now().Before(deadline) {
		st := ag.StatusSnapshot()
		if st.ConfigGeneration == 1 && st.PSKGeneration == 1 && st.BundleVersionToken != "" {
			tok1 = st.BundleVersionToken
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if tok1 == "" {
		t.Fatalf("agent did not reconcile initial bundle: %+v", ag.StatusSnapshot())
	}

	// 5. Query live AgentAdmin via CLI `routesight agent status`.
	out, errOut, code = execCLI("--agent-socket", agSock, "agent", "status", "--json")
	if code != 0 || !strings.Contains(out, `"agent_id":"edge-1"`) {
		t.Fatalf("cli agent status failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 6. Rotate PSK via CLI and verify live long-poll agent picks up psk_generation=2 automatically!
	out, errOut, code = execCLI("--host-admin-socket", cpSock, "psk", "rotate", "--yes", "--reason", "e2e test")
	if code != 0 || !strings.Contains(out, "rotated PSK") {
		t.Fatalf("cli psk rotate failed: code=%d out=%q err=%q", code, out, errOut)
	}

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := ag.StatusSnapshot()
		if st.PSKGeneration == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st := ag.StatusSnapshot(); st.PSKGeneration != 2 {
		t.Fatalf("agent did not pick up rotated PSK: %+v", st)
	}

	// 7. Inspect CP status, agents, and audit log via CLI.
	out, errOut, code = execCLI("--host-admin-socket", cpSock, "inspect", "status")
	if code != 0 || !strings.Contains(out, "cp-e2e-1") {
		t.Fatalf("cli inspect status failed: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = execCLI("--host-admin-socket", cpSock, "cp", "audit", "inspect")
	if code != 0 || !strings.Contains(out, "RotatePSK") {
		t.Fatalf("cli cp audit inspect failed: code=%d out=%q err=%q", code, out, errOut)
	}
}
