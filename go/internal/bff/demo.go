package bff

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

// DemoCluster wraps a real in-process RouteSight Control Plane backed by bbolt + Raft
// so developers can iterate on the Web UI locally without external PKI or cluster setup.
type DemoCluster struct {
	Server    *cp.Server
	AdminSock string
	StateDir  string
	RunDir    string
	Cleanup   func()
}

// StartDemoCluster boots a real single-node Control Plane with realistic multi-region
// inventory sources, probes, listeners, test sets, reactive triggers, and simulated agent polls.
func StartDemoCluster(ctx context.Context, persistDir string) (*DemoCluster, error) {
	var baseDir string
	var cleanBase bool
	if persistDir != "" {
		baseDir = persistDir
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir demo dir: %w", err)
		}
	} else {
		var err error
		baseDir, err = os.MkdirTemp("", "routesight-ui-demo-*")
		if err != nil {
			return nil, fmt.Errorf("mkdirtemp demo dir: %w", err)
		}
		cleanBase = true
	}

	// Unix socket path must stay short (<104 bytes on macOS).
	runDir, err := os.MkdirTemp("/tmp", "rsui-*")
	if err != nil {
		if cleanBase {
			_ = os.RemoveAll(baseDir)
		}
		return nil, fmt.Errorf("mkdirtemp run dir: %w", err)
	}

	mkPath := filepath.Join(baseDir, "master.key")
	if _, err := os.Stat(mkPath); os.IsNotExist(err) {
		if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
			_ = os.RemoveAll(runDir)
			if cleanBase {
				_ = os.RemoveAll(baseDir)
			}
			return nil, fmt.Errorf("generate demo master key: %w", err)
		}
	}

	uid := uint32(os.Geteuid())
	hpPath := filepath.Join(baseDir, "host-policy.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
writer_cert_max_lifetime: 24h
host_admin_uids: [0, %d]
egress_relaxable: ["10.0.0.0/8"]
principals:
  admins: ["uri:cli:{name}:admin", "dns:admin.routesight.local"]
  operators: ["uri:cli:{name}", "dns:ops.routesight.local"]
  inventory: ["uri:inventory:{name}"]
  agents: ["uri:agent:{name}", "dns:{name}.agents.routesight.local"]
`, uid)
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		_ = os.RemoveAll(runDir)
		if cleanBase {
			_ = os.RemoveAll(baseDir)
		}
		return nil, err
	}

	stateDir := filepath.Join(baseDir, "state")
	srv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-demo-1",
			StateDir:       stateDir,
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
		},
	})
	if err != nil {
		_ = os.RemoveAll(runDir)
		if cleanBase {
			_ = os.RemoveAll(baseDir)
		}
		return nil, fmt.Errorf("init demo cp: %w", err)
	}
	if err := srv.Start(ctx); err != nil {
		_ = os.RemoveAll(runDir)
		if cleanBase {
			_ = os.RemoveAll(baseDir)
		}
		return nil, fmt.Errorf("start demo cp: %w", err)
	}

	adminCtx := auth.WithPrincipal(ctx, auth.Principal{
		Role:     auth.RoleHostAdmin,
		Identity: "demo-seed",
		AuthType: "local_uid",
	})
	if cs, _ := srv.GetClusterStatus(adminCtx, &v1.GetClusterStatusRequest{}); cs == nil || cs.GetClusterEpoch() == "" {
		if _, berr := srv.BootstrapCluster(adminCtx, &v1.BootstrapClusterRequest{Reason: "demo bootstrap"}); berr != nil {
			_ = srv.Stop()
			_ = os.RemoveAll(runDir)
			if cleanBase {
				_ = os.RemoveAll(baseDir)
			}
			return nil, fmt.Errorf("bootstrap demo cp: %w", berr)
		}
	}

	// Seed realistic fleet state only if mesh has not been applied yet.
	st, _ := srv.GetStatus(ctx, &v1.GetStatusRequest{})
	if st == nil || st.GetMeshGeneration() == 0 {
		if err := seedDemoState(ctx, srv); err != nil {
			_ = srv.Stop()
			_ = os.RemoveAll(runDir)
			if cleanBase {
				_ = os.RemoveAll(baseDir)
			}
			return nil, fmt.Errorf("seed demo state: %w", err)
		}
	}

	adminSock := filepath.Join(runDir, "admin.sock")
	return &DemoCluster{
		Server:    srv,
		AdminSock: adminSock,
		StateDir:  stateDir,
		RunDir:    runDir,
		Cleanup: func() {
			_ = srv.Stop()
			_ = os.RemoveAll(runDir)
			if cleanBase {
				_ = os.RemoveAll(baseDir)
			}
		},
	}, nil
}

func seedDemoState(ctx context.Context, srv *cp.Server) error {
	adminCtx := auth.WithPrincipal(ctx, auth.Principal{
		Role:     auth.RoleHostAdmin,
		Identity: "demo-seed",
		AuthType: "local_uid",
	})

	invK8s := `kind: Inventory
schema_version: 1
agents:
  iad-core-01:
    labels:
      site: us-east-1
      role: core
      tier: backbone
    advertised_endpoints:
      default: {address: "10.10.1.11"}
      udp_hmac: {address: "10.10.1.11", port: 19400}
      tcp_hmac: {address: "10.10.1.11", port: 19401}
  sjc-core-01:
    labels:
      site: us-west-2
      role: core
      tier: backbone
    advertised_endpoints:
      default: {address: "10.20.1.11"}
      udp_hmac: {address: "10.20.1.11", port: 19400}
      tcp_hmac: {address: "10.20.1.11", port: 19401}
  fra-core-01:
    labels:
      site: eu-central-1
      role: core
      tier: backbone
    advertised_endpoints:
      default: {address: "10.30.1.11"}
      udp_hmac: {address: "10.30.1.11", port: 19400}
      tcp_hmac: {address: "10.30.1.11", port: 19401}
  nrt-core-01:
    labels:
      site: ap-northeast-1
      role: core
      tier: backbone
    advertised_endpoints:
      default: {address: "10.40.1.11"}
      udp_hmac: {address: "10.40.1.11", port: 19400}
      tcp_hmac: {address: "10.40.1.11", port: 19401}
`
	if _, err := srv.ApplyInventory(adminCtx, &v1.ApplyInventoryRequest{
		Source:    "k8s-prod",
		YamlBytes: []byte(invK8s),
	}); err != nil {
		return fmt.Errorf("seed k8s-prod inventory: %w", err)
	}

	invEdge := `kind: Inventory
schema_version: 1
agents:
  lhr-edge-01:
    labels:
      site: eu-west-2
      role: edge
      tier: pop
    advertised_endpoints:
      default: {address: "10.50.2.10"}
      udp_hmac: {address: "10.50.2.10", port: 19400}
      tcp_hmac: {address: "10.50.2.10", port: 19401}
  ord-edge-02:
    labels:
      site: us-central-1
      role: edge
      tier: pop
    advertised_endpoints:
      default: {address: "10.60.2.10"}
      udp_hmac: {address: "10.60.2.10", port: 19400}
      tcp_hmac: {address: "10.60.2.10", port: 19401}
    disabled: false
`
	if _, err := srv.ApplyInventory(adminCtx, &v1.ApplyInventoryRequest{
		Source:    "edge-pops",
		YamlBytes: []byte(invEdge),
	}); err != nil {
		return fmt.Errorf("seed edge-pops inventory: %w", err)
	}

	meshYAML := `kind: MeshConfig
schema_version: 1
limits:
  max_probes_per_agent: 256
  max_instances_per_agent: 2048
  max_pps_per_agent: 1000
  max_triggers_per_probe: 8
  max_trigger_chain_depth: 4
  max_trigger_window: 5m
address_sets:
  corp_backbone:
    - "10.0.0.0/8"
  public_resolvers:
    - "1.1.1.1/32"
    - "8.8.8.8/32"
egress_policy:
  egress_denylist_exclude:
    - "@corp_backbone"
  allow:
    - "@corp_backbone"
    - "@public_resolvers"
target_groups:
  dns_canaries:
    targets:
      - name: cloudflare-dns
        address: "1.1.1.1"
        labels: {provider: cloudflare, service: dns}
      - name: google-dns
        address: "8.8.8.8"
        labels: {provider: google, service: dns}
listeners:
  udp_hmac:
    protocol: udp
    bind: "0.0.0.0"
    port: 19400
    auth: hmac
    replay_state_total: 16384
    replay_state_per_source: 64
    agent_selector:
      tier: backbone
  tcp_hmac:
    protocol: tcp
    bind: "0.0.0.0"
    port: 19401
    auth: hmac
    max_conns: 512
    idle_timeout: 5m
    agent_selector:
      tier: backbone
probes:
  icmp_baseline:
    type: icmp
    interval: 1s
    timeout: 500ms
    payload_bytes: 56
    log_icmp_anomaly_events: true
    labels: {plane: underlay}
  udp_owd_mesh:
    type: udp_twoway
    interval: 1s
    timeout: 500ms
    auth: hmac
    listener_ref: udp_hmac
    burst_size: 2
    burst_spacing: 25ms
    labels: {plane: underlay}
  tcp_app_health:
    type: tcp
    interval: 2s
    timeout: 1s
    app_ping: true
    auth: hmac
    listener_ref: tcp_hmac
    labels: {plane: transport}
  path_diag:
    type: path
    interval: 30s
    timeout: 2s
    max_hops: 24
    path_protocol: udp
    on_demand_only: true
    labels: {plane: diagnostic}
  pmtud_diag:
    type: pmtud
    interval: 60s
    timeout: 2s
    min_mtu: 1280
    max_mtu: 1500
    on_demand_only: true
    labels: {plane: diagnostic}
triggers:
  icmp_loss_to_path:
    source_probe: icmp_baseline
    target_probe: path_diag
    condition: 'loss_ratio("1m") > 0.05 && count("1m") >= 10'
    cooldown: 60s
    max_per_hour: 12
    pin_dst_addr: true
  udp_jitter_to_pmtud:
    source_probe: udp_owd_mesh
    target_probe: pmtud_diag
    condition: 'quantile("ipdv_upstream_ms", 0.95, "2m") > 25 || loss_ratio("1m") > 0.02'
    cooldown: 120s
    max_per_hour: 6
    pin_dst_addr: true
  tcp_fail_to_path:
    source_probe: tcp_app_health
    target_probe: path_diag
    condition: 'consecutive_losses >= 3'
    cooldown: 45s
    max_per_hour: 10
    pin_dst_addr: true
test_sets:
  backbone_full_mesh:
    source_selector: {tier: backbone}
    target_selector: {tier: backbone}
    probes: [icmp_baseline, udp_owd_mesh, tcp_app_health]
    triggers: [icmp_loss_to_path, udp_jitter_to_pmtud, tcp_fail_to_path]
    labels: {mesh: global-backbone}
  edge_to_backbone:
    source_selector: {role: edge}
    target_selector: {tier: backbone}
    probes: [icmp_baseline, udp_owd_mesh]
    triggers: [icmp_loss_to_path]
    labels: {mesh: edge-uplink}
  external_canaries:
    source_selector: {tier: backbone}
    target_group: dns_canaries
    probes: [icmp_baseline]
    triggers: [icmp_loss_to_path]
    labels: {mesh: internet-egress}
`
	if _, err := srv.ApplyMeshConfig(adminCtx, &v1.ApplyMeshConfigRequest{
		YamlBytes: []byte(meshYAML),
	}); err != nil {
		return fmt.Errorf("seed mesh config: %w", err)
	}

	// Simulate initial FetchConfig polls from 5 of 6 agents so runtime state & rollout status are live!
	for _, aid := range []string{"iad-core-01", "sjc-core-01", "fra-core-01", "nrt-core-01", "lhr-edge-01"} {
		agentCtx := auth.WithPrincipal(ctx, auth.Principal{
			Role:     auth.RoleAgent,
			Identity: aid,
			AuthType: "tls",
		})
		resp, err := srv.FetchConfig(agentCtx, &v1.FetchConfigRequest{AgentId: aid})
		if err == nil && resp.GetVersionToken() != "" {
			// Second poll with known_version_token so confirmedCurrent is recorded.
			_, _ = srv.FetchConfig(agentCtx, &v1.FetchConfigRequest{
				AgentId:           aid,
				KnownVersionToken: resp.GetVersionToken(),
				WaitSeconds:       0,
			})
		}
	}
	return nil
}
