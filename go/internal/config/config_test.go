package config_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
)

func TestStrictYAMLAndByteScan(t *testing.T) {
	// Reject UTF-8 BOM and bidi override.
	if err := config.ScanSafeConfigBytes([]byte("\xEF\xBB\xBFkind: MeshConfig\n")); err == nil {
		t.Fatal("expected BOM to be rejected")
	}
	if err := config.ScanSafeConfigBytes([]byte("kind: MeshConfig # \u202Eevil\n")); err == nil {
		t.Fatal("expected bidi override to be rejected")
	}

	// Reject YAML 1.1 boolean "yes".
	badBool := `
kind: MeshConfig
schema_version: 1
probes:
  p1:
    type: icmp
    interval: 1s
    timeout: 500ms
    dont_fragment: yes
`
	if _, err := config.ParseMeshConfig([]byte(badBool)); err == nil {
		t.Fatal("expected YAML 1.1 bool 'yes' to be rejected")
	}

	// Reject unknown fields.
	unknownField := `
kind: MeshConfig
schema_version: 1
bogus_key: 123
`
	if _, err := config.ParseMeshConfig([]byte(unknownField)); err == nil {
		t.Fatal("expected unknown YAML field to be rejected")
	}
}

func TestEgressEvaluatorLayersAndNAT64(t *testing.T) {
	ev, err := config.NewEgressEvaluator(config.EgressPolicy{
		DenylistExclude: []string{"10.20.0.0/16"},
		Deny:            []string{"10.20.99.0/24", "@bad-nets"},
		Allow:           []string{"@all"},
	}, map[string][]string{
		"bad-nets": {"198.51.100.0/24", "1.1.1.0/24"},
	})
	if err != nil {
		t.Fatalf("NewEgressEvaluator: %v", err)
	}

	cases := []struct {
		ip      string
		allowed bool
		layer   int
	}{
		{"8.8.8.8", true, 3},
		{"169.254.169.254", false, 2},            // cloud metadata link-local
		{"::ffff:169.254.169.254", false, 2},     // IPv4-mapped metadata
		{"64:ff9b::169.254.169.254", false, 2},   // RFC 6052 well-known NAT64 metadata
		{"64:ff9b:1::169.254.169.254", false, 2}, // RFC 8215 /96 NAT64 metadata
		{"64:ff9b:1:a9fe:0:a9fe::", false, 2},    // RFC 8215 /48 NAT64 metadata (bytes 6,7=a9fe, 9,10=a9fe -> 169.254.169.254)
		{"10.20.1.5", true, 3},                   // excluded from @private and allowed by @all
		{"10.20.99.5", false, 2},                 // explicit deny beats exclude+allow
		{"10.21.1.5", false, 2},                  // still in @private
		{"1.1.1.1", false, 2},                    // explicit deny via address set
		{"64:ff9b::1.1.1.1", false, 2},           // NAT64 explicit deny
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		dec := ev.Explain(addr)
		if dec.Allowed != tc.allowed || dec.Layer != tc.layer {
			t.Errorf("Explain(%s) = {allowed:%v layer:%d rule:%q}, want {allowed:%v layer:%d}",
				tc.ip, dec.Allowed, dec.Layer, dec.Rule, tc.allowed, tc.layer)
		}
	}

	// Zoned IPv6 must fail Layer 0.
	zoned := netip.MustParseAddr("fe80::1%eth0")
	if dec := ev.Explain(zoned); dec.Allowed || dec.Layer != 0 {
		t.Fatalf("expected zoned IPv6 Layer 0 deny, got %+v", dec)
	}

	// NAT64 dual-evaluation on allowSet: IPv6-only allow must NOT allow 64:ff9b::8.8.8.8 without IPv4 allow.
	evV6Only, err := config.NewEgressEvaluator(config.EgressPolicy{
		Allow: []string{"64:ff9b::/96"},
	}, nil)
	if err != nil {
		t.Fatalf("NewEgressEvaluator v6only: %v", err)
	}
	if dec := evV6Only.Explain(netip.MustParseAddr("64:ff9b::8.8.8.8")); dec.Allowed {
		t.Fatalf("expected NAT64 embedded IPv4 to require allowSet match, got %+v", dec)
	}

	// Layer-0 HostPolicy bounds: empty egress_relaxable must block 10.20.1.5 even with mesh exclude.
	evBounds, err := config.NewEgressEvaluatorWithBounds(config.EgressPolicy{
		DenylistExclude: []string{"10.20.0.0/16"},
		Allow:           []string{"@all"},
	}, config.EgressBounds{
		Relaxable: nil,
		Ceiling:   []string{"8.8.8.0/24"},
	}, nil)
	if err != nil {
		t.Fatalf("NewEgressEvaluatorWithBounds: %v", err)
	}
	if dec := evBounds.Explain(netip.MustParseAddr("10.20.1.5")); dec.Allowed || dec.Layer != 0 {
		t.Fatalf("expected Layer 0 deny, got %+v", dec)
	}
	if err := evBounds.ValidateRelaxationBounds(nil); err == nil {
		t.Fatal("expected ValidateRelaxationBounds to reject relaxing outside egress_relaxable")
	}
}

func TestTriggerExprSandbox(t *testing.T) {
	ct, err := config.CompileTriggerExprForProbe(`loss_ratio("1m") > 0.2 && consecutive_losses >= 3 && quantile("rtt_ms", 0.95, "1m") > 50.0`, config.ProbeUDPTwoWay, 5*time.Minute)
	if err != nil {
		t.Fatalf("valid trigger expr rejected: %v", err)
	}
	if ct.MaxWindow != time.Minute {
		t.Fatalf("expected MaxWindow=1m, got %s", ct.MaxWindow)
	}

	// Disallowed cases: builtin call, window > max, bad quantile, unknown field, non-bool.
	badExprs := []string{
		`len("abc") > 0`,
		`loss_ratio("10m") > 0.1`,
		`loss_ratio("0s") > 0.1`,
		`quantile("rtt_ms", 1.0, "1m") > 10`,
		`mean("nonexistent", "1m") > 0`,
		`unknown_func("1m") > 0`,
		`1 + 2`, // not bool
	}
	for _, exprStr := range badExprs {
		if _, err := config.CompileTriggerExprForProbe(exprStr, config.ProbeICMP, 5*time.Minute); err == nil {
			t.Errorf("expected trigger expr %q to be rejected", exprStr)
		}
	}
}

func TestValidateMeshFanoutSelfPairAndDAG(t *testing.T) {
	meshYAML := `
kind: MeshConfig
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
    agent_selector:
      role: edge
probes:
  udp_base:
    type: udp_twoway
    interval: 1s
    timeout: 500ms
    auth: hmac
    listener_ref: udp_main
  path_diag:
    type: path
    interval: 10s
    timeout: 3s
    max_hops: 16
    on_demand_only: true
triggers:
  on_loss:
    source_probe: udp_base
    target_probe: path_diag
    condition: 'loss_ratio("1m") > 0.1'
    cooldown: 30s
test_sets:
  full_mesh:
    source_selector:
      role: edge
    target_selector:
      role: edge
    probes: [udp_base]
    triggers: [on_loss]
`
	invYAML := `
kind: Inventory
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
	mesh, err := config.ParseMeshConfig([]byte(meshYAML))
	if err != nil {
		t.Fatalf("ParseMeshConfig: %v", err)
	}
	inv, err := config.ParseInventory([]byte(invYAML))
	if err != nil {
		t.Fatalf("ParseInventory: %v", err)
	}
	vm, err := config.ValidateMesh(mesh, inv)
	if err != nil {
		t.Fatalf("ValidateMesh: %v", err)
	}
	// Each agent should have exactly 1 instance (self-pair omitted) and 1 listener.
	for _, aid := range []string{"edge-1", "edge-2"} {
		plan := vm.AgentPlans[aid]
		if len(plan.Instances) != 1 {
			t.Fatalf("agent %s: expected 1 instance (self-pair omitted), got %d", aid, len(plan.Instances))
		}
		if plan.Instances[0].TargetAgent == aid {
			t.Fatalf("agent %s scheduled self-pair!", aid)
		}
		if len(plan.Listeners) != 1 {
			t.Fatalf("agent %s: expected 1 listener, got %d", aid, len(plan.Listeners))
		}
	}

	// Introducing a trigger cycle must fail validation.
	mesh.Triggers["cycle_back"] = config.TriggerDef{
		SourceProbe: "path_diag",
		TargetProbe: "udp_base",
		Condition:   `consecutive_unreached >= 1`,
		Cooldown:    config.Duration{Duration: 10 * time.Second},
	}
	if _, err := config.ValidateMesh(mesh, inv); err == nil {
		t.Fatal("expected trigger cycle to be rejected")
	}
}
