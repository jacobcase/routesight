package config

import (
	"testing"
	"time"
)

func FuzzParseMeshConfig(f *testing.F) {
	f.Add([]byte(`api_version: v1
kind: MeshConfig
mesh:
  name: prod
probes:
  p1:
    type: icmp_echo
    interval: 1s
    reply_timeout: 500ms
test_sets:
  ts1:
    sources: ["a1"]
    targets: [{address: "192.0.2.1"}]
    probes: ["p1"]
`))
	f.Add([]byte("api_version: v1\nkind: MeshConfig\n&anchor\n"))
	f.Add([]byte("api_version: v1\nkind: MeshConfig\nunknown_field: yes\n"))
	f.Add([]byte("\x00\x01\x02\x1b[31m"))

	inv := &Inventory{
		Kind:          KindInventory,
		SchemaVersion: 1,
		Agents: map[string]AgentEntry{
			"a1": {},
		},
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		mesh, err := ParseMeshConfig(data)
		if err != nil {
			return
		}
		_, _ = ValidateMeshWithOptions(mesh, inv, true)
	})
}

func FuzzParseHostPolicy(f *testing.F) {
	f.Add([]byte(`api_version: v1
kind: HostPolicy
principals:
  admins: ["spiffe://example.org/admin"]
  agents: ["spiffe://example.org/agent/*"]
ceilings:
  probe_instances_per_agent: 256
`))
	f.Add([]byte("api_version: v1\nkind: HostPolicy\nceilings:\n  probe_instances_per_agent: 0\n"))
	f.Add([]byte("kind: HostPolicy\ndenylist:\n  - serial_hex: nothex\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		hp, err := ParseHostPolicy(data)
		if err != nil {
			return
		}
		_ = ValidateHostPolicy(hp)
	})
}

func FuzzCompileTriggerExpr(f *testing.F) {
	f.Add(`lost && consecutive_losses >= 3`)
	f.Add(`loss_ratio("60s") > 0.2 || quantile("rtt_ms", 0.99, "5m") > 150.0`)
	f.Add(`rate_exceeding("rtt_ms", 50, "30s") >= 0.5 && count("1m") >= 10`)
	f.Add(`connect_failed && consecutive_connect_failures >= 2`)
	f.Add(`path_changed && hops > 12`)
	f.Add(`mtu_changed && path_mtu < 1400`)
	f.Add(`((((((((((((((((((lost))))))))))))))))))`)
	f.Add(`probe matches ".*"`)
	f.Add(``)

	probeTypes := []ProbeType{"", ProbeICMP, ProbeUDPTwoWay, ProbeTCP, ProbePath, ProbePMTUD}

	f.Fuzz(func(t *testing.T, exprSrc string) {
		if len(exprSrc) > 2048 {
			return
		}
		_, _ = CompileTriggerExpr(exprSrc, 10*time.Minute)
		for _, pt := range probeTypes {
			_, _ = CompileTriggerExprForProbe(exprSrc, pt, 10*time.Minute)
		}
	})
}
