package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/klauspost/compress/s2"
	"google.golang.org/protobuf/encoding/protowire"
)

type decodedSeries struct {
	Labels map[string]string
	Value  float64
}

func decodeRemoteWrite(snappyBody []byte) ([]decodedSeries, error) {
	raw, err := s2.Decode(nil, snappyBody)
	if err != nil {
		return nil, err
	}
	var out []decodedSeries
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		raw = raw[n:]
		if num == 1 && typ == protowire.BytesType {
			tsBytes, m := protowire.ConsumeBytes(raw)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			raw = raw[m:]
			ds := decodedSeries{Labels: make(map[string]string)}
			for len(tsBytes) > 0 {
				fnum, ftyp, fn := protowire.ConsumeTag(tsBytes)
				if fn < 0 {
					return nil, protowire.ParseError(fn)
				}
				tsBytes = tsBytes[fn:]
				switch {
				case fnum == 1 && ftyp == protowire.BytesType:
					lb, lm := protowire.ConsumeBytes(tsBytes)
					if lm < 0 {
						return nil, protowire.ParseError(lm)
					}
					tsBytes = tsBytes[lm:]
					var k, v string
					for len(lb) > 0 {
						lnum, ltyp, ln := protowire.ConsumeTag(lb)
						if ln < 0 {
							return nil, protowire.ParseError(ln)
						}
						lb = lb[ln:]
						if ltyp == protowire.BytesType {
							s, sn := protowire.ConsumeString(lb)
							if sn < 0 {
								return nil, protowire.ParseError(sn)
							}
							lb = lb[sn:]
							switch lnum {
							case 1:
								k = s
							case 2:
								v = s
							}
						} else {
							sn := protowire.ConsumeFieldValue(lnum, ltyp, lb)
							if sn < 0 {
								return nil, protowire.ParseError(sn)
							}
							lb = lb[sn:]
						}
					}
					ds.Labels[k] = v
				case fnum == 2 && ftyp == protowire.BytesType:
					sb, sm := protowire.ConsumeBytes(tsBytes)
					if sm < 0 {
						return nil, protowire.ParseError(sm)
					}
					tsBytes = tsBytes[sm:]
					for len(sb) > 0 {
						snum, styp, sn := protowire.ConsumeTag(sb)
						if sn < 0 {
							return nil, protowire.ParseError(sn)
						}
						sb = sb[sn:]
						if snum == 1 && styp == protowire.Fixed64Type {
							bits, bn := protowire.ConsumeFixed64(sb)
							if bn < 0 {
								return nil, protowire.ParseError(bn)
							}
							sb = sb[bn:]
							ds.Value = math.Float64frombits(bits)
						} else {
							bn := protowire.ConsumeFieldValue(snum, styp, sb)
							if bn < 0 {
								return nil, protowire.ParseError(bn)
							}
							sb = sb[bn:]
						}
					}
				default:
					sk := protowire.ConsumeFieldValue(fnum, ftyp, tsBytes)
					if sk < 0 {
						return nil, protowire.ParseError(sk)
					}
					tsBytes = tsBytes[sk:]
				}
			}
			out = append(out, ds)
		} else {
			sk := protowire.ConsumeFieldValue(num, typ, raw)
			if sk < 0 {
				return nil, protowire.ParseError(sk)
			}
			raw = raw[sk:]
		}
	}
	return out, nil
}

func TestTelemetryEndToEndRemoteWriteAndVictoriaLogs(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rstelem-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	// 1. Start local mock VictoriaMetrics (Remote-Write 1.0) & VictoriaLogs (/insert/jsonline) HTTP collectors.
	const wantToken = "rs-e2e-secret-token"
	tokenPath := filepath.Join(baseDir, "telemetry.token")
	if err := os.WriteFile(tokenPath, []byte(wantToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var vmMu sync.Mutex
	var vmSeries []decodedSeries
	var vmAuthSeen int
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Content-Encoding") != "snappy" || r.Header.Get("X-Prometheus-Remote-Write-Version") != "0.1.0" {
			http.Error(w, "bad remote write headers", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		series, err := decodeRemoteWrite(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		vmMu.Lock()
		vmAuthSeen++
		vmSeries = append(vmSeries, series...)
		vmMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer vmSrv.Close()

	var vlMu sync.Mutex
	var vlRecords []map[string]any
	vlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sc := bufio.NewScanner(bytes.NewReader(body))
		vlMu.Lock()
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				vlRecords = append(vlRecords, m)
			}
		}
		vlMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer vlSrv.Close()

	// 2. Start CP with MetricsPush + AuditLog.ForwardEndpoint wired to our collectors.
	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	hpPath := filepath.Join(baseDir, "host-policy.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
egress_relaxable: ["127.0.0.0/8"]
principals:
  admins: ["dns:admin.example"]
  agents: ["dns:{name}.agents.example"]
`, os.Geteuid())
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	bTrue := config.StrictBool(true)
	cpSrv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-telem-1",
			StateDir:       filepath.Join(baseDir, "cp-state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
			MetricsPush: config.MetricsPushConfig{
				Endpoint:              vmSrv.URL + "/api/v1/write",
				FlushInterval:         config.Duration{Duration: 250 * time.Millisecond},
				BearerTokenPath:       tokenPath,
				AllowInsecureLoopback: &bTrue,
			},
			AuditLog: config.AuditLogConfig{
				Dir:             filepath.Join(baseDir, "cp-audit"),
				ForwardEndpoint: vlSrv.URL + "/insert/jsonline",
				AllowInsecure:   &bTrue,
			},
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "admin-unix",
					Network:         "unix",
					Address:         filepath.Join(runDir, "cp-admin.sock"),
					AuthMode:        "local_uid",
					AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
					SocketMode:      "0600",
				},
			},
		},
		SkipWatchdog: true,
	})
	if err != nil {
		t.Fatalf("cp.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cpSrv.Start(ctx); err != nil {
		t.Fatalf("cpSrv.Start: %v", err)
	}
	haCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: fmt.Sprintf("uid:%d", os.Geteuid()), AuthType: "unix"})
	if _, err := cpSrv.BootstrapCluster(haCtx, &v1.BootstrapClusterRequest{}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	// 3. Apply Inventory + MeshConfig with 2 agents (edge-1 probing edge-2 via UDP HMAC on loopback + a denied egress probe).
	adminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleAdmin, Identity: "admin.example", AuthType: "tls"})
	invYAML := `kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: prober}
  edge-2:
    labels: {role: reflector}
    advertised_endpoints:
      udp_main: {address: "127.0.0.1", port: 29402}
`
	if _, err := cpSrv.ApplyInventory(adminCtx, &v1.ApplyInventoryRequest{YamlBytes: []byte(invYAML)}); err != nil {
		t.Fatalf("ApplyInventory: %v", err)
	}
	meshYAML := `kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["127.0.0.0/8"]
  allow: ["@all"]
listeners:
  udp_main:
    protocol: udp
    bind: "127.0.0.1"
    port: 29402
    auth: hmac
    agent_selector: {role: reflector}
probes:
  udp_hmac:
    type: udp_twoway
    interval: 200ms
    timeout: 500ms
    auth: hmac
    listener_ref: udp_main
test_sets:
  e2e_udp:
    source_selector: {role: prober}
    target_selector: {role: reflector}
    probes: [udp_hmac]
`
	if _, err := cpSrv.ApplyMeshConfig(adminCtx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)}); err != nil {
		t.Fatalf("ApplyMeshConfig: %v", err)
	}

	// 4. Start reflector agent (edge-2) and prober agent (edge-1) with metrics push + eventlog forwarding!
	ag2, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:          config.KindAgentCfg,
			SchemaVersion: 1,
			AgentID:       "edge-2",
			StateDir:      filepath.Join(baseDir, "ag2-state"),
			RuntimeDir:    runDir,
			AdminSocket:   "disabled",
		},
		FetchClient:        directCPFetch{srv: cpSrv, agentID: "edge-2"},
		SkipWatchdog:       true,
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("ag2.New: %v", err)
	}
	if err := ag2.Start(ctx); err != nil {
		t.Fatalf("ag2.Start: %v", err)
	}

	ag1, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:          config.KindAgentCfg,
			SchemaVersion: 1,
			AgentID:       "edge-1",
			StateDir:      filepath.Join(baseDir, "ag1-state"),
			RuntimeDir:    runDir,
			AdminSocket:   "disabled",
			MetricsPush: config.MetricsPushConfig{
				Endpoint:              vmSrv.URL + "/api/v1/write",
				FlushInterval:         config.Duration{Duration: 250 * time.Millisecond},
				BearerTokenPath:       tokenPath,
				AllowInsecureLoopback: &bTrue,
			},
			EventLog: config.EventLogConfig{
				Path:            filepath.Join(baseDir, "ag1-events.jsonl"),
				ForwardEndpoint: vlSrv.URL + "/insert/jsonline",
				BearerTokenPath: tokenPath,
				AllowInsecure:   &bTrue,
			},
		},
		FetchClient:        directCPFetch{srv: cpSrv, agentID: "edge-1"},
		SkipWatchdog:       true,
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("ag1.New: %v", err)
	}
	if err := ag1.Start(ctx); err != nil {
		t.Fatalf("ag1.Start: %v", err)
	}

	// 5. Wait for live CP metrics, live Agent UDP HMAC probe OK metrics, and forwarded CP audit records.
	hasSeries := func(match func(decodedSeries) bool) bool {
		vmMu.Lock()
		defer vmMu.Unlock()
		for _, s := range vmSeries {
			if match(s) {
				return true
			}
		}
		return false
	}
	hasLog := func(match func(map[string]any) bool) bool {
		vlMu.Lock()
		defer vlMu.Unlock()
		for _, r := range vlRecords {
			if match(r) {
				return true
			}
		}
		return false
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		gotCP := hasSeries(func(s decodedSeries) bool {
			return s.Labels["__name__"] == "routesight_cp_raft_leader" && s.Labels["node"] == "cp-telem-1" && s.Value == 1
		})
		gotProbeOK := hasSeries(func(s decodedSeries) bool {
			return s.Labels["__name__"] == "routesight_replies_received_total" &&
				s.Labels["agent"] == "edge-1" &&
				s.Labels["probe"] == "udp_hmac" &&
				s.Value >= 1
		})
		gotAudit := hasLog(func(m map[string]any) bool {
			rpc, _ := m["rpc"].(string)
			return m["service"] == "audit" && strings.Contains(rpc, "ApplyMeshConfig")
		})
		if gotCP && gotProbeOK && gotAudit {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if !hasSeries(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_cp_raft_leader" && s.Labels["node"] == "cp-telem-1" && s.Value == 1
	}) {
		t.Fatal("CP did not push routesight_cp_raft_leader=1 to remote-write collector")
	}
	if !hasSeries(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_replies_received_total" &&
			s.Labels["agent"] == "edge-1" && s.Labels["probe"] == "udp_hmac" && s.Value >= 1
	}) {
		t.Fatal("Agent did not push successful UDP HMAC probe replies to remote-write collector")
	}
	if !hasLog(func(m map[string]any) bool {
		rpc, _ := m["rpc"].(string)
		return m["service"] == "audit" && strings.Contains(rpc, "ApplyMeshConfig")
	}) {
		t.Fatal("CP audit forwarder did not push ApplyMeshConfig record to VictoriaLogs collector")
	}

	// 6. Stop cleanly and verify shutdown sentinels pushed for both Agent and CP!
	_ = ag1.Stop()
	_ = ag2.Stop()
	_ = cpSrv.Stop()

	if !hasSeries(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_shutting_down" && s.Labels["agent"] == "edge-1" && s.Value == 1
	}) {
		t.Fatal("Agent did not push routesight_shutting_down=1 sentinel on Stop()")
	}
	if !hasSeries(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_shutting_down" && s.Labels["node"] == "cp-telem-1" && s.Value == 1
	}) {
		t.Fatal("CP did not push routesight_shutting_down=1 sentinel on Stop()")
	}
}
