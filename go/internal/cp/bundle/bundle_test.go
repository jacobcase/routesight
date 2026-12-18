package bundle_test

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/bundle"
	"github.com/jacobcase/routesight/go/internal/cp/keys"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	bolt "go.etcd.io/bbolt"
)

func TestRenderCrossProtocolTriggerKeysAndKeyFreeVersionToken(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rawMK := make([]byte, 32)
	if _, err := rand.Read(rawMK); err != nil {
		t.Fatal(err)
	}
	mk, err := crypto.NewMasterKey(rawMK)
	if err != nil {
		t.Fatal(err)
	}
	km := keys.NewManager(mk, st)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	enc1, err := km.GenerateEncryptedPSK(1, "epoch-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	enc1.ValidFromNS = t0.UnixNano()
	if err := st.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(store.BucketMeta).Put([]byte(store.KeyClusterEpoch), []byte("epoch-1")); err != nil {
			return err
		}
		_, _, _, err := store.ApplyRotatePSKTx(tx, enc1, 24*time.Hour, 60*time.Second, t0.UnixNano())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	invYAML := []byte(`kind: Inventory
schema_version: 1
agents:
  src-1:
    labels: {role: src, site: us-west}
  dst-1:
    labels: {role: dst, site: us-east}
    advertised_endpoints:
      udp_main: {address: "10.50.0.2", port: 9400}
      tcp_main: {address: "10.50.0.2", port: 9401}
`)
	meshYAML := []byte(`kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["10.50.0.0/16"]
  allow: ["@all"]
listeners:
  udp_main:
    protocol: udp
    bind: "10.50.0.2"
    port: 9400
    auth: hmac
    agent_selector: {role: dst}
  tcp_main:
    protocol: tcp
    bind: "10.50.0.2"
    port: 9401
    auth: hmac
    agent_selector: {role: dst}
probes:
  p_udp:
    type: udp_twoway
    interval: 5s
    timeout: 1s
    auth: hmac
    listener_ref: udp_main
  p_tcp_diag:
    type: tcp
    app_ping: true
    interval: 30s
    timeout: 1s
    auth: hmac
    listener_ref: tcp_main
triggers:
  diag_tcp:
    source_probe: p_udp
    target_probe: p_tcp_diag
    condition: 'loss_ratio("30s") > 0.1'
    cooldown: 60s
    count: 3
    interval: 1s
test_sets:
  ts1:
    source_selector: {role: src}
    target_selector: {role: dst}
    probes: [p_udp]
    triggers: [diag_tcp]
`)

	inv, err := config.ParseInventory(invYAML)
	if err != nil {
		t.Fatalf("ParseInventory: %v", err)
	}
	mesh, err := config.ParseMeshConfig(meshYAML)
	if err != nil {
		t.Fatalf("ParseMeshConfig: %v", err)
	}
	hp := &config.HostPolicy{
		Kind:            config.KindHostPolicy,
		SchemaVersion:   1,
		Serial:          1,
		EgressRelaxable: []string{"10.50.0.0/16"},
	}
	val, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, true)
	if err != nil {
		t.Fatalf("ValidateMeshWithHostPolicy: %v", err)
	}

	regMap := map[string]store.AgentRegRecord{
		"src-1": {AgentID: "src-1", SenderAgentID: 1, KeyEpoch: 1},
		"dst-1": {AgentID: "dst-1", SenderAgentID: 2, KeyEpoch: 1},
	}
	meta := store.MetaSnapshot{MeshGen: 1, InventoryGen: 1, PSKGen: 1, MaxLeaderTimeNS: t0.UnixNano()}

	// Render src-1 bundle: MUST derive BOTH UDP (scheduled) AND TCP (triggered) pair keys!
	bSrc, err := bundle.Render(bundle.RenderInput{
		AgentID:    "src-1",
		Validated:  val,
		HostPolicy: hp,
		Meta:       meta,
		RegMap:     regMap,
		KeyMgr:     km,
		Now:        t0.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Render(src-1): %v", err)
	}
	if len(bSrc.GetKeys()) == 0 {
		t.Fatal("expected active keys in bundle")
	}
	var sawUDP, sawTCP bool
	for _, pk := range bSrc.GetKeys() {
		if pk.GetProtocol() == "udp" {
			sawUDP = true
		}
		if pk.GetProtocol() == "tcp-app-ping" {
			sawTCP = true
		}
	}
	if !sawUDP || !sawTCP {
		t.Fatalf("expected both udp and triggered tcp pair keys on src-1, got udp=%v tcp=%v", sawUDP, sawTCP)
	}

	// Render dst-1 bundle: MUST also derive TCP pair keys because src-1 can trigger p_tcp_diag against dst-1!
	bDst, err := bundle.Render(bundle.RenderInput{
		AgentID:    "dst-1",
		Validated:  val,
		HostPolicy: hp,
		Meta:       meta,
		RegMap:     regMap,
		KeyMgr:     km,
		Now:        t0.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Render(dst-1): %v", err)
	}
	sawTCP = false
	for _, pk := range bDst.GetKeys() {
		if pk.GetProtocol() == "tcp-app-ping" {
			sawTCP = true
		}
	}
	if !sawTCP {
		t.Fatal("expected dst-1 reflector to receive TCP pair key for cross-protocol trigger target")
	}

	// Key-free deterministic VersionToken: rendering with RedactKeys=true vs false must yield identical VersionToken!
	bRedacted, err := bundle.Render(bundle.RenderInput{
		AgentID:    "src-1",
		Validated:  val,
		HostPolicy: hp,
		Meta:       meta,
		RegMap:     regMap,
		KeyMgr:     km,
		RedactKeys: true,
		Now:        t0.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Render(redacted): %v", err)
	}
	if bSrc.GetVersionToken() == "" || bSrc.GetVersionToken() != bRedacted.GetVersionToken() {
		t.Fatalf("VersionToken must be key-free and time-independent: full=%q redacted=%q", bSrc.GetVersionToken(), bRedacted.GetVersionToken())
	}

	// PreflightSizeCheck must succeed cleanly for this small mesh.
	if err := bundle.PreflightSizeCheck(val, hp, meta, regMap, km); err != nil {
		t.Fatalf("PreflightSizeCheck: %v", err)
	}
}
