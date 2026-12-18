package e2e_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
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
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/crypto"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

func pickFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()
	return port
}

func pickFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

// startMockVM starts a local Remote-Write 1.0 VictoriaMetrics collector and returns
// the server plus a helper to check whether a matching time series has been pushed.
func startMockVM(t *testing.T) (*httptest.Server, func(func(decodedSeries) bool) bool, func(func(decodedSeries) bool) float64) {
	t.Helper()
	var mu sync.Mutex
	var series []decodedSeries
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		decoded, err := decodeRemoteWrite(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		series = append(series, decoded...)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	hasSeries := func(match func(decodedSeries) bool) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range series {
			if match(s) {
				return true
			}
		}
		return false
	}
	maxValue := func(match func(decodedSeries) bool) float64 {
		mu.Lock()
		defer mu.Unlock()
		var best float64
		for _, s := range series {
			if match(s) && s.Value > best {
				best = s.Value
			}
		}
		return best
	}
	return srv, hasSeries, maxValue
}

// Drill 1: Offline `cp cluster recover` -> safe-mode TCP hold -> `cp recovery-complete` -> serving resumes.
func TestOfflineRecoverSafeModeHoldAndRecoveryCompleteE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsrec-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}
	apiCA := newTestCA(t, baseDir, "rec-api")
	cpCert, cpKey := apiCA.issueLeaf(t, baseDir, "cp-rec", 10, []string{"cp.routesight.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
	adminCert, adminKey := apiCA.issueLeaf(t, baseDir, "admin-rec", 11, []string{"admin.example"}, nil, nil)

	uid := os.Geteuid()
	hpPath := filepath.Join(baseDir, "host-policy.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, %d]
principals:
  admins: ["dns:admin.example"]
  agents: ["dns:{name}.agents.example"]
`, uid)
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(baseDir, "cp-state")
	adminSock := filepath.Join(runDir, "admin.sock")
	apiAddr := pickFreeAddr(t)

	newCP := func() *cp.Server {
		t.Helper()
		srv, err := cp.New(cp.Options{
			Config: &config.CPConfig{
				Kind:            config.KindCPConfig,
				SchemaVersion:   1,
				NodeID:          "cp-rec-1",
				StateDir:        stateDir,
				RuntimeDir:      runDir,
				MasterKeyPath:   mkPath,
				HostPolicyPath:  hpPath,
				CertPath:        cpCert,
				KeyPath:         cpKey,
				TrustBundlePath: apiCA.pemPath,
				APIListeners: []config.APIListenerConfig{
					{
						Name:            "host-admin",
						Network:         "unix",
						Address:         adminSock,
						AuthMode:        "local_uid",
						AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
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
			t.Fatalf("cp.New: %v", err)
		}
		return srv
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start CP, bootstrap, and verify TCP mTLS is serving.
	srv1 := newCP()
	if err := srv1.Start(ctx); err != nil {
		t.Fatalf("srv1.Start: %v", err)
	}
	haConn1, ha1 := dialUnixHostAdmin(t, adminSock)
	if _, err := ha1.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{Reason: "drill init"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cs, err := ha1.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cs.GetServing() && !cs.GetSafeMode() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	tcpConn1 := dialMTLS(t, apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	if _, err := v1.NewControlPlaneClient(tcpConn1).GetStatus(ctx, &v1.GetStatusRequest{}); err != nil {
		t.Fatalf("expected TCP mTLS GetStatus to succeed before recovery drill: %v", err)
	}
	_ = tcpConn1.Close()
	_ = haConn1.Close()

	// 2. Stop CP cleanly and run offline disaster recovery (cp cluster recover).
	_ = srv1.Stop()
	if err := cluster.RecoverClusterOffline(stateDir, "cp-rec-1", "127.0.0.1:0", nil, uint32(uid), "quorum loss drill"); err != nil {
		t.Fatalf("RecoverClusterOffline: %v", err)
	}

	// 3. Restart CP -> MUST enter safe mode (Serving==false) and hold TCP mTLS listener CLOSED!
	srv2 := newCP()
	if err := srv2.Start(ctx); err != nil {
		t.Fatalf("srv2.Start after offline recover: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	_, ha2 := dialUnixHostAdmin(t, adminSock)
	var csSafe *v1.GetClusterStatusResponse
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		cs, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cs.GetRaftState() == "Leader" && cs.GetSafeMode() {
			csSafe = cs
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if csSafe == nil || !csSafe.GetSafeMode() || csSafe.GetServing() {
		t.Fatalf("expected CP in safe mode with serving=false after offline recover, got %+v", csSafe)
	}
	// Verify TCP API port refuses connections while in recovery safe mode.
	if rawConn, derr := net.DialTimeout("tcp", apiAddr, 400*time.Millisecond); derr == nil {
		_ = rawConn.Close()
		t.Fatalf("expected TCP API listener %s to remain closed during recovery safe mode", apiAddr)
	}

	// Verify non-host-admin mutations (RoleAdmin) are refused with SAFE_MODE (exit 66) while recovery is pending.
	adminCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleAdmin, Identity: "admin.example", AuthType: "tls"})
	_, mutErr := srv2.ApplyMeshConfig(adminCtx, &v1.ApplyMeshConfigRequest{
		YamlBytes: []byte("kind: MeshConfig\nschema_version: 1\n"),
	})
	if code, reason := exitcode.FromError(mutErr); code != exitcode.PreconditionFailed || reason != "SAFE_MODE" {
		t.Fatalf("expected SAFE_MODE (exit 66) for RoleAdmin during pending recovery, got code=%d reason=%q err=%v", code, reason, mutErr)
	}

	// 4. CompleteRecovery BEFORE re-applying HostPolicy MUST be refused with HOST_POLICY_REQUIRED (exit 66).
	_, earlyErr := ha2.CompleteRecovery(ctx, &v1.CompleteRecoveryRequest{Reason: "too early"})
	if code, reason := exitcode.FromError(earlyErr); code != exitcode.PreconditionFailed || reason != "HOST_POLICY_REQUIRED" {
		t.Fatalf("expected HOST_POLICY_REQUIRED (exit 66) before re-applying HostPolicy, got code=%d reason=%q err=%v", code, reason, earlyErr)
	}

	// 5. Operator re-applies HostPolicy (serial=2), then runs CompleteRecovery -> safe mode clears, Serving==true, TCP mTLS reopens!
	hpSerial2 := strings.Replace(hpYAML, "serial: 1", "serial: 2", 1)
	if _, err := ha2.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: []byte(hpSerial2)}); err != nil {
		t.Fatalf("ApplyHostPolicy(serial=2) during recovery: %v", err)
	}
	if _, err := ha2.CompleteRecovery(ctx, &v1.CompleteRecoveryRequest{Reason: "state verified"}); err != nil {
		t.Fatalf("CompleteRecovery: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cs, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cs.GetServing() && !cs.GetSafeMode() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	csFinal, err := ha2.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
	if err != nil || !csFinal.GetServing() || csFinal.GetSafeMode() {
		t.Fatalf("expected CP healthy and serving after CompleteRecovery, got %+v err=%v", csFinal, err)
	}

	tcpConn2 := dialMTLS(t, apiAddr, adminCert, adminKey, apiCA.pemPath, "cp.routesight.example")
	if _, err := v1.NewControlPlaneClient(tcpConn2).GetStatus(ctx, &v1.GetStatusRequest{}); err != nil {
		t.Fatalf("expected TCP mTLS GetStatus to succeed after CompleteRecovery: %v", err)
	}
}

// Drill 2: Chain-wide root CA deny_list kill switch (Decision 2 Option B) + fail-closed CRL reload.
func TestChainWideRootCADenyListAndFailClosedCRLE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rscrl-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	mkPath := filepath.Join(baseDir, "master.key")
	if err := crypto.GenerateMasterKey(mkPath, -1, -1); err != nil {
		t.Fatal(err)
	}

	// Two independent API CAs concatenated in trust_bundle_path + an untrusted rogue CA.
	caA := newTestCA(t, baseDir, "ca-a")
	caB := newTestCA(t, baseDir, "ca-b")
	rogueCA := newTestCA(t, baseDir, "ca-rogue")

	caAPEM, err := os.ReadFile(caA.pemPath)
	if err != nil {
		t.Fatal(err)
	}
	caBPEM, err := os.ReadFile(caB.pemPath)
	if err != nil {
		t.Fatal(err)
	}
	combinedCAPath := filepath.Join(baseDir, "combined-ca.pem")
	if err := os.WriteFile(combinedCAPath, append(caAPEM, caBPEM...), 0o600); err != nil {
		t.Fatal(err)
	}

	cpCert, cpKey := caB.issueLeaf(t, baseDir, "cp-crl", 10, []string{"cp.routesight.example"}, nil, []net.IP{net.ParseIP("127.0.0.1")})
	adminACert, adminAKey := caA.issueLeaf(t, baseDir, "admin-a", 101, []string{"admin-a.example"}, nil, nil)
	adminBCert, adminBKey := caB.issueLeaf(t, baseDir, "admin-b", 201, []string{"admin-b.example"}, nil, nil)
	revokedBCert, revokedBKey := caB.issueLeaf(t, baseDir, "revoked-b", 202, []string{"revoked-b.example"}, nil, nil)

	// Write a valid CRL signed by caB revoking serial 202 (revoked-b).
	crlPath := filepath.Join(baseDir, "ca-b.crl.pem")
	validCRLDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-5 * time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(202), RevocationTime: time.Now().Add(-time.Minute)},
		},
	}, caB.cert, caB.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: validCRLDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	uid := os.Geteuid()
	hpPath := filepath.Join(baseDir, "host-policy.yaml")
	makeHP := func(serial int, extraDeny string) string {
		denyBlock := ""
		if extraDeny != "" {
			denyBlock = fmt.Sprintf("deny_list:\n  - entry: %q\n    reason: \"compromised root CA\"\n", extraDeny)
		}
		return fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: %d
host_admin_uids: [0, %d]
crl_paths: [%q]
%sprincipals:
  admins: ["dns:admin-a.example", "dns:admin-b.example", "dns:revoked-b.example"]
  agents: ["dns:{name}.agents.example"]
`, serial, uid, crlPath, denyBlock)
	}
	if err := os.WriteFile(hpPath, []byte(makeHP(1, "")), 0o600); err != nil {
		t.Fatal(err)
	}

	adminSock := filepath.Join(runDir, "admin.sock")
	apiAddr := pickFreeAddr(t)
	srv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:            config.KindCPConfig,
			SchemaVersion:   1,
			NodeID:          "cp-crl-1",
			StateDir:        filepath.Join(baseDir, "cp-state"),
			RuntimeDir:      runDir,
			MasterKeyPath:   mkPath,
			HostPolicyPath:  hpPath,
			CertPath:        cpCert,
			KeyPath:         cpKey,
			TrustBundlePath: combinedCAPath,
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "host-admin",
					Network:         "unix",
					Address:         adminSock,
					AuthMode:        "local_uid",
					AllowedServices: []string{"routesight.v1.HostAdmin", "routesight.v1.ControlPlane", "routesight.v1.PSKService"},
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
		t.Fatalf("cp.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	_, ha := dialUnixHostAdmin(t, adminSock)
	if _, err := ha.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{Reason: "crl drill"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cs, err := ha.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
		if err == nil && cs.GetServing() {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	probeStatus := func(certPath, keyPath string) error {
		conn := dialMTLS(t, apiAddr, certPath, keyPath, combinedCAPath, "cp.routesight.example")
		defer func() { _ = conn.Close() }()
		pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
		defer pcancel()
		_, err := v1.NewControlPlaneClient(conn).GetStatus(pctx, &v1.GetStatusRequest{})
		return err
	}

	// 1. Both adminA and adminB succeed; revokedB is rejected by live CRL!
	if err := probeStatus(adminACert, adminAKey); err != nil {
		t.Fatalf("adminA expected to succeed initially: %v", err)
	}
	if err := probeStatus(adminBCert, adminBKey); err != nil {
		t.Fatalf("adminB expected to succeed initially: %v", err)
	}
	if err := probeStatus(revokedBCert, revokedBKey); err == nil {
		t.Fatal("revokedB MUST be rejected by valid CRL")
	}

	// 2. Overwrite CRL with an unsupported Delta CRL (OID 2.5.29.27) and reload via ApplyHostPolicy.
	//    Fail-closed keep-previous MUST still reject revokedB!
	deltaVal, _ := asn1.Marshal(big.NewInt(1))
	deltaDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: deltaVal},
		},
	}, caB.cert, caB.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: deltaDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ha.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: []byte(makeHP(2, ""))}); err != nil {
		t.Fatalf("ApplyHostPolicy(serial=2): %v", err)
	}
	if err := probeStatus(revokedBCert, revokedBKey); err == nil {
		t.Fatal("revokedB MUST stay rejected after unsupported Delta CRL (keep-previous)")
	}

	// 3. Overwrite CRL with a rogue-signed empty CRL and reload -> bad signature rejected, revokedB STILL rejected!
	rogueDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(3),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
	}, rogueCA.cert, rogueCA.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: rogueDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ha.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: []byte(makeHP(3, ""))}); err != nil {
		t.Fatalf("ApplyHostPolicy(serial=3): %v", err)
	}
	if err := probeStatus(revokedBCert, revokedBKey); err == nil {
		t.Fatal("revokedB MUST stay rejected after rogue-signed CRL (keep-previous)")
	}

	// 4. Decision 2 Option B: Replicate HostPolicy adding caA's root cert SHA-256 to deny_list!
	//    adminA MUST immediately fail auth even though caA remains in local trust_bundle_path,
	//    while adminB (signed by caB) continues to work!
	caASum := sha256.Sum256(caA.cert.Raw)
	if _, err := ha.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{
		YamlBytes: []byte(makeHP(4, "sha256:"+hex.EncodeToString(caASum[:]))),
	}); err != nil {
		t.Fatalf("ApplyHostPolicy(serial=4 root kill switch): %v", err)
	}
	if err := probeStatus(adminACert, adminAKey); err == nil {
		t.Fatal("adminA MUST be rejected immediately when its root CA is on replicated deny_list")
	}
	if err := probeStatus(adminBCert, adminBKey); err != nil {
		t.Fatalf("adminB (unaffected CA) should still succeed after caA root kill switch: %v", err)
	}
}

// Drill 3: Time-windowed PSK overlap rotation and emergency revocation under live UDP + TCP HMAC traffic.
func TestTimeWindowedPSKOverlapAndEmergencyRevokeLiveHMACE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rspsk-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	vmSrv, hasSeries, maxVal := startMockVM(t)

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

	cpSrv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-psk-1",
			StateDir:       filepath.Join(baseDir, "cp-state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "host-admin",
					Network:         "unix",
					Address:         filepath.Join(runDir, "admin.sock"),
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
	defer func() { _ = cpSrv.Stop() }()

	haCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: "uid:0", AuthType: "unix"})
	if _, err := cpSrv.BootstrapCluster(haCtx, &v1.BootstrapClusterRequest{Reason: "psk drill"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	udpPort := pickFreeUDPPort(t)
	tcpPort := pickFreeTCPPort(t)
	invYAML := fmt.Sprintf(`kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: prober}
  edge-2:
    labels: {role: reflector}
    advertised_endpoints:
      udp_hmac: {address: "127.0.0.1", port: %d}
      tcp_hmac: {address: "127.0.0.1", port: %d}
`, udpPort, tcpPort)
	if _, err := cpSrv.ApplyInventory(haCtx, &v1.ApplyInventoryRequest{YamlBytes: []byte(invYAML)}); err != nil {
		t.Fatalf("ApplyInventory: %v", err)
	}

	meshYAML := fmt.Sprintf(`kind: MeshConfig
schema_version: 1
overlap_window: 10m
egress_policy:
  egress_denylist_exclude: ["127.0.0.0/8"]
  allow: ["@all"]
listeners:
  udp_hmac:
    protocol: udp
    bind: "127.0.0.1"
    port: %d
    auth: hmac
    agent_selector: {role: reflector}
  tcp_hmac:
    protocol: tcp
    bind: "127.0.0.1"
    port: %d
    auth: hmac
    agent_selector: {role: reflector}
probes:
  p_udp:
    type: udp_twoway
    interval: 120ms
    timeout: 400ms
    auth: hmac
    listener_ref: udp_hmac
  p_tcp:
    type: tcp
    interval: 150ms
    timeout: 500ms
    app_ping: true
    auth: hmac
    listener_ref: tcp_hmac
test_sets:
  hmac_mesh:
    source_selector: {role: prober}
    target_selector: {role: reflector}
    probes: [p_udp, p_tcp]
`, udpPort, tcpPort)
	if _, err := cpSrv.ApplyMeshConfig(haCtx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)}); err != nil {
		t.Fatalf("ApplyMeshConfig: %v", err)
	}

	bTrue := config.StrictBool(true)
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
		t.Fatal(err)
	}
	if err := ag2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ag2.Stop() }()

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
				FlushInterval:         config.Duration{Duration: 200 * time.Millisecond},
				AllowInsecureLoopback: &bTrue,
			},
		},
		FetchClient:        directCPFetch{srv: cpSrv, agentID: "edge-1"},
		SkipWatchdog:       true,
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ag1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ag1.Stop() }()

	isUDPReply := func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_replies_received_total" && s.Labels["probe"] == "p_udp"
	}
	isTCPReply := func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_replies_received_total" && s.Labels["probe"] == "p_tcp"
	}
	waitCond := func(desc string, fn func() bool) {
		t.Helper()
		dl := time.Now().Add(8 * time.Second)
		for time.Now().Before(dl) {
			if fn() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s (ag1=%+v ag2=%+v)", desc, ag1.StatusSnapshot(), ag2.StatusSnapshot())
	}

	// 1. Live UDP + TCP HMAC traffic working under PSK gen=1.
	waitCond("initial UDP+TCP HMAC replies under PSK gen=1", func() bool {
		return hasSeries(func(s decodedSeries) bool { return isUDPReply(s) && s.Value >= 2 }) &&
			hasSeries(func(s decodedSeries) bool { return isTCPReply(s) && s.Value >= 2 })
	})
	udpBeforeRot := maxVal(isUDPReply)
	tcpBeforeRot := maxVal(isTCPReply)

	// 2. Normal time-windowed overlap rotation (gen 1 -> gen 2).
	rotResp, err := cpSrv.RotatePSK(haCtx, &v1.RotatePSKRequest{Reason: "overlap rotation drill"})
	if err != nil || rotResp.GetNewPrimary().GetKeyId() != 2 {
		t.Fatalf("RotatePSK: resp=%+v err=%v", rotResp, err)
	}
	waitCond("both agents on PSK gen=2 and continuing UDP+TCP HMAC replies", func() bool {
		return ag1.StatusSnapshot().PSKGeneration == 2 &&
			ag2.StatusSnapshot().PSKGeneration == 2 &&
			maxVal(isUDPReply) >= udpBeforeRot+2 &&
			maxVal(isTCPReply) >= tcpBeforeRot+2
	})
	udpBeforeRev := maxVal(isUDPReply)
	tcpBeforeRev := maxVal(isTCPReply)

	// 3. Emergency revocation of key_id=2 -> sole active replacement key_id=3, prior keys tombstoned.
	revResp, err := cpSrv.EmergencyRevokePSK(haCtx, &v1.EmergencyRevokePSKRequest{
		KeyId:  2,
		Reason: "suspected compromise drill",
	})
	if err != nil || revResp.GetReplacementPrimary().GetKeyId() != 3 {
		t.Fatalf("EmergencyRevokePSK: resp=%+v err=%v", revResp, err)
	}
	listResp, err := cpSrv.ListPSKs(haCtx, &v1.ListPSKsRequest{})
	if err != nil {
		t.Fatalf("ListPSKs: %v", err)
	}
	var activeCount int
	for _, k := range listResp.GetKeys() {
		if k.GetKeyId() <= 2 && k.GetState() != "revoked" {
			t.Fatalf("expected prior key %d to be revoked after emergency revoke, got state=%q", k.GetKeyId(), k.GetState())
		}
		if k.GetState() == "active" {
			activeCount++
		}
	}
	if activeCount != 1 {
		t.Fatalf("expected exactly 1 active PSK after emergency revoke, got %d", activeCount)
	}

	waitCond("both agents converged to PSK gen=3 and live UDP+TCP HMAC replies resume", func() bool {
		return ag1.StatusSnapshot().PSKGeneration == 3 &&
			ag2.StatusSnapshot().PSKGeneration == 3 &&
			maxVal(isUDPReply) >= udpBeforeRev+2 &&
			maxVal(isTCPReply) >= tcpBeforeRev+2
	})
}

// Drill 4: Cross-protocol trigger chain (UDP loss -> on-demand TCP HMAC diagnostic probe) + persistent trigger ledger across restart.
func TestCrossProtocolTriggerChainAndLedgerPersistenceE2E(t *testing.T) {
	baseDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rstrig-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	vmSrv, hasSeries, maxVal := startMockVM(t)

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

	cpSrv, err := cp.New(cp.Options{
		Config: &config.CPConfig{
			Kind:           config.KindCPConfig,
			SchemaVersion:  1,
			NodeID:         "cp-trig-1",
			StateDir:       filepath.Join(baseDir, "cp-state"),
			RuntimeDir:     runDir,
			MasterKeyPath:  mkPath,
			HostPolicyPath: hpPath,
			APIListeners: []config.APIListenerConfig{
				{
					Name:            "host-admin",
					Network:         "unix",
					Address:         filepath.Join(runDir, "admin.sock"),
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
	defer func() { _ = cpSrv.Stop() }()

	haCtx := auth.WithPrincipal(ctx, auth.Principal{Role: auth.RoleHostAdmin, Identity: "uid:0", AuthType: "unix"})
	if _, err := cpSrv.BootstrapCluster(haCtx, &v1.BootstrapClusterRequest{Reason: "trigger drill"}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	// Open a silent sink UDP socket on loopback that reads and discards every packet
	// (guaranteeing 100% deterministic timeouts without ICMP port-unreachable flakiness),
	// while edge-2 serves a REAL TCP HMAC listener for the triggered cross-protocol probe!
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blackhole.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := blackhole.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()
	blackholeUDPPort := uint16(blackhole.LocalAddr().(*net.UDPAddr).Port)
	tcpDiagPort := pickFreeTCPPort(t)

	invYAML := fmt.Sprintf(`kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: prober}
  edge-2:
    labels: {role: reflector}
    advertised_endpoints:
      udp_blackhole: {address: "127.0.0.1", port: %d}
      tcp_diag:      {address: "127.0.0.1", port: %d}
`, blackholeUDPPort, tcpDiagPort)
	if _, err := cpSrv.ApplyInventory(haCtx, &v1.ApplyInventoryRequest{YamlBytes: []byte(invYAML)}); err != nil {
		t.Fatalf("ApplyInventory: %v", err)
	}

	// Primary UDP probe targets edge-2's blackholed UDP port -> consecutive_losses >= 2 fires
	// cross-protocol trigger `udp_loss_to_tcp` -> executes on-demand `p_tcp_diag` (auth: hmac) against edge-2's live TCP HMAC listener!
	meshYAML := fmt.Sprintf(`kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["127.0.0.0/8"]
  allow: ["@all"]
listeners:
  udp_blackhole:
    protocol: udp
    bind: "127.0.0.1"
    port: %d
    auth: hmac
    agent_selector: {role: nobody}
  tcp_diag:
    protocol: tcp
    bind: "127.0.0.1"
    port: %d
    auth: hmac
    agent_selector: {role: reflector}
probes:
  p_udp:
    type: udp_twoway
    interval: 120ms
    timeout: 80ms
    auth: hmac
    listener_ref: udp_blackhole
  p_tcp_diag:
    type: tcp
    interval: 30s
    timeout: 500ms
    app_ping: true
    auth: hmac
    listener_ref: tcp_diag
    on_demand_only: true
triggers:
  udp_loss_to_tcp:
    source_probe: p_udp
    target_probe: p_tcp_diag
    condition: "consecutive_losses >= 2"
    cooldown: 60s
    count: 2
    interval: 40ms
    max_per_hour: 10
test_sets:
  trig_mesh:
    source_selector: {role: prober}
    target_selector: {role: reflector}
    probes: [p_udp]
    triggers: [udp_loss_to_tcp]
`, blackholeUDPPort, tcpDiagPort)
	if _, err := cpSrv.ApplyMeshConfig(haCtx, &v1.ApplyMeshConfigRequest{YamlBytes: []byte(meshYAML)}); err != nil {
		t.Fatalf("ApplyMeshConfig: %v", err)
	}

	bTrue := config.StrictBool(true)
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
		t.Fatal(err)
	}
	if err := ag2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ag2.Stop() }()

	// Wait until reflector edge-2 has bound its TCP HMAC listener.
	dl := time.Now().Add(5 * time.Second)
	for time.Now().Before(dl) {
		if ag2.StatusSnapshot().ConfigGeneration == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	ag1StateDir := filepath.Join(baseDir, "ag1-state")
	startProber := func(vmURL string) *agent.Runtime {
		t.Helper()
		rt, err := agent.New(agent.Options{
			Config: &config.AgentConfig{
				Kind:          config.KindAgentCfg,
				SchemaVersion: 1,
				AgentID:       "edge-1",
				StateDir:      ag1StateDir,
				RuntimeDir:    runDir,
				AdminSocket:   "disabled",
				MetricsPush: config.MetricsPushConfig{
					Endpoint:              vmURL + "/api/v1/write",
					FlushInterval:         config.Duration{Duration: 200 * time.Millisecond},
					AllowInsecureLoopback: &bTrue,
				},
			},
			FetchClient:        directCPFetch{srv: cpSrv, agentID: "edge-1"},
			SkipWatchdog:       true,
			SkipPrivilegeCheck: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.Start(ctx); err != nil {
			t.Fatal(err)
		}
		return rt
	}

	ag1 := startProber(vmSrv.URL)

	// 1. Verify UDP loss fires cross-protocol trigger `udp_loss_to_tcp` and executes
	//    on-demand TCP HMAC diagnostic probe `p_tcp_diag` (count=2) with authenticated replies!
	dl = time.Now().Add(8 * time.Second)
	for time.Now().Before(dl) {
		gotFire := hasSeries(func(s decodedSeries) bool {
			return s.Labels["__name__"] == "routesight_trigger_fires_total" &&
				s.Labels["trigger_id"] == "udp_loss_to_tcp" && s.Value >= 1
		})
		gotDiagTCP := hasSeries(func(s decodedSeries) bool {
			return s.Labels["__name__"] == "routesight_replies_received_total" &&
				s.Labels["probe"] == "p_tcp_diag" && s.Value >= 2
		})
		if gotFire && gotDiagTCP {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasSeries(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_trigger_fires_total" &&
			s.Labels["trigger_id"] == "udp_loss_to_tcp" && s.Value >= 1
	}) {
		t.Fatal("expected routesight_trigger_fires_total{trigger_id=udp_loss_to_tcp} >= 1")
	}
	if maxVal(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_replies_received_total" && s.Labels["probe"] == "p_tcp_diag"
	}) < 2 {
		t.Fatal("expected triggered cross-protocol TCP HMAC diagnostic probe p_tcp_diag to receive >= 2 replies")
	}

	// 2. Stop edge-1 -> verify ${StateDir}/trigger_ledger was persisted!
	_ = ag1.Stop()
	ledgerPath := filepath.Join(ag1StateDir, "trigger_ledger")
	rawLedger, err := os.ReadFile(ledgerPath)
	if err != nil || !strings.Contains(string(rawLedger), "udp_loss_to_tcp") {
		t.Fatalf("expected persisted trigger_ledger containing udp_loss_to_tcp at %s, got %q err=%v", ledgerPath, string(rawLedger), err)
	}

	// 3. Restart edge-1 on the same StateDir with a fresh VM collector:
	//    because the 60s cooldown was persisted in trigger_ledger, edge-1 MUST NOT re-fire
	//    udp_loss_to_tcp despite continuing UDP losses!
	vmSrv2, hasSeries2, _ := startMockVM(t)
	ag1Restart := startProber(vmSrv2.URL)
	defer func() { _ = ag1Restart.Stop() }()

	// Wait until restarted edge-1 has sent >= 4 UDP packets (enough to cross consecutive_losses>=2 if cooldown weren't persisted).
	dl = time.Now().Add(6 * time.Second)
	for time.Now().Before(dl) {
		if hasSeries2(func(s decodedSeries) bool {
			return s.Labels["__name__"] == "routesight_packets_sent_total" &&
				s.Labels["probe"] == "p_udp" && s.Value >= 4
		}) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if hasSeries2(func(s decodedSeries) bool {
		return s.Labels["__name__"] == "routesight_trigger_fires_total" &&
			s.Labels["trigger_id"] == "udp_loss_to_tcp" && s.Value >= 1
	}) {
		t.Fatal("restarted agent re-fired udp_loss_to_tcp inside persisted 60s cooldown window!")
	}
}
