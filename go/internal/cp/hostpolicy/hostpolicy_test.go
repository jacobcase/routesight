package hostpolicy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/hostpolicy"
	"github.com/jacobcase/routesight/go/internal/cp/store"
)

type testPKI struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	leafCert *x509.Certificate
}

func makeTestPKI(t *testing.T, cn string, serial int64) testPKI {
	t.Helper()
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rtmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root-" + cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rder, err := x509.CreateCertificate(rand.Reader, rtmpl, rtmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	rcert, err := x509.ParseCertificate(rder)
	if err != nil {
		t.Fatal(err)
	}
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ltmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn + ".agents.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	lder, err := x509.CreateCertificate(rand.Reader, ltmpl, rcert, &lk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	lcert, err := x509.ParseCertificate(lder)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{rootCert: rcert, rootKey: rk, leafCert: lcert}
}

func TestChainWideDenyListBlocksRootCAAndSPKI(t *testing.T) {
	pki := makeTestPKI(t, "edge-1", 42)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rootSum := sha256.Sum256(pki.rootCert.Raw)
	hpPath := filepath.Join(dir, "hp.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0]
principals:
  admins: ["dns:admin.example"]
  agents: ["dns:{name}.agents.example"]
deny_list:
  - entry: "sha256:%s"
    reason: "compromised root"
`, hex.EncodeToString(rootSum[:]))
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	pki2 := makeTestPKI(t, "edge-2", 99)
	mgr, err := hostpolicy.Load(hpPath, st, func() []*x509.Certificate { return []*x509.Certificate{pki.rootCert, pki2.rootCert} })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Decision 2 Option B: denying the root CA in deny_list MUST reject a chain anchored by that root!
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki.leafCert, pki.rootCert}, time.Now()); err == nil {
		t.Fatal("expected VerifyChainLive to reject chain whose root CA is on deny_list")
	}

	// Also verify SPKI pin denial works on leaf via RevokeEntry.
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki2.leafCert, pki2.rootCert}, time.Now()); err != nil {
		t.Fatalf("unrelated pki2 should pass before revoke: %v", err)
	}
	spki2 := sha256.Sum256(pki2.leafCert.RawSubjectPublicKeyInfo)
	if err := mgr.RevokeEntry("spki-sha256:"+hex.EncodeToString(spki2[:]), "compromised"); err != nil {
		t.Fatalf("RevokeEntry(spki): %v", err)
	}
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki2.leafCert, pki2.rootCert}, time.Now()); err == nil {
		t.Fatal("expected VerifyChainLive to reject cert matching revoked spki-sha256")
	}

	// Verify agent quarantine via RevokeEntry("agent:...").
	if err := mgr.RevokeEntry("agent:edge-9", "incident"); err != nil {
		t.Fatalf("RevokeEntry(agent): %v", err)
	}
	if !mgr.IsAgentQuarantined("edge-9") {
		t.Fatal("expected edge-9 to be quarantined")
	}
}

func TestCRLVerificationRejectsBadSigAndDeltaCRLAndKeepsPrevious(t *testing.T) {
	pki := makeTestPKI(t, "edge-crl", 77)
	rogue := makeTestPKI(t, "rogue", 88)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create a valid signed CRL revoking serial 77.
	crlPath := filepath.Join(dir, "ca.crl.pem")
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-5 * time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(77), RevocationTime: time.Now().Add(-time.Minute)},
		},
	}, pki.rootCert, pki.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	hpPath := filepath.Join(dir, "hp.yaml")
	hpYAML := fmt.Sprintf(`kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0]
principals:
  admins: ["dns:admin.example"]
crl_paths: [%q]
`, crlPath)
	if err := os.WriteFile(hpPath, []byte(hpYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var failures []string
	mgr, err := hostpolicy.LoadWithOptions(hpPath, nil, st,
		func() []*x509.Certificate { return []*x509.Certificate{pki.rootCert} },
		hostpolicy.CRLMetricsHook{OnFailure: func(r string) { failures = append(failures, r) }},
	)
	if err != nil {
		t.Fatalf("LoadWithOptions: %v", err)
	}
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki.leafCert, pki.rootCert}, time.Now()); err == nil {
		t.Fatal("expected CRL to reject revoked leaf serial 77")
	}

	// Overwrite CRL with a Delta CRL (OID 2.5.29.27) -> MUST be rejected ("unsupported"), keeping previous good CRL!
	deltaExtVal, _ := asn1.Marshal(big.NewInt(1))
	deltaDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: deltaExtVal},
		},
	}, pki.rootCert, pki.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: deltaDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload with delta CRL: %v", err)
	}
	// Previous good CRL MUST still be enforced (fail-closed keep-previous)!
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki.leafCert, pki.rootCert}, time.Now()); err == nil {
		t.Fatal("expected previous good CRL to stay enforced after delta CRL rejection")
	}

	// Overwrite CRL signed by untrusted rogue CA -> bad_signature, still keeps previous good CRL!
	rogueDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(3),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
	}, rogue.rootCert, rogue.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: rogueDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload with rogue CRL: %v", err)
	}
	if err := mgr.VerifyChainLive([]*x509.Certificate{pki.leafCert, pki.rootCert}, time.Now()); err == nil {
		t.Fatal("expected previous good CRL to stay enforced after bad-signature CRL rejection")
	}
	if len(failures) < 2 {
		t.Fatalf("expected >= 2 CRL load failure metrics, got %v", failures)
	}
}

func TestIsTighteningAndUnrevokeGuard(t *testing.T) {
	base := &config.HostPolicy{
		Kind:          config.KindHostPolicy,
		SchemaVersion: 1,
		Serial:        1,
		HostAdminUIDs: []uint32{0},
		Principals: config.PrincipalBindings{
			Admins: config.StringOrSlice{"dns:admin1.example", "dns:admin2.example"},
		},
		DenyList: []config.DenyListEntry{
			{Entry: "agent:bad-1", Reason: "initial"},
		},
	}
	tighter := &config.HostPolicy{
		Kind:          config.KindHostPolicy,
		SchemaVersion: 1,
		Serial:        2,
		HostAdminUIDs: []uint32{0},
		Principals: config.PrincipalBindings{
			Admins: config.StringOrSlice{"dns:admin1.example", "dns:admin2.example"},
		},
		DenyList: []config.DenyListEntry{
			{Entry: "agent:bad-1", Reason: "initial"},
			{Entry: "agent:bad-2", Reason: "new"},
		},
	}
	if !hostpolicy.IsTightening(base, tighter) {
		t.Fatal("expected adding deny_list entry with unchanged principals to be classified as tightening")
	}
	if hostpolicy.IsTightening(tighter, base) {
		t.Fatal("expected removing deny_list entry NOT to be tightening")
	}
	// Principal template changes are NEVER tightening (security-spec.md §748-751).
	principalChanged := *tighter
	principalChanged.Principals = config.PrincipalBindings{
		Admins: config.StringOrSlice{"dns:admin1.example"},
	}
	if hostpolicy.IsTightening(base, &principalChanged) {
		t.Fatal("principal template changes must NEVER be classified as tightening")
	}
	if err := hostpolicy.CheckUnrevokeGuard(tighter, base, nil); err == nil {
		t.Fatal("expected CheckUnrevokeGuard to reject removing agent:bad-2 without explicit unrevoke")
	}
	if err := hostpolicy.CheckUnrevokeGuard(tighter, base, []string{"agent:bad-2"}); err != nil {
		t.Fatalf("expected CheckUnrevokeGuard to allow explicit unrevoke, got %v", err)
	}
}
