package tlsutil_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/tlsutil"
)

func generateTestCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, []byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{cn},
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer := tmpl
	signerKey := key
	if parent != nil {
		signer = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert, key
}

func TestReloadingCertAndBuilders(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, caCert, caKey := generateTestCert(t, "test-ca", true, nil, nil)
	leafPEM, keyPEM, _, _ := generateTestCert(t, "cp.local", false, caCert, caKey)

	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rc, err := tlsutil.NewReloadingCert(certPath, keyPath, "cp.local", nil, nil)
	if err != nil {
		t.Fatalf("NewReloadingCert: %v", err)
	}
	tb, err := tlsutil.NewReloadingTrustBundle(caPath, nil, nil)
	if err != nil {
		t.Fatalf("NewReloadingTrustBundle: %v", err)
	}

	inCfg, err := tlsutil.Inbound(rc, tb.Pool)
	if err != nil {
		t.Fatalf("Inbound: %v", err)
	}
	if inCfg.MinVersion != tls.VersionTLS13 || !inCfg.SessionTicketsDisabled {
		t.Fatalf("unexpected inbound TLS config: min=%x ticketsDisabled=%v", inCfg.MinVersion, inCfg.SessionTicketsDisabled)
	}
	outCfg, err := tlsutil.Outbound(tb.Pool(), rc, "cp.local")
	if err != nil {
		t.Fatalf("Outbound: %v", err)
	}
	if outCfg.MinVersion != tls.VersionTLS13 || outCfg.ServerName != "cp.local" {
		t.Fatalf("unexpected outbound TLS config")
	}
	clCfg, err := tlsutil.Cluster(rc, tb, nil)
	if err != nil {
		t.Fatalf("Cluster: %v", err)
	}
	if clCfg.MinVersion != tls.VersionTLS13 || !clCfg.SessionTicketsDisabled || clCfg.VerifyConnection == nil {
		t.Fatalf("unexpected cluster TLS config")
	}
}
