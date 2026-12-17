package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/config"
)

func writeSelfSignedCert(t *testing.T, certPath, keyPath string, notBefore, notAfter time.Time, keyMode os.FileMode) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-cli"},
		DNSNames:     []string{"admin.example"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kDER, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}), keyMode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(keyPath, keyMode)
}

func TestEnsureClientCertSkipsValidRefreshesExpiringAndBlocksUnsafeConfig(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	srcCert := filepath.Join(dir, "fresh.crt")
	srcKey := filepath.Join(dir, "fresh.key")
	cliCfgPath := filepath.Join(dir, "cli.yaml")

	now := time.Now()
	writeSelfSignedCert(t, srcCert, srcKey, now.Add(-5*time.Minute), now.Add(8*time.Hour), 0o600)

	// Helper script copies fresh cert/key into target paths and emits noise to stdout
	// (which EnsureClientCert must redirect to stderr).
	helperScript := filepath.Join(dir, "mint-cert.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\nset -e\ncp %q \"$ROUTESIGHT_CERT_PATH\"\ncp %q \"$ROUTESIGHT_KEY_PATH\"\nchmod 0600 \"$ROUTESIGHT_KEY_PATH\"\necho 'helper-stdout-noise'\n", srcCert, srcKey)
	if err := os.WriteFile(helperScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	cliYAML := fmt.Sprintf(`kind: CLIConfig
schema_version: 1
default_profile: prod
profiles:
  prod:
    cp_endpoints: ["127.0.0.1:7443"]
    cert_path: %q
    key_path: %q
    cert_command: [%q]
    cert_refresh_margin: 15m
    cert_command_timeout: 10s
`, certPath, keyPath, helperScript)
	if err := os.WriteFile(cliCfgPath, []byte(cliYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	meta, err := client.ResolveProfileMeta(client.DialOptions{ConfigPath: cliCfgPath})
	if err != nil {
		t.Fatalf("ResolveProfileMeta: %v", err)
	}

	// 1. Missing cert -> invokes cert_command and writes valid cert.
	st, err := client.EnsureClientCert(context.Background(), meta, nil, false)
	if err != nil {
		t.Fatalf("EnsureClientCert (missing): %v", err)
	}
	if !st.Refreshed || st.Leaf == nil {
		t.Fatalf("expected Refreshed=true and non-nil Leaf, got %+v", st)
	}

	// 2. Valid cert with >15m remaining -> skips cert_command.
	st2, err := client.EnsureClientCert(context.Background(), meta, nil, false)
	if err != nil {
		t.Fatalf("EnsureClientCert (valid): %v", err)
	}
	if st2.Refreshed {
		t.Fatal("expected valid cert to skip cert_command")
	}

	// 3. Force=true -> invokes cert_command even though cert is valid.
	st3, err := client.EnsureClientCert(context.Background(), meta, nil, true)
	if err != nil {
		t.Fatalf("EnsureClientCert (force): %v", err)
	}
	if !st3.Refreshed {
		t.Fatal("expected force=true to invoke cert_command")
	}

	// 4. Expiring cert (only 2m left < 15m margin) -> triggers refresh.
	writeSelfSignedCert(t, certPath, keyPath, now.Add(-1*time.Hour), now.Add(2*time.Minute), 0o600)
	st4, err := client.EnsureClientCert(context.Background(), meta, nil, false)
	if err != nil {
		t.Fatalf("EnsureClientCert (expiring): %v", err)
	}
	if !st4.Refreshed || time.Until(st4.Leaf.NotAfter) < time.Hour {
		t.Fatalf("expected expiring cert to be refreshed, got %+v", st4)
	}

	// 5. Security check: world-writable cli.yaml MUST refuse cert_command execution!
	if err := os.Chmod(cliCfgPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := client.EnsureClientCert(context.Background(), meta, nil, true); err == nil || !strings.Contains(err.Error(), "unsafe writable mode") {
		t.Fatalf("expected unsafe cli.yaml mode error, got: %v", err)
	}
	_ = os.Chmod(cliCfgPath, 0o600)

	// 6. Security check: world-readable key produced by helper MUST fail post-validation!
	badMeta := meta
	badMeta.Profile = config.CLIProfile{
		CertPath:    certPath,
		KeyPath:     keyPath,
		CertCommand: []string{"/bin/sh", "-c", fmt.Sprintf("chmod 0644 %q", keyPath)},
	}
	if _, err := client.EnsureClientCert(context.Background(), badMeta, nil, true); err == nil {
		t.Fatal("expected post-cert_command validation to reject 0644 private key")
	}
}
