package client_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
)

func TestDialControlPlaneNeverFallsBackSilentlyToUnixSocket(t *testing.T) {
	t.Setenv("ROUTESIGHT_CP", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	_, err := client.DialControlPlane(client.DialOptions{})
	if err == nil {
		t.Fatal("expected NO_ENDPOINT error when no endpoint/profile/socket is configured")
	}
	code, reason := exitcode.FromError(err)
	if code != exitcode.Usage || reason != "NO_ENDPOINT" {
		t.Fatalf("got code=%d reason=%q, want Usage (2) / NO_ENDPOINT", code, reason)
	}
}

func TestRunCertCommandParsesJSONOutput(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "helper.sh")
	body := "#!/bin/sh\necho '{\"cert_path\":\"/tmp/c.pem\",\"key_path\":\"/tmp/k.pem\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := client.RunCertCommand(context.Background(), config.CLIProfile{
		CertCommand: []string{script},
	})
	if err != nil {
		t.Fatalf("RunCertCommand: %v", err)
	}
	if res.CertPath != "/tmp/c.pem" || res.KeyPath != "/tmp/k.pem" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestRunCertCommandRejectsMissingFields(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "bad.sh")
	body := "#!/bin/sh\necho '{\"cert_path\":\"/tmp/c.pem\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := client.RunCertCommand(context.Background(), config.CLIProfile{
		CertCommand: []string{script},
	})
	if err == nil {
		t.Fatal("expected error for missing key_path")
	}
	if code, _ := exitcode.FromError(err); code != exitcode.AuthFailed {
		t.Fatalf("got exit code %d, want AuthFailed (78)", code)
	}
}
