package platform_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jacobcase/routesight/go/internal/platform"
)

func TestAtomicWriteAndHardening(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	if err := platform.WriteFileAtomic(path, []byte("topsecret"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	data, _, err := platform.ReadRegularFileLimited(path, 1024, true)
	if err != nil {
		t.Fatalf("ReadRegularFileLimited: %v", err)
	}
	if string(data) != "topsecret" {
		t.Fatalf("got %q, want topsecret", string(data))
	}
	// World-readable key must fail.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := platform.ReadRegularFileLimited(path, 1024, true); err == nil {
		t.Fatal("expected mode 0644 key file to be rejected")
	}
	if platform.BootTimeNow() <= 0 {
		t.Fatal("BootTimeNow must be positive")
	}
}
