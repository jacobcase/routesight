package cmd_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jacobcase/routesight/go/internal/cli/cmd"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
)

func runCLI(args ...string) (stdout, stderr string, code int) {
	var outBuf, errBuf bytes.Buffer
	streams := &output.Streams{Out: &outBuf, Err: &errBuf}
	root := cmd.NewRootCmd(streams)
	root.SetArgs(args)
	err := root.Execute()
	code, _ = exitcode.FromError(err)
	return outBuf.String(), errBuf.String(), code
}

func TestCLILocalCommandsAndExitCodes(t *testing.T) {
	// 1. version --json
	out, _, code := runCLI("version", "--json")
	if code != 0 {
		t.Fatalf("version failed with code %d", code)
	}
	var ver map[string]any
	if err := json.Unmarshal([]byte(out), &ver); err != nil || ver["version"] == "" {
		t.Fatalf("invalid version json: %q err=%v", out, err)
	}

	// 2. cp master-key generate + O_EXCL duplicate failure
	dir := t.TempDir()
	mkPath := filepath.Join(dir, "master.key")
	_, _, code = runCLI("cp", "master-key", "generate", mkPath)
	if code != 0 {
		t.Fatalf("master-key generate failed: %d", code)
	}
	_, _, code = runCLI("cp", "master-key", "generate", mkPath)
	if code != exitcode.PreconditionFailed {
		t.Fatalf("duplicate master-key generate expected exit %d, got %d", exitcode.PreconditionFailed, code)
	}

	// 3. validate valid + invalid MeshConfig
	meshPath := filepath.Join(dir, "mesh.yaml")
	validMesh := `kind: MeshConfig
schema_version: 1
egress_policy:
  allow: ["@all"]
probes:
  p1:
    type: icmp
    interval: 1s
    timeout: 500ms
`
	if err := os.WriteFile(meshPath, []byte(validMesh), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI("validate", "-f", meshPath, "--json")
	if code != 0 || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("validate valid mesh failed: code=%d out=%q", code, out)
	}

	// 4. egress explain locally
	out, _, code = runCLI("egress", "explain", "169.254.169.254", "-f", meshPath, "--json")
	if code != 0 || !strings.Contains(out, `"allowed":false`) {
		t.Fatalf("egress explain metadata failed: code=%d out=%q", code, out)
	}
	out, _, code = runCLI("egress", "explain", "8.8.8.8", "-f", meshPath, "--json")
	if code != 0 || !strings.Contains(out, `"allowed":true`) {
		t.Fatalf("egress explain 8.8.8.8 failed: code=%d out=%q", code, out)
	}

	// 5. trigger test valid + invalid
	out, _, code = runCLI("trigger", "test", "--expr", `loss_ratio("1m") > 0.2`, "--samples", `[{"success":false,"rtt_ms":0,"age_sec":5},{"success":true,"rtt_ms":10,"age_sec":10}]`, "--json")
	if code != 0 || !strings.Contains(out, `"matched":true`) {
		t.Fatalf("trigger test failed: code=%d out=%q", code, out)
	}
	_, _, code = runCLI("trigger", "test", "--expr", `len("bad") > 0`)
	if code != exitcode.ValidationErr {
		t.Fatalf("expected exit %d on invalid trigger expr, got %d", exitcode.ValidationErr, code)
	}

	// 6. agent init-state-dir
	agDir := filepath.Join(dir, "agent-state")
	_, _, code = runCLI("agent", "init-state-dir", "--state-dir", agDir)
	if code != 0 {
		t.Fatalf("agent init-state-dir failed: %d", code)
	}
	if _, err := os.Stat(filepath.Join(agDir, "sender.state")); err != nil {
		t.Fatalf("expected sender.state created: %v", err)
	}
}
