package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

func TestSanitizationAcrossStreams(t *testing.T) {
	var out, errBuf bytes.Buffer
	s := &Streams{Out: &out, Err: &errBuf}

	evil := "ok\x1b[31mred\x1b[0m\u202ebidi\x07"
	s.Println(evil, 42)
	s.Printf("val=%s err=%v\n", evil, errors.New("boom\x1b[2J"))
	s.Errf("err=%s\n", evil)

	for name, got := range map[string]string{"stdout": out.String(), "stderr": errBuf.String()} {
		if strings.Contains(got, "\x1b") || strings.Contains(got, "\u202e") || strings.Contains(got, "\x07") {
			t.Fatalf("%s retained unsanitized control/escape bytes: %q", name, got)
		}
	}
	if !strings.Contains(out.String(), "42") {
		t.Fatalf("stdout missing non-string argument: %q", out.String())
	}
}

func TestBannerfQuietAndJSONSuppression(t *testing.T) {
	cases := []struct {
		name     string
		quiet    bool
		jsonMode bool
		wantText bool
	}{
		{"normal", false, false, true},
		{"quiet", true, false, false},
		{"json", false, true, false},
		{"both", true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var errBuf bytes.Buffer
			s := &Streams{Err: &errBuf, Quiet: tc.quiet, JSON: tc.jsonMode}
			s.Bannerf("banner %s\n", "hello")
			has := strings.Contains(errBuf.String(), "banner hello")
			if has != tc.wantText {
				t.Fatalf("Bannerf wrote=%v (buf=%q), want %v", has, errBuf.String(), tc.wantText)
			}
		})
	}
}

func TestConfirm(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		nilIn    bool
		expected string
		want     bool
	}{
		{"nil_reader", "", true, "y", false},
		{"eof", "", false, "y", false},
		{"yes_short", "y\n", false, "y", true},
		{"yes_long_upper", "  YES \n", false, "y", true},
		{"no", "n\n", false, "y", false},
		{"exact_match", "prod-mesh\n", false, "prod-mesh", true},
		{"exact_mismatch", "staging-mesh\n", false, "prod-mesh", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var errBuf bytes.Buffer
			s := &Streams{Err: &errBuf}
			if !tc.nilIn {
				s.In = strings.NewReader(tc.in)
			}
			if got := s.Confirm("Proceed? ", tc.expected); got != tc.want {
				t.Fatalf("Confirm() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWriteRawAndWriteSanitizedLines(t *testing.T) {
	var out bytes.Buffer
	s := &Streams{Out: &out}

	s.WriteRaw([]byte("raw: true\n"))
	if out.String() != "raw: true\n" {
		t.Fatalf("WriteRaw got %q", out.String())
	}

	out.Reset()
	s.WriteSanitizedLines([]byte("line1\n\x1b[32mline2\x1b[0m\n"))
	got := out.String()
	if strings.Contains(got, "\x1b") {
		t.Fatalf("WriteSanitizedLines retained escape bytes: %q", got)
	}
	if !strings.Contains(got, "line1") || !strings.Contains(got, "line2") {
		t.Fatalf("WriteSanitizedLines dropped text: %q", got)
	}
}

func TestWriteJSONStructAndProto(t *testing.T) {
	var out bytes.Buffer
	s := &Streams{Out: &out, JSON: true}

	if err := s.WriteJSON(map[string]any{"ok": true, "n": 3}); err != nil {
		t.Fatalf("WriteJSON struct: %v", err)
	}
	line := out.String()
	if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("expected single NDJSON line, got %q", line)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	out.Reset()
	msg := &v1.BuildVersion{
		Version:          "v1.2.3",
		GitCommit:        "abc1234",
		ApiSchemaVersion: 1,
	}
	if err := s.WriteJSON(msg); err != nil {
		t.Fatalf("WriteJSON proto: %v", err)
	}
	protoLine := out.String()
	if strings.Count(protoLine, "\n") != 1 {
		t.Fatalf("expected single NDJSON proto line, got %q", protoLine)
	}
	// Verify snake_case proto names and EmitUnpopulated defaults.
	if !strings.Contains(protoLine, `"git_commit":"abc1234"`) || !strings.Contains(protoLine, `"feature_level":0`) {
		t.Fatalf("unexpected protojson output: %s", protoLine)
	}
}

func TestTable(t *testing.T) {
	var out bytes.Buffer
	s := &Streams{Out: &out}

	s.Table(
		[]string{"AGENT", "STATUS"},
		[][]string{
			{"edge-1", "connected"},
			{"edge-2\x1b[31m", "degraded"},
		},
	)
	got := out.String()
	if strings.Contains(got, "\x1b") {
		t.Fatalf("Table retained escape bytes: %q", got)
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 table lines, got %d:\n%s", len(lines), got)
	}
	if !strings.Contains(lines[0], "AGENT") || !strings.Contains(lines[1], "edge-1") || !strings.Contains(lines[2], "degraded") {
		t.Fatalf("unexpected table content:\n%s", got)
	}
}
