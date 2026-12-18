package audit_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/audit/canonical"
)

func TestAuditGroupCommitCoalescerAndRecovery(t *testing.T) {
	dir := t.TempDir()
	logger, err := audit.Open(audit.Config{
		Dir:            dir,
		NodeID:         "cp-1",
		CoalesceWindow: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}

	ctx := context.Background()
	// Log a mutation with secret field to verify redaction.
	err = logger.LogMutation(ctx, audit.Record{
		RPC:              "/routesight.v1.ControlPlane/ApplyMeshConfig",
		Principal:        "dns:ops.example",
		Role:             "operator",
		AuthType:         "tls",
		Allowed:          true,
		Outcome:          "OK",
		MutationSeq:      1,
		AuditRequestHash: canonical.HashBytesHex([]byte("req-1")),
		Diff: map[string]any{
			"generation":   1,
			"raw_psk_key":  "SUPERSECRET",
			"unknown_note": "drop-me",
		},
	})
	if err != nil {
		t.Fatalf("LogMutation: %v", err)
	}

	// Burst of 14 identical denials within coalesce window -> 10 records written immediately
	// (per security-spec.md 10-line/window threshold), and 4 suppressed denials flushed on Close().
	for i := 0; i < 14; i++ {
		if err := logger.LogAccess(ctx, audit.Record{
			RPC:       "/routesight.v1.PSKService/RotatePSK",
			Principal: "dns:intruder.example",
			Role:      "operator",
			AuthType:  "tls",
			Allowed:   false,
			Outcome:   "ACTION_FORBIDDEN",
		}); err != nil {
			t.Fatalf("LogAccess: %v", err)
		}
	}

	preClose, err := audit.Inspect(dir, audit.InspectFilter{})
	if err != nil {
		t.Fatalf("Inspect before close: %v", err)
	}
	if len(preClose) != 11 {
		t.Fatalf("expected 11 audit records before close (1 mutation + 10 initial denies), got %d", len(preClose))
	}

	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	recs, err := audit.Inspect(dir, audit.InspectFilter{})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(recs) != 12 {
		t.Fatalf("expected 12 audit records (1 mutation + 10 denies + 1 flushed coalesced summary), got %d", len(recs))
	}
	if recs[0].Seq != 1 || recs[11].Seq != 12 {
		t.Fatalf("expected monotonic seq 1..12 got %d..%d", recs[0].Seq, recs[11].Seq)
	}
	if recs[11].CoalescedCount != 4 {
		t.Fatalf("expected flushed coalesced_count=4, got %d", recs[11].CoalescedCount)
	}
	if recs[0].Service != "audit" {
		t.Fatalf("expected service=\"audit\", got %q", recs[0].Service)
	}
	if recs[0].Diff["raw_psk_key"] != "[REDACTED]" || recs[0].Diff["unknown_note"] != "[REDACTED]" {
		t.Fatalf("expected secret/non-allowlisted diff fields redacted, got %+v", recs[0].Diff)
	}

	// Re-open must continue monotonic sequence from 12 -> 13.
	logger2, err := audit.Open(audit.Config{Dir: dir, NodeID: "cp-1"})
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	if err := logger2.LogMutation(ctx, audit.Record{
		RPC:       "/routesight.v1.PSKService/RotatePSK",
		Principal: "dns:admin.example",
		Role:      "admin",
		Allowed:   true,
		Outcome:   "OK",
	}); err != nil {
		t.Fatal(err)
	}
	_ = logger2.Close()

	recs2, err := audit.Inspect(dir, audit.InspectFilter{SinceSeq: 12})
	if err != nil || len(recs2) != 1 || recs2[0].Seq != 13 {
		t.Fatalf("expected seq=13 after reopen, got %+v err=%v", recs2, err)
	}

	archiveDir := filepath.Join(t.TempDir(), "arch")
	copied, err := audit.Archive(dir, archiveDir)
	if err != nil || copied < 1 {
		t.Fatalf("Archive failed: copied=%d err=%v", copied, err)
	}
}
