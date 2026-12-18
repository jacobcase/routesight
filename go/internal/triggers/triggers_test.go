package triggers_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/triggers"
)

func TestTriggerEvaluationCooldownAndBudget(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var firedCount atomic.Int32
	var pinnedDst atomic.Value

	stateDir := t.TempDir()
	ledger := triggers.NewLedgerStore(stateDir)

	disp := triggers.NewDispatcher(4, 5*time.Minute, nil, func(_ context.Context, _ *v1.TriggerSpec, dst netip.Addr, _ int) {
		pinnedDst.Store(dst)
		firedCount.Add(1)
	}, triggers.DispatcherOptions{Ledger: ledger})
	disp.Now = func() time.Time { return now }

	maxHr := uint32(2)
	rules, err := disp.Compile([]*v1.TriggerSpec{
		{
			Name:        "on_loss",
			SourceProbe: "udp_base",
			TargetProbe: "path_diag",
			Condition:   `loss_ratio("1m") >= 0.5 && consecutive_losses >= 2`,
			CooldownMs:  30_000,
			MaxPerHour:  &maxHr,
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	ring := triggers.NewRingBuffer(64)
	dst := netip.MustParseAddr("198.51.100.20")

	// 1 failure -> consec=1 (should not fire).
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected 0 fires after 1 failure, got %d", n)
	}
	// 2nd failure -> consec=2, loss_ratio=1.0 -> fires!
	now = now.Add(time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 1 {
		t.Fatalf("expected 1 fire after 2 failures, got %d", n)
	}
	// 3rd failure within 30s cooldown -> suppressed.
	now = now.Add(5 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected cooldown suppression, got %d", n)
	}
	// Wait briefly so single-flight completes before next fire.
	time.Sleep(20 * time.Millisecond)

	// After cooldown -> fires 2nd time (hitting max_per_hour=2).
	now = now.Add(35 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 1 {
		t.Fatalf("expected 2nd fire after cooldown, got %d", n)
	}
	time.Sleep(20 * time.Millisecond)

	// After another cooldown -> hourly budget exhausted -> suppressed.
	now = now.Add(35 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected hourly budget suppression, got %d", n)
	}

	if firedCount.Load() != 2 {
		t.Fatalf("expected 2 async fires, got %d", firedCount.Load())
	}
	if pinnedDst.Load().(netip.Addr) != dst {
		t.Fatalf("expected pinned dst %s, got %v", dst, pinnedDst.Load())
	}

	// Verify ledger persistence across reloads/restarts.
	if err := disp.SaveLedger(); err != nil {
		t.Fatalf("SaveLedger: %v", err)
	}
	ledger2 := triggers.NewLedgerStore(stateDir)
	disp2 := triggers.NewDispatcher(4, 5*time.Minute, nil, nil, triggers.DispatcherOptions{Ledger: ledger2})
	disp2.Now = func() time.Time { return now.Add(35 * time.Second) }
	// Hourly budget of 2 is still exhausted after reload!
	if n := disp2.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected persisted budget suppression after reload, got %d", n)
	}
}

func TestTriggerDSLQuantileMeanAndRateExceeding(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	disp := triggers.NewDispatcher(4, 5*time.Minute, nil, nil)
	disp.Now = func() time.Time { return now }

	rules, err := disp.Compile([]*v1.TriggerSpec{
		{
			Name:        "high_p95",
			SourceProbe: "icmp_base",
			TargetProbe: "path_diag",
			Condition:   `count("1m") >= 4 && quantile("rtt_ms", 0.95, "1m") > 50.0 && rate_exceeding("rtt_ms", 40.0, "1m") >= 0.5`,
			CooldownMs:  10_000,
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	ring := triggers.NewRingBuffer(64)
	dst := netip.MustParseAddr("198.51.100.30")
	rtts := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 45 * time.Millisecond, 80 * time.Millisecond}
	var totalFired int
	for _, rtt := range rtts {
		now = now.Add(time.Second)
		disp.Now = func() time.Time { return now }
		totalFired += disp.Evaluate(context.Background(), ring, rules, probes.Outcome{
			ProbeName: "icmp_base",
			DstAddr:   dst,
			Success:   true,
			RTT:       rtt,
		}, 0)
	}
	if totalFired != 1 {
		t.Fatalf("expected 1 fire on 4th sample (p95=80ms, rate_exceeding=0.5), got %d", totalFired)
	}
}
