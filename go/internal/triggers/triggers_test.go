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

	disp := triggers.NewDispatcher(4, 5*time.Minute, nil, func(_ context.Context, _ *v1.TriggerSpec, dst netip.Addr, _ int) {
		pinnedDst.Store(dst)
		firedCount.Add(1)
	})
	disp.Now = func() time.Time { return now }

	maxHr := uint32(2)
	rules, err := disp.Compile([]*v1.TriggerSpec{
		{
			Name:        "on_loss",
			SourceProbe: "udp_base",
			TargetProbe: "path_diag",
			Condition:   `loss_rate("1m") >= 0.5 && consecutive_failures() >= 2`,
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
	// 2nd failure -> consec=2, loss=1.0 -> fires!
	now = now.Add(time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 1 {
		t.Fatalf("expected 1 fire after 2 failures, got %d", n)
	}
	// 3rd failure within 30s cooldown -> suppressed.
	now = now.Add(5 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected cooldown suppression, got %d", n)
	}
	// After cooldown -> fires 2nd time (hitting max_per_hour=2).
	now = now.Add(35 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 1 {
		t.Fatalf("expected 2nd fire after cooldown, got %d", n)
	}
	// After another cooldown -> hourly budget exhausted -> suppressed.
	now = now.Add(35 * time.Second)
	if n := disp.Evaluate(context.Background(), ring, rules, probes.Outcome{ProbeName: "udp_base", DstAddr: dst, Success: false}, 0); n != 0 {
		t.Fatalf("expected hourly budget suppression, got %d", n)
	}

	time.Sleep(30 * time.Millisecond)
	if firedCount.Load() != 2 {
		t.Fatalf("expected 2 async fires, got %d", firedCount.Load())
	}
	if pinnedDst.Load().(netip.Addr) != dst {
		t.Fatalf("expected pinned dst %s, got %v", dst, pinnedDst.Load())
	}
}
