package cp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/health"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// TestApplyQueuePriorityTimeoutAndPerPrincipalBound exercises docs/checks.md line 349:
//   - Admin/host_admin callers are always dequeued ahead of queued inventory callers
//   - A caller queued past the queue timeout is refused with context.DeadlineExceeded
//     while OldestAgeSeconds tracks ONLY active/queued callers (never timed-out ones)
//   - Each inventory principal may hold at most 1 in-flight apply at a time.
func TestApplyQueuePriorityTimeoutAndPerPrincipalBound(t *testing.T) {
	q := &applyQueue{timeout: 120 * time.Millisecond}

	// 1. Acquire active slot; verify OldestAgeSeconds > 0 while held.
	releaseActive, err := q.Acquire(context.Background(), true)
	if err != nil {
		t.Fatalf("Acquire active: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	if age := q.OldestAgeSeconds(); age <= 0 {
		t.Fatalf("expected OldestAgeSeconds > 0 while active, got %f", age)
	}

	// 2. Enqueue inventory waiter FIRST, then admin waiter SECOND; admin MUST be granted before inventory.
	q.mu.Lock()
	q.timeout = 2 * time.Second
	q.mu.Unlock()

	orderCh := make(chan string, 2)
	invDone := make(chan struct{})
	adminDone := make(chan struct{})

	go func() {
		defer close(invDone)
		rel, err := q.Acquire(context.Background(), false)
		if err != nil {
			t.Errorf("inventory Acquire: %v", err)
			return
		}
		orderCh <- "inventory"
		rel()
	}()
	// Wait until inventory waiter is queued.
	for range 100 {
		q.mu.Lock()
		n := len(q.invWait)
		q.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	go func() {
		defer close(adminDone)
		rel, err := q.Acquire(context.Background(), true)
		if err != nil {
			t.Errorf("admin Acquire: %v", err)
			return
		}
		orderCh <- "admin"
		rel()
	}()
	for range 100 {
		q.mu.Lock()
		n := len(q.adminWait)
		q.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	releaseActive()
	<-adminDone
	<-invDone
	first, second := <-orderCh, <-orderCh
	if first != "admin" || second != "inventory" {
		t.Fatalf("priority order = [%s, %s], want [admin, inventory]", first, second)
	}
	if age := q.OldestAgeSeconds(); age != 0 {
		t.Fatalf("expected OldestAgeSeconds == 0 when idle, got %f", age)
	}

	// 3. Queue timeout refusal leaves OldestAgeSeconds tracking only the held active call.
	q.mu.Lock()
	q.timeout = 80 * time.Millisecond
	q.mu.Unlock()
	releaseHeld, err := q.Acquire(context.Background(), true)
	if err != nil {
		t.Fatalf("Acquire held: %v", err)
	}
	_, timeoutErr := q.Acquire(context.Background(), false)
	if !errors.Is(timeoutErr, context.DeadlineExceeded) {
		t.Fatalf("queued Acquire err = %v, want context.DeadlineExceeded", timeoutErr)
	}
	if age := q.OldestAgeSeconds(); age <= 0 {
		t.Fatalf("expected OldestAgeSeconds to keep tracking held call, got %f", age)
	}
	releaseHeld()
	if age := q.OldestAgeSeconds(); age != 0 {
		t.Fatalf("expected OldestAgeSeconds == 0 after releasing held call, got %f", age)
	}

	// 4. Per-principal concurrency bound: at most 1 in-flight apply per inventory principal.
	lim := newPrincipalRateLimiter(10, 10, 1)
	relA, ok, reason := lim.Acquire("inv-source-a")
	if !ok {
		t.Fatalf("first inv-source-a refused: %s", reason)
	}
	if _, ok2, reason2 := lim.Acquire("inv-source-a"); ok2 || reason2 == "" {
		t.Fatalf("second concurrent inv-source-a unexpectedly allowed (ok=%v reason=%q)", ok2, reason2)
	}
	// A distinct inventory principal is still allowed concurrently.
	relB, okB, reasonB := lim.Acquire("inv-source-b")
	if !okB {
		t.Fatalf("distinct inv-source-b refused: %s", reasonB)
	}
	relA()
	relB()
	// After release, inv-source-a is allowed again.
	relA2, okA2, reasonA2 := lim.Acquire("inv-source-a")
	if !okA2 {
		t.Fatalf("inv-source-a after release refused: %s", reasonA2)
	}
	relA2()
}

func counterVecValue(t *testing.T, cv *prometheus.CounterVec, label string) float64 {
	t.Helper()
	var m dto.Metric
	if err := cv.WithLabelValues(label).Write(&m); err != nil {
		t.Fatalf("read counter %s: %v", label, err)
	}
	return m.GetCounter().GetValue()
}

// TestLeaderFitnessAutoHandoverCooldownAndSingleNode exercises docs/checks.md line 350:
//   - Leader with wedged Apply (>120s) transfers leadership to a healthy voter,
//     increments routesight_cp_leadership_transfers_total{reason="apply_wedged"},
//     and writes cp:cluster:leadership_transferred
//   - Within 10 minutes of the last fitness transfer, another fitness trigger does NOT transfer
//   - Past the 10-minute cooldown, audit_sink_failed transfers leadership
//   - A single-node install NEVER transfers leadership regardless of fitness state.
func TestLeaderFitnessAutoHandoverCooldownAndSingleNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Helper to build a minimal Server wired to an inmem Raft node + audit log + metrics.
	makeFitnessNode := func(id string, hub *cluster.InmemHub) (*Server, string, string) {
		t.Helper()
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatalf("store.Open(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = st.Close() })
		ncfg := cluster.Config{
			NodeID:   id,
			StateDir: dir,
			Store:    st,
			Health:   health.New(),
		}
		addr := hub.Attach(&ncfg)
		n, err := cluster.NewNode(ncfg)
		if err != nil {
			t.Fatalf("cluster.NewNode(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = n.Shutdown() })

		audDir := filepath.Join(dir, "audit")
		al, err := audit.Open(audit.Config{Dir: audDir, NodeID: id})
		if err != nil {
			t.Fatalf("audit.Open(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = al.Close() })

		srv := &Server{
			cfg:      &config.CPConfig{NodeID: id},
			cluster:  n,
			store:    st,
			auditLog: al,
			applyQ:   newApplyQueue(),
			cpLeadershipTransfersTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "routesight_cp_leadership_transfers_total",
				Help: "test",
			}, []string{"reason"}),
		}
		return srv, addr, filepath.Join(audDir, "audit.jsonl")
	}

	// 1. 3-voter inmem cluster for fitness transfer + 10-minute cooldown verification.
	hub := cluster.NewInmemHub()
	addrs := make([]string, 3)
	srvs := make([]*Server, 3)
	audPaths := make([]string, 3)
	for i := range 3 {
		id := fmt.Sprintf("fit-%d", i+1)
		srvs[i], addrs[i], audPaths[i] = makeFitnessNode(id, hub)
	}
	if _, err := srvs[0].cluster.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	for i := 1; i < 3; i++ {
		if err := srvs[0].cluster.JoinVoter(addrs[i], addrs[i]); err != nil {
			t.Fatalf("JoinVoter(%d): %v", i, err)
		}
	}

	findLeader := func() int {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for i, s := range srvs {
				if s.cluster.IsLeader() {
					return i
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("no leader elected in 3-voter fitness cluster")
		return -1
	}

	lIdx := findLeader()
	leader := srvs[lIdx]

	// Wedge Apply loop past 120s -> MUST transfer leadership with reason="apply_wedged".
	leader.applyQ.mu.Lock()
	leader.applyQ.busy = true
	leader.applyQ.activeStart = time.Now().Add(-130 * time.Second)
	leader.applyQ.mu.Unlock()

	t0 := time.Now()
	transferred, reason := leader.checkLeaderFitness(t0)
	if !transferred || reason != "apply_wedged" {
		t.Fatalf("apply_wedged checkLeaderFitness = (%v, %q), want (true, apply_wedged)", transferred, reason)
	}
	if got := counterVecValue(t, leader.cpLeadershipTransfersTotal, "apply_wedged"); got != 1 {
		t.Fatalf("apply_wedged counter = %v, want 1", got)
	}
	// Verify audit line written on old leader.
	rawAud, err := os.ReadFile(audPaths[lIdx])
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	foundAudit := false
	for _, line := range strings.Split(strings.TrimSpace(string(rawAud)), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["action"] == "cp:cluster:leadership_transferred" {
			if attrs, ok := rec["attrs"].(map[string]any); ok && attrs["reason"] == "apply_wedged" {
				foundAudit = true
				break
			}
		}
	}
	if !foundAudit {
		t.Fatalf("missing cp:cluster:leadership_transferred (reason=apply_wedged) in %s", audPaths[lIdx])
	}

	// Clear wedge on old leader and wait for a DIFFERENT voter to hold leadership.
	leader.applyQ.mu.Lock()
	leader.applyQ.busy = false
	leader.applyQ.activeStart = time.Time{}
	leader.applyQ.mu.Unlock()

	newLIdx := findLeader()
	if newLIdx == lIdx {
		t.Fatalf("leadership did not move away from %d", lIdx)
	}

	// Wait for new leader's Barrier() so fit-1 is caught up before transferring leadership back.
	if err := srvs[newLIdx].cluster.Barrier(5 * time.Second); err != nil {
		t.Fatalf("new leader Barrier: %v", err)
	}
	// Transfer leadership back to lIdx so we can verify the 10-minute cooldown on lIdx!
	if err := srvs[newLIdx].cluster.TransferLeadership(addrs[lIdx]); err != nil {
		t.Fatalf("TransferLeadership back to %s: %v", addrs[lIdx], err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !leader.cluster.IsLeader() {
		time.Sleep(25 * time.Millisecond)
	}
	if !leader.cluster.IsLeader() {
		t.Fatal("leader did not regain leadership for cooldown test")
	}

	// Trigger audit_sink_failed within 10-minute cooldown (t0 + 5m) -> MUST NOT transfer!
	leader.auditLog.SetSinkFailed(true)
	if tr2, r2 := leader.checkLeaderFitness(t0.Add(5 * time.Minute)); tr2 || r2 != "audit_sink_failed" {
		t.Fatalf("cooldown checkLeaderFitness = (%v, %q), want (false, audit_sink_failed)", tr2, r2)
	}
	if !leader.cluster.IsLeader() {
		t.Fatal("leader transferred during 10-minute cooldown")
	}

	// Past 10-minute cooldown (t0 + 11m) -> MUST transfer with reason="audit_sink_failed"!
	if tr3, r3 := leader.checkLeaderFitness(t0.Add(11 * time.Minute)); !tr3 || r3 != "audit_sink_failed" {
		t.Fatalf("post-cooldown checkLeaderFitness = (%v, %q), want (true, audit_sink_failed)", tr3, r3)
	}
	if got := counterVecValue(t, leader.cpLeadershipTransfersTotal, "audit_sink_failed"); got != 1 {
		t.Fatalf("audit_sink_failed counter = %v, want 1", got)
	}

	// 2. Single-node install NEVER transfers leadership even when wedged & audit sink failed.
	soloHub := cluster.NewInmemHub()
	solo, _, _ := makeFitnessNode("solo-1", soloHub)
	if _, err := solo.cluster.Bootstrap(ctx); err != nil {
		t.Fatalf("solo Bootstrap: %v", err)
	}
	solo.applyQ.mu.Lock()
	solo.applyQ.busy = true
	solo.applyQ.activeStart = time.Now().Add(-300 * time.Second)
	solo.applyQ.mu.Unlock()
	solo.auditLog.SetSinkFailed(true)
	if trSolo, rSolo := solo.checkLeaderFitness(time.Now()); trSolo || rSolo != "apply_wedged" {
		t.Fatalf("single-node checkLeaderFitness = (%v, %q), want (false, apply_wedged)", trSolo, rSolo)
	}
	if !solo.cluster.IsLeader() {
		t.Fatal("single-node lost leadership on fitness check")
	}
}
