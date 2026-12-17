// Package triggers implements bounded outcome ring buffers, the 9 host window
// functions (with pooled quickselect), and the strict 5-step cross-probe
// trigger dispatcher (docs/design.md §Cross-probe triggers).
package triggers

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/expr-lang/expr"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

const (
	defaultRingCapacity = 1024
	defaultMaxPerHour   = 60
)

type sample struct {
	ts      time.Time
	success bool
	rttMs   float64
	jitMs   float64
}

// RingBuffer stores bounded recent probe outcomes for one trigger-bearing instance.
// Allocated ONLY for instances that actually bind >= 1 trigger.
type RingBuffer struct {
	mu      sync.RWMutex
	buf     []sample
	head    int
	count   int
	consecF int
}

// RingCapacityFor computes a dynamic bounded ring buffer capacity matching
// ceil((maxWindow / interval) * 1.25), clamped to [64, 65536].
func RingCapacityFor(maxWindow, interval time.Duration) int {
	if maxWindow <= 0 {
		maxWindow = 5 * time.Minute
	}
	if interval <= 0 {
		interval = time.Second
	}
	n := int((float64(maxWindow)/float64(interval))*1.25) + 1
	if n < 64 {
		n = 64
	}
	if n > 65536 {
		n = 65536
	}
	return n
}

// NewRingBuffer allocates a fixed-capacity ring buffer.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &RingBuffer{buf: make([]sample, capacity)}
}

// Record appends one probe outcome.
func (r *RingBuffer) Record(o probes.Outcome, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.head] = sample{
		ts:      now,
		success: o.Success,
		rttMs:   o.RTT.Seconds() * 1000.0,
		jitMs:   o.Jitter.Seconds() * 1000.0,
	}
	r.head = (r.head + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
	if o.Success {
		r.consecF = 0
	} else {
		r.consecF++
	}
}

var floatSlicePool = sync.Pool{
	New: func() any {
		s := make([]float64, 0, 256)
		return &s
	},
}

// Env builds the bounded config.TriggerEnv evaluated at timestamp now.
func (r *RingBuffer) Env(now time.Time) config.TriggerEnv {
	collect := func(winStr string) []sample {
		d, err := time.ParseDuration(winStr)
		if err != nil || d <= 0 {
			return nil
		}
		cutoff := now.Add(-d)
		r.mu.RLock()
		defer r.mu.RUnlock()
		out := make([]sample, 0, min(r.count, 128))
		for i := 0; i < r.count; i++ {
			idx := (r.head - 1 - i + len(r.buf)) % len(r.buf)
			s := r.buf[idx]
			if s.ts.Before(cutoff) {
				break
			}
			out = append(out, s)
		}
		return out
	}

	percentile := func(winStr string, q float64, jitter bool) float64 {
		items := collect(winStr)
		sp := floatSlicePool.Get().(*[]float64)
		vals := (*sp)[:0]
		for _, s := range items {
			if !s.success {
				continue
			}
			if jitter {
				vals = append(vals, s.jitMs)
			} else {
				vals = append(vals, s.rttMs)
			}
		}
		var res float64
		if len(vals) > 0 {
			slices.Sort(vals)
			idx := int(float64(len(vals)-1) * q)
			if idx < 0 {
				idx = 0
			}
			if idx >= len(vals) {
				idx = len(vals) - 1
			}
			res = vals[idx]
		}
		*sp = vals[:0]
		floatSlicePool.Put(sp)
		return res
	}

	return config.TriggerEnv{
		LossRate: func(w string) float64 {
			items := collect(w)
			if len(items) == 0 {
				return 0
			}
			lost := 0
			for _, s := range items {
				if !s.success {
					lost++
				}
			}
			return float64(lost) / float64(len(items))
		},
		AvgRTT: func(w string) float64 {
			items := collect(w)
			var sum float64
			n := 0
			for _, s := range items {
				if s.success {
					sum += s.rttMs
					n++
				}
			}
			if n == 0 {
				return 0
			}
			return sum / float64(n)
		},
		P95RTT:    func(w string) float64 { return percentile(w, 0.95, false) },
		P99RTT:    func(w string) float64 { return percentile(w, 0.99, false) },
		JitterP95: func(w string) float64 { return percentile(w, 0.95, true) },
		MaxRTT: func(w string) float64 {
			items := collect(w)
			var maxV float64
			for _, s := range items {
				if s.success && s.rttMs > maxV {
					maxV = s.rttMs
				}
			}
			return maxV
		},
		MinRTT: func(w string) float64 {
			items := collect(w)
			var minV float64
			found := false
			for _, s := range items {
				if s.success && (!found || s.rttMs < minV) {
					minV = s.rttMs
					found = true
				}
			}
			return minV
		},
		ConsecutiveFailures: func() int {
			r.mu.RLock()
			defer r.mu.RUnlock()
			return r.consecF
		},
		SampleCount: func(w string) int {
			return len(collect(w))
		},
	}
}

// FireFunc executes a triggered target probe against pinnedDst (or resolved target).
type FireFunc func(ctx context.Context, tr *v1.TriggerSpec, pinnedDst netip.Addr, depth int)

type triggerLedger struct {
	mu        sync.Mutex
	lastFired time.Time
	fireTimes []time.Time // rolling 1-hour fire timestamp deque
}

// CompiledRule pairs a TriggerSpec with its validated expr program and fire ledger.
type CompiledRule struct {
	Spec     *v1.TriggerSpec
	Compiled *config.CompiledTrigger
	ledger   triggerLedger
}

// Dispatcher evaluates compiled triggers on probe outcomes in strict 5-step order.
type Dispatcher struct {
	maxChainDepth     int
	maxWindow         time.Duration
	emitter           *events.Emitter
	fireFn            FireFunc
	OnBudgetExhausted func(triggerID string)
	Now               func() time.Time

	TotalFired atomic.Uint64
}

// NewDispatcher creates a trigger Dispatcher.
func NewDispatcher(maxChainDepth int, maxWindow time.Duration, emitter *events.Emitter, fireFn FireFunc) *Dispatcher {
	if maxChainDepth <= 0 {
		maxChainDepth = 4
	}
	if maxWindow <= 0 {
		maxWindow = 5 * time.Minute
	}
	return &Dispatcher{
		maxChainDepth: maxChainDepth,
		maxWindow:     maxWindow,
		emitter:       emitter,
		fireFn:        fireFn,
		Now:           time.Now,
	}
}

// Compile compiles a list of TriggerSpecs from an AgentBundle.
func (d *Dispatcher) Compile(specs []*v1.TriggerSpec) ([]*CompiledRule, error) {
	out := make([]*CompiledRule, 0, len(specs))
	for _, s := range specs {
		ct, err := config.CompileTriggerExpr(s.GetCondition(), d.maxWindow)
		if err != nil {
			return nil, err
		}
		out = append(out, &CompiledRule{Spec: s, Compiled: ct})
	}
	return out, nil
}

// Evaluate runs the strict 5-step dispatch sequence for one probe outcome:
//  1. Record outcome into ring buffer and evaluate condition AST
//  2. Enforce chain depth guard
//  3. Enforce per-trigger cooldown and max_per_hour fire headroom budget
//  4. Pin $dst_addr when pin_dst_addr is enabled
//  5. Emit TriggerFire event and invoke fireFn asynchronously
func (d *Dispatcher) Evaluate(ctx context.Context, ring *RingBuffer, rules []*CompiledRule, outcome probes.Outcome, depth int) int {
	if ring == nil || len(rules) == 0 {
		return 0
	}
	now := d.Now()
	ring.Record(outcome, now)
	env := ring.Env(now)

	fired := 0
	for _, rule := range rules {
		// Enforce chain depth guard and cooldown BEFORE evaluating expr AST.
		if depth >= d.maxChainDepth {
			continue
		}
		cooldown := time.Duration(rule.Spec.GetCooldownMs()) * time.Millisecond
		rule.ledger.mu.Lock()
		inCooldown := !rule.ledger.lastFired.IsZero() && now.Sub(rule.ledger.lastFired) < cooldown
		rule.ledger.mu.Unlock()
		if inCooldown {
			continue
		}

		// Step 1: Evaluate AST condition.
		res, err := expr.Run(rule.Compiled.Program, env)
		if err != nil {
			continue
		}
		matched, ok := res.(bool)
		if !ok || !matched {
			continue
		}

		// Step 2: Re-check cooldown & rolling 1-hour fire headroom budget atomically.
		maxPerHr := int(rule.Spec.GetMaxPerHour())
		if maxPerHr <= 0 {
			maxPerHr = defaultMaxPerHour
		}
		rule.ledger.mu.Lock()
		if !rule.ledger.lastFired.IsZero() && now.Sub(rule.ledger.lastFired) < cooldown {
			rule.ledger.mu.Unlock()
			continue
		}
		cutoff := now.Add(-time.Hour)
		keep := rule.ledger.fireTimes[:0]
		for _, ts := range rule.ledger.fireTimes {
			if ts.After(cutoff) {
				keep = append(keep, ts)
			}
		}
		rule.ledger.fireTimes = keep
		if len(rule.ledger.fireTimes) >= maxPerHr {
			rule.ledger.mu.Unlock()
			if d.OnBudgetExhausted != nil {
				d.OnBudgetExhausted(rule.Spec.GetName())
			}
			if d.emitter != nil {
				d.emitter.Emit(ctx, events.TriggerBudgetExhausted, map[string]any{
					"probe":      outcome.ProbeName,
					"trigger_id": rule.Spec.GetName(),
				})
			}
			continue
		}
		rule.ledger.lastFired = now
		rule.ledger.fireTimes = append(rule.ledger.fireTimes, now)
		rule.ledger.mu.Unlock()

		// Step 4: Pin $dst_addr if configured.
		var pinned netip.Addr
		if rule.Spec.PinDstAddr == nil || rule.Spec.GetPinDstAddr() {
			pinned = outcome.DstAddr
		}

		// Step 5: Emit TriggerFire and dispatch target probe.
		d.TotalFired.Add(1)
		fired++
		if d.emitter != nil {
			d.emitter.Emit(ctx, events.TriggerFire, map[string]any{
				"trigger_id":   rule.Spec.GetName(),
				"source_probe": rule.Spec.GetSourceProbe(),
				"target_probe": rule.Spec.GetTargetProbe(),
				"dst":          pinned.String(),
				"depth":        depth + 1,
			})
		}
		if d.fireFn != nil {
			d.fireFn(ctx, rule.Spec, pinned, depth+1)
		}
	}
	return fired
}
