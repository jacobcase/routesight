// Package triggers implements pointer-free bounded outcome ring buffers,
// the full spec Trigger DSL (9 bounded Go host window functions with pooled
// quickselect + typed per-probe scalars), persisted trigger ledgers, single-flight
// deduplication, concurrency/budget caps, and the strict 5-step cross-probe
// trigger dispatcher (docs/design.md §Cross-probe triggers, Decision 11).
package triggers

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/expr-lang/expr"
	"github.com/google/uuid"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
)

const (
	defaultRingCapacity       = 1024
	defaultMaxWindowSamples   = 10000
	defaultMaxPerHour         = 60
	defaultMaxConcurrentFires = 32
	defaultEvalDeadline       = 50 * time.Millisecond
	maxFireRunDuration        = 10 * time.Minute
	triggerLedgerFile         = "trigger_ledger"
)

// Bitmask flags inside pointer-free sample struct.
const (
	flagLost uint16 = 1 << iota
	flagHopLimitChanged
	flagDSCPMismatch
	flagReordered
	flagOWDRebased
	flagConnectFailed
	flagReached
	flagPathChanged
	flagMTUChanged
	flagHadPTB
	flagHadTimeout
)

// Pointer-free sample record (no time.Time, no strings, zero GC scan overhead).
type sample struct {
	tsNs         int64
	flags        uint16
	rttMs        float64
	owdUpMs      float64
	owdDownMs    float64
	queueUpMs    float64
	queueDownMs  float64
	ipdvUpMs     float64
	ipdvDownMs   float64
	burstRatio   float64
	burstCompMs  float64
	burstIntraMs float64
	connectMs    float64
	tlsMs        float64
	retransDelta int32
	hops         int32
	pathMTU      int32
	prevPathMTU  int32
	nextHopMTU   int32
}

// RingBuffer stores bounded pointer-free recent probe outcomes for one
// trigger-bearing instance. Allocated ONLY for instances that bind >= 1 trigger.
type RingBuffer struct {
	mu              sync.RWMutex
	buf             []sample
	head            int
	count           int
	startNs         int64
	consecLosses    int
	consecConnFails int
	consecUnreached int
	lastOutcome     probes.Outcome
}

// RingCapacityFor computes a dynamic bounded ring buffer capacity matching
// ceil((maxWindow / interval) * 1.25), clamped to [64, maxSamples].
func RingCapacityFor(maxWindow, interval time.Duration, maxSamples ...int) int {
	if maxWindow <= 0 {
		maxWindow = 5 * time.Minute
	}
	if interval <= 0 {
		interval = time.Second
	}
	capLimit := defaultMaxWindowSamples
	if len(maxSamples) > 0 && maxSamples[0] > 0 {
		capLimit = maxSamples[0]
	}
	n := int((float64(maxWindow)/float64(interval))*1.25) + 1
	if n < 64 {
		n = 64
	}
	if n > capLimit {
		n = capLimit
	}
	return n
}

// NewRingBuffer allocates a fixed-capacity pointer-free ring buffer.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &RingBuffer{buf: make([]sample, capacity)}
}

// Record appends one probe outcome to the pointer-free ring buffer.
func (r *RingBuffer) Record(o probes.Outcome, now time.Time) {
	nowNs := now.UnixNano()
	var fl uint16
	if !o.Success {
		fl |= flagLost
	}
	if o.HopLimitChanged {
		fl |= flagHopLimitChanged
	}
	if o.DSCPMismatch {
		fl |= flagDSCPMismatch
	}
	if o.Reordered {
		fl |= flagReordered
	}
	if o.OWDRebased {
		fl |= flagOWDRebased
	}
	if o.ConnectFailed {
		fl |= flagConnectFailed
	}
	if o.Reached {
		fl |= flagReached
	}
	if o.PathChanged {
		fl |= flagPathChanged
	}
	if o.MTUChanged {
		fl |= flagMTUChanged
	}
	if o.HadPTB {
		fl |= flagHadPTB
	}
	if o.HadTimeout {
		fl |= flagHadTimeout
	}

	s := sample{
		tsNs:         nowNs,
		flags:        fl,
		rttMs:        o.RTT.Seconds() * 1000.0,
		owdUpMs:      o.RawOWDForward.Seconds() * 1000.0,
		owdDownMs:    o.RawOWDReverse.Seconds() * 1000.0,
		queueUpMs:    o.OWDForward.Seconds() * 1000.0,
		queueDownMs:  o.OWDReverse.Seconds() * 1000.0,
		ipdvUpMs:     o.IPDVForward.Seconds() * 1000.0,
		ipdvDownMs:   o.IPDVReverse.Seconds() * 1000.0,
		burstRatio:   o.BurstDeliveryRatio,
		burstCompMs:  o.BurstCompletion.Seconds() * 1000.0,
		burstIntraMs: o.BurstMaxIntraDelay.Seconds() * 1000.0,
		connectMs:    o.ConnectTime.Seconds() * 1000.0,
		tlsMs:        o.TLSTime.Seconds() * 1000.0,
		retransDelta: int32(o.Retransmits),
		hops:         int32(o.HopCount),
		pathMTU:      int32(o.PathMTU),
		prevPathMTU:  int32(o.PrevPathMTU),
		nextHopMTU:   int32(o.NextHopMTU),
	}

	r.mu.Lock()
	if r.startNs == 0 {
		r.startNs = nowNs
	}
	r.buf[r.head] = s
	r.head = (r.head + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
	if o.Success {
		r.consecLosses = 0
	} else {
		r.consecLosses++
	}
	if o.ConnectFailed {
		r.consecConnFails++
	} else {
		r.consecConnFails = 0
	}
	if o.Reached {
		r.consecUnreached = 0
	} else {
		r.consecUnreached++
	}
	r.lastOutcome = o
	r.mu.Unlock()
}

var floatSlicePool = sync.Pool{
	New: func() any {
		s := make([]float64, 0, 256)
		return &s
	},
}

func fieldValue(s sample, field string) (float64, bool) {
	switch field {
	case "rtt_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.rttMs, true
	case "owd_upstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.owdUpMs, true
	case "owd_downstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.owdDownMs, true
	case "queueing_upstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.queueUpMs, true
	case "queueing_downstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.queueDownMs, true
	case "ipdv_upstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.ipdvUpMs, true
	case "ipdv_downstream_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.ipdvDownMs, true
	case "burst_delivery_ratio":
		return s.burstRatio, true
	case "burst_completion_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.burstCompMs, true
	case "burst_max_intra_delay_ms":
		if s.flags&flagLost != 0 {
			return 0, false
		}
		return s.burstIntraMs, true
	case "connect_ms":
		if s.flags&flagConnectFailed != 0 {
			return 0, false
		}
		return s.connectMs, true
	case "tls_handshake_ms":
		if s.flags&flagConnectFailed != 0 {
			return 0, false
		}
		return s.tlsMs, true
	case "retransmits_delta":
		return float64(s.retransDelta), true
	case "hops":
		return float64(s.hops), true
	case "path_mtu":
		return float64(s.pathMTU), true
	case "next_hop_mtu":
		return float64(s.nextHopMTU), true
	default:
		return 0, false
	}
}

func boolFieldValue(s sample, field string) bool {
	switch field {
	case "lost":
		return s.flags&flagLost != 0
	case "hop_limit_changed":
		return s.flags&flagHopLimitChanged != 0
	case "dscp_mismatch":
		return s.flags&flagDSCPMismatch != 0
	case "reordered":
		return s.flags&flagReordered != 0
	case "owd_rebased":
		return s.flags&flagOWDRebased != 0
	case "connect_failed":
		return s.flags&flagConnectFailed != 0
	case "reached":
		return s.flags&flagReached != 0
	case "path_changed":
		return s.flags&flagPathChanged != 0
	case "mtu_changed":
		return s.flags&flagMTUChanged != 0
	case "had_ptb":
		return s.flags&flagHadPTB != 0
	case "had_timeout":
		return s.flags&flagHadTimeout != 0
	default:
		return false
	}
}

// quickselect finds the k-th smallest element in a in average O(N) time in-place.
func quickselect(a []float64, k int) float64 {
	lo, hi := 0, len(a)-1
	for lo < hi {
		pivot := a[(lo+hi)/2]
		i, j := lo, hi
		for i <= j {
			for a[i] < pivot {
				i++
			}
			for a[j] > pivot {
				j--
			}
			if i <= j {
				a[i], a[j] = a[j], a[i]
				i++
				j--
			}
		}
		if k <= j {
			hi = j
		} else if k >= i {
			lo = i
		} else {
			return a[k]
		}
	}
	return a[k]
}

// Env builds the closed config.TriggerEnv evaluated at timestamp now.
func (r *RingBuffer) Env(now time.Time) config.TriggerEnv {
	nowNs := now.UnixNano()

	r.mu.RLock()
	o := r.lastOutcome
	startNs := r.startNs
	winSamples := r.count
	consecLoss := r.consecLosses
	consecConn := r.consecConnFails
	consecUnr := r.consecUnreached
	r.mu.RUnlock()

	var instAge float64
	if startNs > 0 && nowNs > startNs {
		instAge = float64(nowNs-startNs) / 1e9
	}

	visitWindow := func(winStr string, fn func(s sample)) {
		d, err := time.ParseDuration(winStr)
		if err != nil || d <= 0 {
			return
		}
		cutoffNs := nowNs - d.Nanoseconds()
		r.mu.RLock()
		defer r.mu.RUnlock()
		n := len(r.buf)
		for i := 0; i < r.count; i++ {
			idx := (r.head - 1 - i + n) % n
			s := r.buf[idx]
			if s.tsNs < cutoffNs {
				break
			}
			fn(s)
		}
	}

	return config.TriggerEnv{
		Probe:                      o.ProbeName,
		Dst:                        o.TargetName,
		Family:                     o.Family,
		InstanceAgeS:               instAge,
		WindowSamples:              winSamples,
		Lost:                       !o.Success,
		RTTMs:                      o.RTT.Seconds() * 1000.0,
		ConsecutiveLosses:          consecLoss,
		HopLimitChanged:            o.HopLimitChanged,
		DSCPMismatch:               o.DSCPMismatch,
		ICMPError:                  o.ICMPError,
		OWDUpstreamMs:              o.RawOWDForward.Seconds() * 1000.0,
		OWDDownstreamMs:            o.RawOWDReverse.Seconds() * 1000.0,
		QueueingUpstreamMs:         o.OWDForward.Seconds() * 1000.0,
		QueueingDownstreamMs:       o.OWDReverse.Seconds() * 1000.0,
		IPDVUpstreamMs:             o.IPDVForward.Seconds() * 1000.0,
		IPDVDownstreamMs:           o.IPDVReverse.Seconds() * 1000.0,
		Reordered:                  o.Reordered,
		OWDRebased:                 o.OWDRebased,
		BurstDeliveryRatio:         o.BurstDeliveryRatio,
		BurstCompletionMs:          o.BurstCompletion.Seconds() * 1000.0,
		BurstMaxIntraDelayMs:       o.BurstMaxIntraDelay.Seconds() * 1000.0,
		ConnectFailed:              o.ConnectFailed,
		ConnectFailureReason:       o.ConnectFailureReason,
		ConnectMs:                  o.ConnectTime.Seconds() * 1000.0,
		TLSHandshakeMs:             o.TLSTime.Seconds() * 1000.0,
		RetransmitsDelta:           int(o.Retransmits),
		ClosedReason:               o.ClosedReason,
		ConsecutiveConnectFailures: consecConn,
		Reached:                    o.Reached,
		PathChanged:                o.PathChanged,
		Hops:                       o.HopCount,
		ConsecutiveUnreached:       consecUnr,
		PathMTU:                    o.PathMTU,
		PrevPathMTU:                o.PrevPathMTU,
		NextHopMTU:                 o.NextHopMTU,
		MTUChanged:                 o.MTUChanged,
		HadPTB:                     o.HadPTB,
		HadTimeout:                 o.HadTimeout,

		Count: func(w string) int {
			c := 0
			visitWindow(w, func(_ sample) { c++ })
			return c
		},
		LossRatio: func(w string) float64 {
			total, lost := 0, 0
			visitWindow(w, func(s sample) {
				total++
				if s.flags&flagLost != 0 {
					lost++
				}
			})
			if total == 0 {
				return 0
			}
			return float64(lost) / float64(total)
		},
		LossCount: func(w string) int {
			lost := 0
			visitWindow(w, func(s sample) {
				if s.flags&flagLost != 0 {
					lost++
				}
			})
			return lost
		},
		Mean: func(field, w string) float64 {
			var sum float64
			n := 0
			visitWindow(w, func(s sample) {
				if v, ok := fieldValue(s, field); ok {
					sum += v
					n++
				}
			})
			if n == 0 {
				return 0
			}
			return sum / float64(n)
		},
		Min: func(field, w string) float64 {
			var minV float64
			found := false
			visitWindow(w, func(s sample) {
				if v, ok := fieldValue(s, field); ok && (!found || v < minV) {
					minV = v
					found = true
				}
			})
			return minV
		},
		Max: func(field, w string) float64 {
			var maxV float64
			found := false
			visitWindow(w, func(s sample) {
				if v, ok := fieldValue(s, field); ok && (!found || v > maxV) {
					maxV = v
					found = true
				}
			})
			return maxV
		},
		Quantile: func(field string, q float64, w string) float64 {
			sp := floatSlicePool.Get().(*[]float64)
			vals := (*sp)[:0]
			visitWindow(w, func(s sample) {
				if v, ok := fieldValue(s, field); ok {
					vals = append(vals, v)
				}
			})
			var res float64
			if len(vals) > 0 {
				idx := int(math.Ceil(q*float64(len(vals)))) - 1
				if idx < 0 {
					idx = 0
				}
				if idx >= len(vals) {
					idx = len(vals) - 1
				}
				res = quickselect(vals, idx)
			}
			*sp = vals[:0]
			floatSlicePool.Put(sp)
			return res
		},
		RateExceeding: func(field string, threshold float64, w string) float64 {
			total, exceed := 0, 0
			visitWindow(w, func(s sample) {
				if v, ok := fieldValue(s, field); ok {
					total++
					if v > threshold {
						exceed++
					}
				}
			})
			if total == 0 {
				return 0
			}
			return float64(exceed) / float64(total)
		},
		CountTrue: func(boolField, w string) int {
			c := 0
			visitWindow(w, func(s sample) {
				if boolFieldValue(s, boolField) {
					c++
				}
			})
			return c
		},
	}
}

// FireFunc executes a triggered target probe against pinnedDst (or resolved target).
type FireFunc func(ctx context.Context, tr *v1.TriggerSpec, pinnedDst netip.Addr, depth int)

type triggerLedgerEntry struct {
	LastFiredUnixNs int64   `json:"last_fired_unix_ns"`
	FireTimesUnixNs []int64 `json:"fire_times_unix_ns"`
}

// LedgerStore persists per-trigger cooldown and rolling 1-hour fire budgets across
// bundle reloads and daemon restarts (${StateDirectory}/trigger_ledger).
type LedgerStore struct {
	mu      sync.Mutex
	entries map[string]*triggerLedgerEntry
	path    string
}

// NewLedgerStore constructs a LedgerStore optionally backed by stateDir/trigger_ledger.
func NewLedgerStore(stateDir string) *LedgerStore {
	ls := &LedgerStore{
		entries: make(map[string]*triggerLedgerEntry),
	}
	if stateDir != "" {
		ls.path = filepath.Join(stateDir, triggerLedgerFile)
		ls.load()
	}
	return ls
}

func (ls *LedgerStore) load() {
	if ls.path == "" {
		return
	}
	raw, _, err := platform.ReadRegularFileLimited(ls.path, 4*1024*1024, true)
	if err != nil {
		return
	}
	var disk map[string]*triggerLedgerEntry
	if err := json.Unmarshal(raw, &disk); err == nil && disk != nil {
		ls.entries = disk
	}
}

// Save atomically persists the trigger ledger to disk (mode 0600).
func (ls *LedgerStore) Save() error {
	if ls == nil || ls.path == "" {
		return nil
	}
	ls.mu.Lock()
	b, err := json.Marshal(ls.entries)
	ls.mu.Unlock()
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(ls.path, b, 0o600)
}

func (ls *LedgerStore) getOrCreateLocked(key string) *triggerLedgerEntry {
	e, ok := ls.entries[key]
	if !ok {
		e = &triggerLedgerEntry{}
		ls.entries[key] = e
	}
	return e
}

// CompiledRule pairs a TriggerSpec with its validated expr program.
type CompiledRule struct {
	Spec     *v1.TriggerSpec
	Compiled *config.CompiledTrigger
}

type inflightKey struct {
	triggerID   string
	targetProbe string
	dst         netip.Addr
}

// Dispatcher evaluates compiled triggers on probe outcomes with persisted
// ledgers, single-flight deduplication, maxConcurrentFires cap, eval deadline,
// and 10-minute fireCtx cap.
type Dispatcher struct {
	maxChainDepth      int
	maxWindow          time.Duration
	maxConcurrentFires int
	fireBudget         int
	evalDeadline       time.Duration
	ledger             *LedgerStore
	emitter            *events.Emitter
	fireFn             FireFunc
	OnBudgetExhausted  func(triggerID string)
	OnEvalTimeout      func(triggerID string)
	Now                func() time.Time

	fireSem    chan struct{}
	inflightMu sync.Mutex
	inflight   map[inflightKey]bool

	TotalFired atomic.Uint64
}

// DispatcherOptions tunes optional bounds on Dispatcher.
type DispatcherOptions struct {
	MaxConcurrentFires int
	FireBudget         int
	EvalDeadline       time.Duration
	Ledger             *LedgerStore
}

// NewDispatcher creates a trigger Dispatcher.
func NewDispatcher(maxChainDepth int, maxWindow time.Duration, emitter *events.Emitter, fireFn FireFunc, opts ...DispatcherOptions) *Dispatcher {
	if maxChainDepth <= 0 {
		maxChainDepth = 4
	}
	if maxWindow <= 0 {
		maxWindow = 5 * time.Minute
	}
	maxConc := defaultMaxConcurrentFires
	budget := defaultMaxPerHour
	evalDL := defaultEvalDeadline
	var ledger *LedgerStore
	if len(opts) > 0 {
		if opts[0].MaxConcurrentFires > 0 {
			maxConc = opts[0].MaxConcurrentFires
		}
		if opts[0].FireBudget > 0 {
			budget = opts[0].FireBudget
		}
		if opts[0].EvalDeadline > 0 {
			evalDL = opts[0].EvalDeadline
		}
		ledger = opts[0].Ledger
	}
	if ledger == nil {
		ledger = NewLedgerStore("")
	}
	return &Dispatcher{
		maxChainDepth:      maxChainDepth,
		maxWindow:          maxWindow,
		maxConcurrentFires: maxConc,
		fireBudget:         budget,
		evalDeadline:       evalDL,
		ledger:             ledger,
		emitter:            emitter,
		fireFn:             fireFn,
		Now:                time.Now,
		fireSem:            make(chan struct{}, maxConc),
		inflight:           make(map[inflightKey]bool),
	}
}

// SaveLedger persists cooldown and hourly fire budgets to disk.
func (d *Dispatcher) SaveLedger() error {
	if d == nil || d.ledger == nil {
		return nil
	}
	return d.ledger.Save()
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
//  1. Record outcome into pointer-free ring buffer & evaluate condition AST
//  2. Enforce chain depth guard & single-flight deduplication
//  3. Enforce persisted per-trigger cooldown and rolling 1-hour fire budget
//  4. Pin $dst_addr when pin_dst_addr is enabled
//  5. Emit TriggerFire event (with chain_id) and invoke fireFn bounded to 10m
func (d *Dispatcher) Evaluate(ctx context.Context, ring *RingBuffer, rules []*CompiledRule, outcome probes.Outcome, depth int) int {
	if ring == nil || len(rules) == 0 {
		return 0
	}
	now := d.Now()
	nowNs := now.UnixNano()
	ring.Record(outcome, now)
	env := ring.Env(now)
	evalStart := time.Now()

	fired := 0
	for _, rule := range rules {
		if depth >= d.maxChainDepth {
			continue
		}
		if d.evalDeadline > 0 && time.Since(evalStart) > d.evalDeadline {
			if d.OnEvalTimeout != nil {
				d.OnEvalTimeout(rule.Spec.GetName())
			}
			break
		}

		cooldown := time.Duration(rule.Spec.GetCooldownMs()) * time.Millisecond
		ledgerKey := rule.Spec.GetName()
		d.ledger.mu.Lock()
		ent := d.ledger.getOrCreateLocked(ledgerKey)
		inCooldown := ent.LastFiredUnixNs > 0 && (nowNs-ent.LastFiredUnixNs) < cooldown.Nanoseconds()
		d.ledger.mu.Unlock()
		if inCooldown {
			continue
		}

		res, err := expr.Run(rule.Compiled.Program, env)
		if err != nil {
			continue
		}
		matched, ok := res.(bool)
		if !ok || !matched {
			continue
		}

		// Pin $dst_addr if configured (default true).
		var pinned netip.Addr
		if rule.Spec.PinDstAddr == nil || rule.Spec.GetPinDstAddr() {
			pinned = outcome.DstAddr
		}

		// Single-flight dedup per (triggerID, targetProbe, dst).
		ik := inflightKey{triggerID: rule.Spec.GetName(), targetProbe: rule.Spec.GetTargetProbe(), dst: pinned}
		d.inflightMu.Lock()
		if d.inflight[ik] {
			d.inflightMu.Unlock()
			continue
		}
		d.inflightMu.Unlock()

		// Atomically check cooldown & rolling 1-hour fire budget.
		maxPerHr := int(rule.Spec.GetMaxPerHour())
		if maxPerHr <= 0 {
			maxPerHr = d.fireBudget
		}
		cutoffNs := now.Add(-time.Hour).UnixNano()

		d.ledger.mu.Lock()
		ent = d.ledger.getOrCreateLocked(ledgerKey)
		if ent.LastFiredUnixNs > 0 && (nowNs-ent.LastFiredUnixNs) < cooldown.Nanoseconds() {
			d.ledger.mu.Unlock()
			continue
		}
		keep := ent.FireTimesUnixNs[:0]
		for _, ts := range ent.FireTimesUnixNs {
			if ts > cutoffNs {
				keep = append(keep, ts)
			}
		}
		ent.FireTimesUnixNs = keep
		if len(ent.FireTimesUnixNs) >= maxPerHr {
			d.ledger.mu.Unlock()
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

		// Reserve concurrency slot before committing fire ledger entry.
		select {
		case d.fireSem <- struct{}{}:
		default:
			d.ledger.mu.Unlock()
			continue
		}

		ent.LastFiredUnixNs = nowNs
		ent.FireTimesUnixNs = append(ent.FireTimesUnixNs, nowNs)
		d.ledger.mu.Unlock()

		d.inflightMu.Lock()
		d.inflight[ik] = true
		d.inflightMu.Unlock()

		chainID := uuid.NewString()
		d.TotalFired.Add(1)
		fired++
		if d.emitter != nil {
			count := rule.Spec.GetCount()
			if count == 0 {
				count = 1
			}
			d.emitter.Emit(ctx, events.TriggerFire, map[string]any{
				"chain_id":                   chainID,
				"chain_depth":                depth + 1,
				"trigger_id":                 rule.Spec.GetName(),
				"originating_probe":          rule.Spec.GetSourceProbe(),
				"originating_probe_instance": probes.FormatInstanceKey(outcome.ProbeName, outcome.TargetName, outcome.Family),
				"target_probe":               rule.Spec.GetTargetProbe(),
				"dst":                        outcome.TargetName,
				"dst_addr":                   pinned.String(),
				"count":                      count,
				"cooldown_seconds":           cooldown.Seconds(),
			})
		}

		if d.fireFn != nil {
			specCopy := rule.Spec
			go func() {
				defer func() {
					<-d.fireSem
					d.inflightMu.Lock()
					delete(d.inflight, ik)
					d.inflightMu.Unlock()
				}()
				// Enforce 10-minute maximum execution cap on triggered probes (Decision 5).
				fireCtx, fireCancel := context.WithTimeout(ctx, maxFireRunDuration)
				defer fireCancel()
				d.fireFn(fireCtx, specCopy, pinned, depth+1)
			}()
		} else {
			<-d.fireSem
			d.inflightMu.Lock()
			delete(d.inflight, ik)
			d.inflightMu.Unlock()
		}
	}
	return fired
}
