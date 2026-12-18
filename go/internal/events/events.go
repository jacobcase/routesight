// Package events implements the closed, rate-limited event emitter
// (docs/security-spec.md §Event-emission bounds, docs/design.md §Event log).
// It MUST NOT import internal/audit, internal/icmperr, or internal/triggers.
package events

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Type is a registered event_type from the closed v1 Event registry.
type Type string

const (
	TriggerFire                  Type = "trigger_fire"
	TriggerBudgetExhausted       Type = "trigger_budget_exhausted"
	TriggerDstSwing              Type = "trigger_dst_swing"
	ProbePathHop                 Type = "probe:path_hop"
	ProbePathTrace               Type = "probe:path_trace"
	ProbeOWDRebase               Type = "probe:owd_rebase"
	ProbePMTUDSweep              Type = "probe:pmtud_sweep"
	DNSUnresolved                Type = "dns:unresolved"
	EgressDenied                 Type = "egress:denied"
	ListenerAuthFail             Type = "listener:auth_fail"
	ListenerReplayDrop           Type = "listener:replay_drop"
	ListenerReplayStatePerSrcCap Type = "listener:replay_state_per_source_cap"
	ListenerReservedNonzero      Type = "listener:reserved_nonzero"
	ListenerLoadError            Type = "listener:load_error"
	ICMPErrError                 Type = "icmperr:error"
	ICMPErrAnomaly               Type = "icmperr:anomaly"
	SenderStateReset             Type = "sender_state_reset"
	PSKKeysetWindowLapse         Type = "psk_keyset_window_lapse"
	AgentAllowlistDenied         Type = "agent_allowlist_denied"
	CPGRPCConnRateLimited        Type = "cp:grpc_conn_rate_limited"
	CPClusterConnRefused         Type = "cp:cluster_conn_refused"
	EventSuppressionSummary      Type = "event_suppression_summary"
)

// Policy defines the rate-limit bucket key and default rate/burst for one event type.
type Policy struct {
	BucketKey string // one of "", "listener", "probe", "probe_instance", "trigger_id", "path"
	Rate      rate.Limit
	Burst     int
}

// Registry is the closed v1 event registry matching design.md §Event log.
var Registry = map[Type]Policy{
	TriggerFire:                  {BucketKey: "trigger_id", Rate: 2, Burst: 8},
	TriggerBudgetExhausted:       {BucketKey: "probe", Rate: rate.Every(time.Minute), Burst: 4},
	TriggerDstSwing:              {BucketKey: "probe_instance", Rate: 1, Burst: 4},
	ProbePathHop:                 {BucketKey: "probe_instance", Rate: 10, Burst: 64},
	ProbePathTrace:               {BucketKey: "probe_instance", Rate: 2, Burst: 8},
	ProbeOWDRebase:               {BucketKey: "probe_instance", Rate: rate.Every(time.Minute), Burst: 4},
	ProbePMTUDSweep:              {BucketKey: "probe_instance", Rate: 1, Burst: 4},
	DNSUnresolved:                {BucketKey: "probe_instance", Rate: rate.Every(time.Minute), Burst: 4},
	EgressDenied:                 {BucketKey: "probe_instance", Rate: 1, Burst: 8},
	ListenerAuthFail:             {BucketKey: "listener", Rate: 2, Burst: 8},
	ListenerReplayDrop:           {BucketKey: "listener", Rate: 2, Burst: 8},
	ListenerReplayStatePerSrcCap: {BucketKey: "listener", Rate: 1, Burst: 4},
	ListenerReservedNonzero:      {BucketKey: "listener", Rate: 1, Burst: 4},
	ListenerLoadError:            {BucketKey: "listener", Rate: 1, Burst: 4},
	ICMPErrError:                 {BucketKey: "probe_instance", Rate: 2, Burst: 8},
	ICMPErrAnomaly:               {BucketKey: "path", Rate: 1, Burst: 4},
	SenderStateReset:             {BucketKey: "", Rate: rate.Every(time.Minute), Burst: 2},
	PSKKeysetWindowLapse:         {BucketKey: "", Rate: rate.Every(time.Minute), Burst: 2},
	AgentAllowlistDenied:         {BucketKey: "", Rate: 2, Burst: 8},
	CPGRPCConnRateLimited:        {BucketKey: "", Rate: 1, Burst: 4},
	CPClusterConnRefused:         {BucketKey: "", Rate: 2, Burst: 8},
	EventSuppressionSummary:      {BucketKey: "", Rate: rate.Every(time.Minute), Burst: 8},
}

const (
	MaxBuckets      = 65536
	ChannelCapacity = 4096
)

type bucketKey struct {
	typ Type
	key string
}

type bucketState struct {
	lim        *rate.Limiter
	lastUsed   time.Time
	suppressed uint64
}

// Hooks connects event suppression/drop counts to metrics without creating import cycles.
type Hooks struct {
	OnSuppressed  func(Type)
	OnEmitDropped func(Type)
}

// Emitter is the single non-blocking rate-limited event sink.
type Emitter struct {
	roleKey string // "agent" or "node"
	name    string
	hooks   Hooks
	ch      chan []byte
	out     io.Writer
	done    chan struct{}
	close   sync.Once

	closeMu sync.RWMutex
	closed  bool

	mu      sync.Mutex
	buckets map[bucketKey]*bucketState
	globals map[Type]*bucketState
}

// NewEmitter constructs an Emitter writing JSON-lines to out.
func NewEmitter(roleKey, name string, out io.Writer, hooks Hooks) *Emitter {
	if roleKey == "" {
		roleKey = "agent"
	}
	e := &Emitter{
		roleKey: roleKey,
		name:    name,
		hooks:   hooks,
		ch:      make(chan []byte, ChannelCapacity),
		out:     out,
		done:    make(chan struct{}),
		buckets: make(map[bucketKey]*bucketState),
		globals: make(map[Type]*bucketState),
	}
	go e.drainLoop()
	return e
}

// SetIdentity updates the daemon identity label (e.g., when an agent learns its mesh_name).
func (e *Emitter) SetIdentity(name string) {
	e.mu.Lock()
	e.name = name
	e.mu.Unlock()
}

// Emit rate-limits and enqueues an event without blocking the caller.
func (e *Emitter) Emit(_ context.Context, t Type, attrs map[string]any) {
	pol, ok := Registry[t]
	if !ok {
		panic(fmt.Sprintf("events.Emit called with unregistered type %q", t))
	}
	keyVal := ""
	if pol.BucketKey != "" && attrs != nil {
		if v, ok := attrs[pol.BucketKey]; ok && v != nil {
			keyVal = fmt.Sprint(v)
		}
	}

	now := time.Now()
	e.mu.Lock()
	var bs *bucketState
	if keyVal == "" {
		bs = e.globals[t]
		if bs == nil {
			bs = &bucketState{lim: rate.NewLimiter(pol.Rate, pol.Burst)}
			e.globals[t] = bs
		}
	} else {
		bk := bucketKey{typ: t, key: keyVal}
		bs = e.buckets[bk]
		if bs == nil {
			if len(e.buckets) < MaxBuckets {
				bs = &bucketState{lim: rate.NewLimiter(pol.Rate, pol.Burst)}
				e.buckets[bk] = bs
			} else {
				bs = e.globals[t]
				if bs == nil {
					bs = &bucketState{lim: rate.NewLimiter(pol.Rate, pol.Burst)}
					e.globals[t] = bs
				}
			}
		}
	}
	bs.lastUsed = now
	allowed := bs.lim.AllowN(now, 1)
	if !allowed {
		bs.suppressed++
	}
	name := e.name
	e.mu.Unlock()

	if !allowed {
		if e.hooks.OnSuppressed != nil {
			e.hooks.OnSuppressed(t)
		}
		return
	}

	line := e.marshalLine(now, t, name, attrs)
	e.closeMu.RLock()
	if e.closed {
		e.closeMu.RUnlock()
		return
	}
	select {
	case e.ch <- line:
	default:
		if e.hooks.OnEmitDropped != nil {
			e.hooks.OnEmitDropped(t)
		}
	}
	e.closeMu.RUnlock()
}

func (e *Emitter) marshalLine(now time.Time, t Type, name string, attrs map[string]any) []byte {
	rec := make(map[string]any, len(attrs)+6)
	for k, v := range attrs {
		rec[k] = v
	}
	rec["time"] = now.UTC().Format(time.RFC3339Nano)
	rec["level"] = "INFO"
	rec["msg"] = string(t)
	rec["service"] = "events"
	rec["event_type"] = string(t)
	if name != "" {
		rec[e.roleKey] = name
	}
	b, err := json.Marshal(rec)
	if err != nil {
		fallback := map[string]any{
			"time":          now.UTC().Format(time.RFC3339Nano),
			"level":         "ERROR",
			"msg":           string(t),
			"service":       "events",
			"event_type":    string(t),
			"marshal_error": err.Error(),
		}
		if name != "" {
			fallback[e.roleKey] = name
		}
		b, _ = json.Marshal(fallback)
	}
	return append(b, '\n')
}

func (e *Emitter) drainLoop() {
	defer close(e.done)
	summaryTick := time.NewTicker(time.Minute)
	janitor := time.NewTicker(5 * time.Minute)
	defer summaryTick.Stop()
	defer janitor.Stop()
	for {
		select {
		case line, ok := <-e.ch:
			if !ok {
				return
			}
			if e.out != nil {
				_, _ = e.out.Write(line)
			}
		case <-summaryTick.C:
			// Emit flood-time suppression summaries every 60s while buckets are active.
			e.flushSuppressionSummaries(time.Now(), 60)
		case <-janitor.C:
			e.collectIdle(time.Now())
		}
	}
}

func (e *Emitter) flushSuppressionSummaries(now time.Time, windowSec int) {
	type summary struct {
		typ   Type
		key   string
		count uint64
	}
	var summaries []summary
	e.mu.Lock()
	name := e.name
	for bk, bs := range e.buckets {
		if bs.suppressed > 0 {
			summaries = append(summaries, summary{typ: bk.typ, key: bk.key, count: bs.suppressed})
			bs.suppressed = 0
		}
	}
	for typ, bs := range e.globals {
		if bs.suppressed > 0 {
			summaries = append(summaries, summary{typ: typ, key: "", count: bs.suppressed})
			bs.suppressed = 0
		}
	}
	e.mu.Unlock()
	if e.out == nil {
		return
	}
	for _, s := range summaries {
		line := e.marshalLine(now, EventSuppressionSummary, name, map[string]any{
			"suppressed_event_type": string(s.typ),
			"bucket_key":            s.key,
			"suppressed_count":      s.count,
			"window_seconds":        windowSec,
		})
		_, _ = e.out.Write(line)
	}
}

func (e *Emitter) collectIdle(now time.Time) {
	type summary struct {
		typ   Type
		key   string
		count uint64
	}
	var summaries []summary
	e.mu.Lock()
	name := e.name
	for bk, bs := range e.buckets {
		if now.Sub(bs.lastUsed) > 30*time.Minute {
			if bs.suppressed > 0 {
				summaries = append(summaries, summary{typ: bk.typ, key: bk.key, count: bs.suppressed})
			}
			delete(e.buckets, bk)
		}
	}
	for typ, bs := range e.globals {
		if now.Sub(bs.lastUsed) > 30*time.Minute {
			if bs.suppressed > 0 {
				summaries = append(summaries, summary{typ: typ, key: "", count: bs.suppressed})
				bs.suppressed = 0
			}
			delete(e.globals, typ)
		}
	}
	e.mu.Unlock()
	if e.out == nil {
		return
	}
	for _, s := range summaries {
		line := e.marshalLine(now, EventSuppressionSummary, name, map[string]any{
			"suppressed_event_type": string(s.typ),
			"bucket_key":            s.key,
			"suppressed_count":      s.count,
			"window_seconds":        1800,
		})
		_, _ = e.out.Write(line)
	}
}

// Close flushes queued events and stops the drain goroutine.
func (e *Emitter) Close() {
	e.close.Do(func() {
		e.closeMu.Lock()
		e.closed = true
		close(e.ch)
		e.closeMu.Unlock()
		<-e.done
	})
}
