package cp

import (
	"container/list"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	preTLSLRUCap            = 65536
	preTLSHandshakeCap      = 1024
	preTLSRatePerSec        = 20.0
	preTLSBurst             = 40.0
	inventoryApplyRate      = 1.0
	inventoryApplyBurst     = 10.0
	diffRatePerSec          = 2.0
	diffBurst               = 5.0
	diffMaxConcurrent       = 4
	diffDeadline            = 15 * time.Second
	applyQueueTimeout       = 60 * time.Second
	principalLimiterMaxKeys = 4096
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) allow(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst - 1
		b.last = now
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

type cidrLRUEntry struct {
	key    netip.Prefix
	bucket tokenBucket
}

// boundedCIDRRateLimiter enforces a 65,536-entry LRU token-bucket per /24 (IPv4)
// or /48 (IPv6) source prefix before TLS handshakes are accepted.
type boundedCIDRRateLimiter struct {
	mu    sync.Mutex
	cap   int
	rate  float64
	burst float64
	order *list.List
	items map[netip.Prefix]*list.Element
}

func newBoundedCIDRRateLimiter(capacity int, rate, burst float64) *boundedCIDRRateLimiter {
	return &boundedCIDRRateLimiter{
		cap:   capacity,
		rate:  rate,
		burst: burst,
		order: list.New(),
		items: make(map[netip.Prefix]*list.Element, 256),
	}
}

func sourceCIDRKey(addr net.Addr) (netip.Prefix, bool) {
	if addr == nil {
		return netip.Prefix{}, false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		p, _ := ip.Prefix(24)
		return p, true
	}
	p, _ := ip.Prefix(48)
	return p, true
}

func (l *boundedCIDRRateLimiter) Allow(addr net.Addr) bool {
	key, ok := sourceCIDRKey(addr)
	if !ok {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if elem, exists := l.items[key]; exists {
		l.order.MoveToFront(elem)
		ent := elem.Value.(*cidrLRUEntry)
		return ent.bucket.allow(now, l.rate, l.burst)
	}
	if l.order.Len() >= l.cap {
		if back := l.order.Back(); back != nil {
			ent := back.Value.(*cidrLRUEntry)
			delete(l.items, ent.key)
			l.order.Remove(back)
		}
	}
	ent := &cidrLRUEntry{key: key}
	allowed := ent.bucket.allow(now, l.rate, l.burst)
	elem := l.order.PushFront(ent)
	l.items[key] = elem
	return allowed
}

// rateLimitedListener wraps a TCP net.Listener with a 65,536-entry CIDR rate
// limiter and a 1,024-entry concurrent handshake/connection gate.
type rateLimitedListener struct {
	net.Listener
	cidrLimiter *boundedCIDRRateLimiter
	sem         chan struct{}
	onDrop      func(reason string)
}

func newRateLimitedListener(inner net.Listener, onDrop func(reason string)) net.Listener {
	return &rateLimitedListener{
		Listener:    inner,
		cidrLimiter: newBoundedCIDRRateLimiter(preTLSLRUCap, preTLSRatePerSec, preTLSBurst),
		sem:         make(chan struct{}, preTLSHandshakeCap),
		onDrop:      onDrop,
	}
}

type trackedConn struct {
	net.Conn
	releaseOnce sync.Once
	release     func()
}

func (c *trackedConn) Close() error {
	c.releaseOnce.Do(c.release)
	return c.Conn.Close()
}

func (l *rateLimitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.cidrLimiter.Allow(conn.RemoteAddr()) {
			_ = conn.Close()
			if l.onDrop != nil {
				l.onDrop("cidr_rate_limit")
			}
			continue
		}
		select {
		case l.sem <- struct{}{}:
			return &trackedConn{
				Conn:    conn,
				release: func() { <-l.sem },
			}, nil
		default:
			_ = conn.Close()
			if l.onDrop != nil {
				l.onDrop("handshake_cap")
			}
			continue
		}
	}
}

type principalBucket struct {
	key      string
	bucket   tokenBucket
	inFlight int
}

// principalRateLimiter bounds per-principal RPC rates and optional concurrency.
type principalRateLimiter struct {
	mu          sync.Mutex
	rate        float64
	burst       float64
	maxInFlight int // 0 means unlimited per principal
	order       *list.List
	items       map[string]*list.Element
}

func newPrincipalRateLimiter(rate, burst float64, maxInFlight int) *principalRateLimiter {
	return &principalRateLimiter{
		rate:        rate,
		burst:       burst,
		maxInFlight: maxInFlight,
		order:       list.New(),
		items:       make(map[string]*list.Element, 64),
	}
}

func (l *principalRateLimiter) Acquire(principal string) (release func(), ok bool, reason string) {
	if principal == "" {
		principal = "_anon"
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	var ent *principalBucket
	if elem, exists := l.items[principal]; exists {
		l.order.MoveToFront(elem)
		ent = elem.Value.(*principalBucket)
	} else {
		if l.order.Len() >= principalLimiterMaxKeys {
			if back := l.order.Back(); back != nil {
				old := back.Value.(*principalBucket)
				if old.inFlight == 0 {
					delete(l.items, old.key)
					l.order.Remove(back)
				}
			}
		}
		ent = &principalBucket{key: principal}
		elem := l.order.PushFront(ent)
		l.items[principal] = elem
	}

	if l.maxInFlight > 0 && ent.inFlight >= l.maxInFlight {
		return nil, false, "in_flight_limit"
	}
	if !ent.bucket.allow(now, l.rate, l.burst) {
		return nil, false, "rate_limited"
	}
	ent.inFlight++
	return func() {
		l.mu.Lock()
		ent.inFlight--
		l.mu.Unlock()
	}, true, ""
}

// applyQueue serializes CP mesh/inventory apply operations with priority for
// admin/host_admin callers over inventory callers, tracking oldest in-flight age.
type applyQueue struct {
	mu          sync.Mutex
	timeout     time.Duration
	busy        bool
	activeStart time.Time
	adminWait   []*applyWaiter
	invWait     []*applyWaiter
}

type applyWaiter struct {
	enqueued time.Time
	ch       chan struct{}
	canceled bool
}

func newApplyQueue() *applyQueue {
	return &applyQueue{timeout: applyQueueTimeout}
}

// Acquire waits for the apply turn with priority (admin before inventory) up to
// applyQueueTimeout or ctx cancellation.
func (q *applyQueue) Acquire(ctx context.Context, isAdmin bool) (func(), error) {
	timeout := q.timeout
	if timeout <= 0 {
		timeout = applyQueueTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	q.mu.Lock()
	if !q.busy {
		q.busy = true
		q.activeStart = time.Now()
		q.mu.Unlock()
		return q.release, nil
	}
	w := &applyWaiter{
		enqueued: time.Now(),
		ch:       make(chan struct{}),
	}
	if isAdmin {
		q.adminWait = append(q.adminWait, w)
	} else {
		q.invWait = append(q.invWait, w)
	}
	q.mu.Unlock()

	select {
	case <-w.ch:
		return q.release, nil
	case <-waitCtx.Done():
		q.mu.Lock()
		select {
		case <-w.ch:
			// Granted concurrently right as timeout fired; release immediately.
			q.mu.Unlock()
			q.release()
			return nil, waitCtx.Err()
		default:
			w.canceled = true
			q.mu.Unlock()
			return nil, waitCtx.Err()
		}
	}
}

func (q *applyQueue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.adminWait) > 0 {
		w := q.adminWait[0]
		q.adminWait = q.adminWait[1:]
		if !w.canceled {
			q.activeStart = time.Now()
			close(w.ch)
			return
		}
	}
	for len(q.invWait) > 0 {
		w := q.invWait[0]
		q.invWait = q.invWait[1:]
		if !w.canceled {
			q.activeStart = time.Now()
			close(w.ch)
			return
		}
	}
	q.busy = false
	q.activeStart = time.Time{}
}

// OldestAgeSeconds returns the age of the oldest active or queued apply operation.
func (q *applyQueue) OldestAgeSeconds() float64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.busy {
		return 0
	}
	oldest := q.activeStart
	for _, w := range q.adminWait {
		if !w.canceled && w.enqueued.Before(oldest) {
			oldest = w.enqueued
		}
	}
	for _, w := range q.invWait {
		if !w.canceled && w.enqueued.Before(oldest) {
			oldest = w.enqueued
		}
	}
	if oldest.IsZero() {
		return 0
	}
	return time.Since(oldest).Seconds()
}
