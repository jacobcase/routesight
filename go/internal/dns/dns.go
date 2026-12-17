// Package dns implements the shared TTL-aware DNS cache used by agent probe
// targets and the CP agent_allowlist (docs/design.md §DNS resolution).
package dns

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/jacobcase/routesight/go/internal/platform"
)

const (
	MinPositiveTTL = 5 * time.Second
	MaxPositiveTTL = 1 * time.Hour
	MinNegativeTTL = 5 * time.Second
	MaxNegativeTTL = 5 * time.Minute
	DefaultNegTTL  = 30 * time.Second
	MaxConcurrency = 64
)

// CacheKey identifies a (qname, ipv6) cache entry so A and AAAA never poison each other.
type CacheKey struct {
	Name string
	IPv6 bool
}

// EntrySnapshot exposes a cached entry for diagnostics (`routesight agent status`, `inspect address-sets`).
type EntrySnapshot struct {
	Name      string
	IPv6      bool
	Addrs     []netip.Addr
	Negative  bool
	ExpiresAt time.Time
	LastError string
}

type cacheEntry struct {
	addrs     []netip.Addr
	negative  bool
	expiresAt time.Time
	refreshAt time.Time
	lastErr   string
	backoff   time.Duration
	nextRetry time.Time
}

// Cache is a TTL-aware, singleflight-deduplicated, concurrency-bounded DNS cache.
type Cache struct {
	resolver platform.DNSResolver
	opts     platform.DNSQueryOpts
	now      func() time.Time
	sem      chan struct{}
	sf       singleflight.Group

	mu      sync.RWMutex
	entries map[CacheKey]*cacheEntry
}

// NewCache creates a DNS cache backed by resolver.
func NewCache(resolver platform.DNSResolver, opts platform.DNSQueryOpts) *Cache {
	if resolver == nil {
		resolver = platform.NewDNSResolver()
	}
	return &Cache{
		resolver: resolver,
		opts:     opts,
		now:      time.Now,
		sem:      make(chan struct{}, MaxConcurrency),
		entries:  make(map[CacheKey]*cacheEntry),
	}
}

// Resolve returns cached permitted canonical-sorted IPs for (name, ipv6),
// refreshing proactively past 85% TTL and failing closed once expired.
func (c *Cache) Resolve(ctx context.Context, name string, ipv6 bool) ([]netip.Addr, error) {
	// Literal IP fast-path (reject zoned IPv6).
	if strings.ContainsRune(name, '%') {
		return nil, errZonedIPv6
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		addr = addr.Unmap().WithZone("")
		if (ipv6 && addr.Is6()) || (!ipv6 && addr.Is4()) {
			return []netip.Addr{addr}, nil
		}
		return nil, nil
	}

	key := CacheKey{Name: strings.ToLower(strings.TrimSuffix(name, ".")), IPv6: ipv6}
	now := c.now()

	c.mu.RLock()
	e, ok := c.entries[key]
	if ok {
		if now.Before(e.expiresAt) {
			addrs := append([]netip.Addr(nil), e.addrs...)
			neg := e.negative
			needRefresh := !neg && !now.Before(e.refreshAt) && !now.Before(e.nextRetry)
			c.mu.RUnlock()
			if needRefresh {
				go func() { //nolint:gosec // G118: intentional detached proactive refresh bounded by 5s timeout
					rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_, _ = c.refresh(rctx, key)
				}()
			}
			if neg {
				return nil, nil
			}
			return addrs, nil
		}
		// Expired: check backoff before hitting resolver again
		if now.Before(e.nextRetry) {
			c.mu.RUnlock()
			return nil, nil
		}
	}
	c.mu.RUnlock()

	return c.refresh(ctx, key)
}

var errZonedIPv6 = context.DeadlineExceeded // replaced below

func init() {
	errZonedIPv6 = &zonedErr{}
}

type zonedErr struct{}

func (*zonedErr) Error() string { return "zoned IPv6 address not permitted" }

func (c *Cache) refresh(ctx context.Context, key CacheKey) ([]netip.Addr, error) {
	sfKey := key.Name + "|v4"
	if key.IPv6 {
		sfKey = key.Name + "|v6"
	}
	v, err, _ := c.sf.Do(sfKey, func() (any, error) {
		select {
		case c.sem <- struct{}{}:
			defer func() { <-c.sem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}

		res, err := c.resolver.Query(ctx, key.Name, key.IPv6, c.opts)
		now := c.now()

		c.mu.Lock()
		defer c.mu.Unlock()
		e := c.entries[key]
		if e == nil {
			e = &cacheEntry{}
			c.entries[key] = e
		}
		if err != nil {
			// Transient error: never negatively cache; clear if expired (fail-closed), exponential backoff 1s..30s.
			e.lastErr = err.Error()
			if e.backoff <= 0 {
				e.backoff = time.Second
			} else {
				e.backoff = min(e.backoff*2, 30*time.Second)
			}
			e.nextRetry = now.Add(e.backoff)
			if !now.Before(e.expiresAt) {
				e.addrs = nil
				e.negative = false
			}
			return append([]netip.Addr(nil), e.addrs...), err
		}

		e.lastErr = ""
		e.backoff = 0
		e.nextRetry = time.Time{}
		if res.Negative || len(res.Addrs) == 0 {
			nttl := res.NegTTL
			if nttl <= 0 {
				nttl = DefaultNegTTL
			}
			nttl = clampDuration(nttl, MinNegativeTTL, MaxNegativeTTL)
			e.addrs = nil
			e.negative = true
			e.expiresAt = now.Add(nttl)
			e.refreshAt = e.expiresAt
			return ([]netip.Addr)(nil), nil
		}

		addrs := make([]netip.Addr, 0, len(res.Addrs))
		for _, a := range res.Addrs {
			a = a.Unmap().WithZone("")
			if !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
		slices.SortFunc(addrs, netip.Addr.Compare)
		ttl := clampDuration(res.TTL, MinPositiveTTL, MaxPositiveTTL)
		e.addrs = addrs
		e.negative = false
		e.expiresAt = now.Add(ttl)
		e.refreshAt = now.Add(time.Duration(float64(ttl) * 0.85))
		return append([]netip.Addr(nil), addrs...), nil
	})
	if err != nil {
		if addrs, ok := v.([]netip.Addr); ok && len(addrs) > 0 {
			return addrs, nil
		}
		return nil, err
	}
	if v == nil {
		return nil, nil
	}
	return v.([]netip.Addr), nil
}

// Snapshot returns all current cache entries sorted by name.
func (c *Cache) Snapshot() []EntrySnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]EntrySnapshot, 0, len(c.entries))
	for k, e := range c.entries {
		out = append(out, EntrySnapshot{
			Name:      k.Name,
			IPv6:      k.IPv6,
			Addrs:     append([]netip.Addr(nil), e.addrs...),
			Negative:  e.negative,
			ExpiresAt: e.expiresAt,
			LastError: e.lastErr,
		})
	}
	slices.SortFunc(out, func(a, b EntrySnapshot) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if a.IPv6 == b.IPv6 {
			return 0
		}
		if a.IPv6 {
			return 1
		}
		return -1
	})
	return out
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}
