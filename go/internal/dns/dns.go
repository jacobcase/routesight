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
	addrs      []netip.Addr
	negative   bool
	expiresAt  time.Time
	refreshAt  time.Time
	refreshing bool
	lastErr    string
	backoff    time.Duration
	nextRetry  time.Time
	lastAccess time.Time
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

	rooted := strings.HasSuffix(name, ".")
	key := CacheKey{Name: strings.ToLower(strings.TrimSuffix(name, ".")), IPv6: ipv6}
	queryName := key.Name
	if rooted {
		queryName = key.Name + "."
	}
	now := c.now()

	c.mu.Lock()
	e, ok := c.entries[key]
	if ok {
		e.lastAccess = now
		if now.Before(e.expiresAt) {
			addrs := append([]netip.Addr(nil), e.addrs...)
			neg := e.negative
			needRefresh := !neg && !e.refreshing && !now.Before(e.refreshAt) && !now.Before(e.nextRetry)
			if needRefresh {
				e.refreshing = true
			}
			c.mu.Unlock()
			if needRefresh {
				go func() { //nolint:gosec // G118: intentional detached proactive refresh bounded by 5s timeout
					defer func() {
						c.mu.Lock()
						if cur := c.entries[key]; cur != nil {
							cur.refreshing = false
						}
						c.mu.Unlock()
					}()
					rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_, _ = c.refresh(rctx, key, queryName)
				}()
			}
			if neg {
				return nil, nil
			}
			return addrs, nil
		}
		// Expired: fail closed during backoff, surfacing the last upstream error.
		if now.Before(e.nextRetry) {
			lastErr := e.lastErr
			c.mu.Unlock()
			if lastErr == "" {
				lastErr = "dns resolution in backoff"
			}
			return nil, &backoffErr{msg: lastErr}
		}
	}
	c.mu.Unlock()

	return c.refresh(ctx, key, queryName)
}

type backoffErr struct{ msg string }

func (e *backoffErr) Error() string { return e.msg }

var errZonedIPv6 = context.DeadlineExceeded // replaced below

func init() {
	errZonedIPv6 = &zonedErr{}
}

type zonedErr struct{}

func (*zonedErr) Error() string { return "zoned IPv6 address not permitted" }

func (c *Cache) refresh(ctx context.Context, key CacheKey, queryName string) ([]netip.Addr, error) {
	sfKey := key.Name + "|v4"
	if key.IPv6 {
		sfKey = key.Name + "|v6"
	}
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		qctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		select {
		case c.sem <- struct{}{}:
			defer func() { <-c.sem }()
		case <-qctx.Done():
			return nil, qctx.Err()
		}

		res, err := c.resolver.Query(qctx, queryName, key.IPv6, c.opts)
		now := c.now()

		c.mu.Lock()
		defer c.mu.Unlock()
		// Bound cache growth: prune expired entries first, then LRU-evict oldest live entries past 4096.
		if len(c.entries) >= 4096 {
			for k, ent := range c.entries {
				if !now.Before(ent.expiresAt) && !now.Before(ent.nextRetry) && !ent.refreshing {
					delete(c.entries, k)
				}
			}
			for len(c.entries) >= 4096 {
				var oldestKey CacheKey
				var oldestTime time.Time
				found := false
				for k, ent := range c.entries {
					if ent.refreshing || k == key {
						continue
					}
					if !found || ent.lastAccess.Before(oldestTime) {
						oldestKey = k
						oldestTime = ent.lastAccess
						found = true
					}
				}
				if !found {
					break
				}
				delete(c.entries, oldestKey)
			}
		}
		e := c.entries[key]
		if e == nil {
			e = &cacheEntry{}
			c.entries[key] = e
		}
		e.lastAccess = now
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

		addrs := make([]netip.Addr, 0, len(res.Addrs))
		for _, a := range res.Addrs {
			a = a.Unmap().WithZone("")
			if (key.IPv6 && !a.Is6()) || (!key.IPv6 && !a.Is4()) {
				continue
			}
			if !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
		if res.Negative || len(addrs) == 0 {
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

		slices.SortFunc(addrs, netip.Addr.Compare)
		ttl := clampDuration(res.TTL, MinPositiveTTL, MaxPositiveTTL)
		e.addrs = addrs
		e.negative = false
		e.expiresAt = now.Add(ttl)
		e.refreshAt = now.Add(time.Duration(float64(ttl) * 0.85))
		return addrs, nil
	})
	var res singleflight.Result
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res = <-ch:
	}
	if res.Err != nil {
		if addrs, ok := res.Val.([]netip.Addr); ok && len(addrs) > 0 {
			return append([]netip.Addr(nil), addrs...), nil
		}
		return nil, res.Err
	}
	if res.Val == nil {
		return nil, nil
	}
	return append([]netip.Addr(nil), res.Val.([]netip.Addr)...), nil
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
