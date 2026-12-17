package dns

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/platform"
)

type fakeResolver struct {
	mu    sync.Mutex
	res   platform.DNSResult
	err   error
	calls int
}

func (f *fakeResolver) Query(_ context.Context, _ string, _ bool, _ platform.DNSQueryOpts) (platform.DNSResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.res, f.err
}

func TestCacheTTLClampAndNegativeCaching(t *testing.T) {
	fr := &fakeResolver{
		res: platform.DNSResult{
			Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.20"), netip.MustParseAddr("203.0.113.10")},
			TTL:   0, // clamped to MinPositiveTTL (5s)
		},
	}
	now := time.Unix(1000, 0)
	c := NewCache(fr, platform.DNSQueryOpts{})
	c.now = func() time.Time { return now }

	addrs, err := c.Resolve(context.Background(), "example.test", false)
	if err != nil || len(addrs) != 2 || addrs[0].String() != "203.0.113.10" {
		t.Fatalf("Resolve = %v, %v", addrs, err)
	}
	// Still cached within 4s
	now = now.Add(4 * time.Second)
	_, _ = c.Resolve(context.Background(), "example.test", false)
	if fr.calls != 1 {
		t.Fatalf("expected 1 resolver call within clamped TTL, got %d", fr.calls)
	}

	// Advance past expiry -> transient error clears cache (fail-closed)
	fr.mu.Lock()
	fr.err = errors.New("servfail")
	fr.mu.Unlock()
	now = now.Add(2 * time.Second)
	addrs, err = c.Resolve(context.Background(), "example.test", false)
	if err == nil || len(addrs) != 0 {
		t.Fatalf("expected fail-closed empty addrs on expired transient error, got %v %v", addrs, err)
	}

	// Authoritative NXDOMAIN cached for clamped SOA negative TTL
	fr.mu.Lock()
	fr.err = nil
	fr.res = platform.DNSResult{Negative: true, NegTTL: 10 * time.Minute} // clamped to 5m
	fr.mu.Unlock()
	now = now.Add(2 * time.Second)
	addrs, err = c.Resolve(context.Background(), "nx.test", false)
	if err != nil || len(addrs) != 0 {
		t.Fatalf("NXDOMAIN got %v %v", addrs, err)
	}
	callsBefore := fr.calls
	now = now.Add(4 * time.Minute)
	_, _ = c.Resolve(context.Background(), "nx.test", false)
	if fr.calls != callsBefore {
		t.Fatal("negative cache entry should still be active at 4m")
	}
}
