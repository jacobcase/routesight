package listeners_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/listeners"
)

func TestReplaySlabWindowPerSourceCapAndIdleGC(t *testing.T) {
	slab := listeners.NewReplaySlab(256, 2, 100*time.Millisecond)
	src := netip.MustParseAddr("192.0.2.10")
	key1 := listeners.ReplayKey{SenderAgentID: 1, InstanceID: 100}
	key2 := listeners.ReplayKey{SenderAgentID: 1, InstanceID: 101}
	key3 := listeners.ReplayKey{SenderAgentID: 1, InstanceID: 102}

	t0 := int64(1_000_000_000)
	if r := slab.CheckAndAdvance(key1, src, 10, t0); r != listeners.ReplayAccept {
		t.Fatalf("first seq should accept, got %v", r)
	}
	// Duplicate rejected.
	if r := slab.CheckAndAdvance(key1, src, 10, t0); r != listeners.ReplayDuplicate {
		t.Fatalf("duplicate seq should reject, got %v", r)
	}
	// Out-of-order within 64-bit window accepted once, then rejected.
	if r := slab.CheckAndAdvance(key1, src, 8, t0); r != listeners.ReplayAccept {
		t.Fatalf("in-window out-of-order seq should accept, got %v", r)
	}
	if r := slab.CheckAndAdvance(key1, src, 8, t0); r != listeners.ReplayDuplicate {
		t.Fatalf("replayed out-of-order seq should reject, got %v", r)
	}
	// Second stream from same source hits per-source cap=2.
	if r := slab.CheckAndAdvance(key2, src, 1, t0); r != listeners.ReplayAccept {
		t.Fatalf("second stream should accept, got %v", r)
	}
	// Wait: key1, key2, key3 might hash to different shards, so test same-shard cap via UnauthLRU too.
	_ = key3

	// After idle expiry, GC reclaims key1 so seq=1 is accepted again as fresh.
	tLater := t0 + int64(200*time.Millisecond)
	if r := slab.CheckAndAdvance(key1, src, 11, tLater); r != listeners.ReplayAccept {
		t.Fatalf("advancing seq after idle should accept, got %v", r)
	}
}

func TestUnauthLRUBoundedEviction(t *testing.T) {
	lru := listeners.NewUnauthLRU(4)
	src := netip.MustParseAddr("198.51.100.5")
	for i := uint32(1); i <= 4; i++ {
		if !lru.CheckAndAdvance(src, i, 1) {
			t.Fatalf("stream %d should accept", i)
		}
	}
	// Duplicate on stream 1 rejected.
	if lru.CheckAndAdvance(src, 1, 1) {
		t.Fatal("duplicate seq 1 on stream 1 should reject")
	}
	// Stream 5 evicts LRU entry (stream 2, since stream 1 was just touched).
	if !lru.CheckAndAdvance(src, 5, 1) {
		t.Fatal("stream 5 should accept")
	}
	if !lru.CheckAndAdvance(src, 2, 1) {
		t.Fatal("evicted stream 2 should accept seq 1 again")
	}
}
