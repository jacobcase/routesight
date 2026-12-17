// Package listeners implements Probe 2 (UDP two-way) and Probe 3 (TCP app-ping)
// reflectors with pointer-free 64-shard HMAC replay slabs and fixed 4096-entry
// unauthenticated LRUs (docs/design.md §Listeners, docs/security-spec.md §Replay protection).
package listeners

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const (
	numReplayShards   = 64
	replayWindowBits  = 64
	defaultUnauthLRU  = 4096
	defaultIdleExpiry = 5 * time.Minute
)

// ReplayKey identifies one authenticated sender stream.
type ReplayKey struct {
	SenderAgentID uint32
	InstanceID    uint32
}

type replaySlot struct {
	key        ReplayKey
	srcIP      [16]byte
	maxSeq     uint64
	bitmap     uint64
	lastSeenNs int64
	occupied   bool
}

type replayShard struct {
	mu      sync.Mutex
	index   map[ReplayKey]int
	slots   []replaySlot
	free    []int
	srcCnt  map[[16]byte]int
	perSrc  int
	maxSlot int
}

// ReplaySlab is a 64-shard, fixed-slab anti-replay table enforcing total and
// per-source-IP caps with monotonic idle GC (auth: hmac).
type ReplaySlab struct {
	shards     [numReplayShards]replayShard
	idleExpiry int64
}

// NewReplaySlab allocates a 64-shard replay slab bounded by totalCap and perSourceCap.
func NewReplaySlab(totalCap, perSourceCap int, idleExpiry time.Duration) *ReplaySlab {
	if totalCap <= 0 {
		totalCap = 65536
	}
	if perSourceCap <= 0 {
		perSourceCap = 256
	}
	if idleExpiry <= 0 {
		idleExpiry = defaultIdleExpiry
	}
	perShard := (totalCap + numReplayShards - 1) / numReplayShards
	if perShard < 8 {
		perShard = 8
	}
	rs := &ReplaySlab{idleExpiry: idleExpiry.Nanoseconds()}
	for i := range rs.shards {
		rs.shards[i] = replayShard{
			index:   make(map[ReplayKey]int, perShard/2),
			slots:   make([]replaySlot, perShard),
			free:    make([]int, perShard),
			srcCnt:  make(map[[16]byte]int),
			perSrc:  perSourceCap,
			maxSlot: perShard,
		}
		for j := 0; j < perShard; j++ {
			rs.shards[i].free[j] = perShard - 1 - j
		}
	}
	return rs
}

// ReplayResult reports why VerifyAndAllocate accepted or rejected a sequence number.
type ReplayResult int

const (
	ReplayAccept ReplayResult = iota
	ReplayDuplicate
	ReplayPerSourceCap
	ReplayTotalCap
)

// CheckAndAdvance verifies seq against the 64-bit sliding window for key,
// allocating a slab entry if new (after enforcing per-source and total caps).
func (r *ReplaySlab) CheckAndAdvance(key ReplayKey, srcAddr netip.Addr, seq uint64, nowNs int64) ReplayResult {
	shardIdx := (key.SenderAgentID*2654435761 ^ key.InstanceID) & (numReplayShards - 1)
	sh := &r.shards[shardIdx]
	src16 := srcAddr.Unmap().As16()

	sh.mu.Lock()
	defer sh.mu.Unlock()

	if idx, ok := sh.index[key]; ok {
		sl := &sh.slots[idx]
		if !acceptSlidingWindow(&sl.maxSeq, &sl.bitmap, seq) {
			return ReplayDuplicate
		}
		sl.lastSeenNs = nowNs
		return ReplayAccept
	}

	// Reclaim expired idle entries if shard or per-source cap is tight.
	if len(sh.free) == 0 || sh.srcCnt[src16] >= sh.perSrc {
		sh.gcLocked(nowNs - r.idleExpiry)
	}
	if sh.srcCnt[src16] >= sh.perSrc {
		return ReplayPerSourceCap
	}
	if len(sh.free) == 0 {
		return ReplayTotalCap
	}

	slotIdx := sh.free[len(sh.free)-1]
	sh.free = sh.free[:len(sh.free)-1]
	sh.slots[slotIdx] = replaySlot{
		key:        key,
		srcIP:      src16,
		maxSeq:     seq,
		bitmap:     1,
		lastSeenNs: nowNs,
		occupied:   true,
	}
	sh.index[key] = slotIdx
	sh.srcCnt[src16]++
	return ReplayAccept
}

func (sh *replayShard) gcLocked(cutoffNs int64) {
	for i := range sh.slots {
		sl := &sh.slots[i]
		if !sl.occupied || sl.lastSeenNs >= cutoffNs {
			continue
		}
		delete(sh.index, sl.key)
		if c := sh.srcCnt[sl.srcIP]; c <= 1 {
			delete(sh.srcCnt, sl.srcIP)
		} else {
			sh.srcCnt[sl.srcIP] = c - 1
		}
		*sl = replaySlot{}
		sh.free = append(sh.free, i)
	}
}

func acceptSlidingWindow(maxSeq, bitmap *uint64, seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > *maxSeq {
		shift := seq - *maxSeq
		if shift >= replayWindowBits {
			*bitmap = 1
		} else {
			*bitmap = (*bitmap << shift) | 1
		}
		*maxSeq = seq
		return true
	}
	diff := *maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	mask := uint64(1) << diff
	if *bitmap&mask != 0 {
		return false
	}
	*bitmap |= mask
	return true
}

// UnauthReplayKey keys the fixed 4096-entry LRU for auth: none listeners.
type UnauthReplayKey struct {
	SrcIP      [16]byte
	InstanceID uint32
}

type unauthEntry struct {
	key    UnauthReplayKey
	maxSeq uint64
	bitmap uint64
}

// UnauthLRU is a fixed 4096-entry LRU replay filter for unauthenticated listeners.
type UnauthLRU struct {
	mu  sync.Mutex
	cap int
	ll  *list.List
	m   map[UnauthReplayKey]*list.Element
}

// NewUnauthLRU constructs a fixed-capacity LRU (default 4096).
func NewUnauthLRU(capacity int) *UnauthLRU {
	if capacity <= 0 {
		capacity = defaultUnauthLRU
	}
	return &UnauthLRU{
		cap: capacity,
		ll:  list.New(),
		m:   make(map[UnauthReplayKey]*list.Element, capacity),
	}
}

// CheckAndAdvance verifies seq against the LRU sliding window.
func (u *UnauthLRU) CheckAndAdvance(srcAddr netip.Addr, instanceID uint32, seq uint64) bool {
	key := UnauthReplayKey{SrcIP: srcAddr.Unmap().As16(), InstanceID: instanceID}
	u.mu.Lock()
	defer u.mu.Unlock()

	if el, ok := u.m[key]; ok {
		u.ll.MoveToFront(el)
		ent := el.Value.(*unauthEntry)
		return acceptSlidingWindow(&ent.maxSeq, &ent.bitmap, seq)
	}
	if u.ll.Len() >= u.cap {
		back := u.ll.Back()
		if back != nil {
			u.ll.Remove(back)
			delete(u.m, back.Value.(*unauthEntry).key)
		}
	}
	ent := &unauthEntry{key: key, maxSeq: seq, bitmap: 1}
	u.m[key] = u.ll.PushFront(ent)
	return true
}
