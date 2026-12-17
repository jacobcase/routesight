// Package listeners implements Probe 2 (UDP two-way) and Probe 3 (TCP app-ping)
// reflectors with pointer-free 64-shard HMAC replay slabs (1024-bit sliding
// window) and fixed 4096-entry exact-tuple unauthenticated LRUs
// (docs/design.md §Listeners, docs/security-spec.md §Replay protection).
package listeners

import (
	"container/list"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	numReplayShards   = 64
	replayWindowWords = 16
	replayWindowBits  = replayWindowWords * 64 // 1024-bit sliding window
	defaultUnauthLRU  = 4096
	defaultIdleExpiry = 5 * time.Minute
)

// ReplayKey identifies one authenticated sender stream using the full 64-bit InstanceID.
type ReplayKey struct {
	SenderAgentID uint32
	InstanceID    [8]byte
}

type replaySlot struct {
	key        ReplayKey
	srcBucket  [16]byte
	maxSeq     uint64
	bitmap     [replayWindowWords]uint64
	lastSeenNs int64
	occupied   bool
}

type replayShard struct {
	mu      sync.Mutex
	index   map[ReplayKey]int
	slots   []replaySlot
	free    []int
	maxSlot int
}

// ReplaySlab is a 64-shard, fixed-slab anti-replay table enforcing total and
// global per-source (/32 IPv4, /48 IPv6) caps with monotonic idle GC (auth: hmac).
type ReplaySlab struct {
	shards     [numReplayShards]replayShard
	totalCap   int
	idleExpiry int64
	perSrcCap  int
	active     atomic.Int64

	srcMu        sync.Mutex
	globalSrcCnt map[[16]byte]int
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
	rs := &ReplaySlab{
		totalCap:     perShard * numReplayShards,
		idleExpiry:   idleExpiry.Nanoseconds(),
		perSrcCap:    perSourceCap,
		globalSrcCnt: make(map[[16]byte]int),
	}
	for i := range rs.shards {
		rs.shards[i] = replayShard{
			index:   make(map[ReplayKey]int, perShard/2),
			slots:   make([]replaySlot, perShard),
			free:    make([]int, perShard),
			maxSlot: perShard,
		}
		for j := 0; j < perShard; j++ {
			rs.shards[i].free[j] = perShard - 1 - j
		}
	}
	return rs
}

// ReplayResult reports why CheckAndAdvance accepted or rejected a sequence number.
type ReplayResult int

const (
	ReplayAccept ReplayResult = iota
	ReplayDuplicate
	ReplayPerSourceCap
	ReplayTotalCap
)

// srcBucketKey normalizes an IP to /32 (IPv4) or /48 (IPv6) for per-source accounting.
func srcBucketKey(addr netip.Addr) [16]byte {
	a := addr.Unmap()
	b := a.As16()
	if a.Is6() {
		// Mask IPv6 to /48 (keep first 6 bytes, zero remaining 10 bytes).
		for i := 6; i < 16; i++ {
			b[i] = 0
		}
	}
	return b
}

// CheckAndAdvance verifies seq against the 1024-bit sliding window for key,
// allocating a slab entry if new (after enforcing global per-source and total caps).
func (r *ReplaySlab) CheckAndAdvance(key ReplayKey, srcAddr netip.Addr, seq uint64, nowNs int64) ReplayResult {
	if seq == 0 {
		return ReplayDuplicate
	}
	shardIdx := (key.SenderAgentID * 2654435761) & (numReplayShards - 1)
	sh := &r.shards[shardIdx]

	sh.mu.Lock()
	defer sh.mu.Unlock()

	// Fast hot path: existing stream stays completely shard-local and zero-alloc.
	if idx, ok := sh.index[key]; ok {
		sl := &sh.slots[idx]
		if !acceptSlidingWindow1024(&sl.maxSeq, &sl.bitmap, seq) {
			return ReplayDuplicate
		}
		sl.lastSeenNs = nowNs
		return ReplayAccept
	}

	srcBkt := srcBucketKey(srcAddr)

	// Slow path: new stream allocation with global per-source cap + idle GC.
	r.srcMu.Lock()
	curSrc := r.globalSrcCnt[srcBkt]
	r.srcMu.Unlock()

	if len(sh.free) == 0 || curSrc >= r.perSrcCap {
		r.gcShardLocked(sh, nowNs-r.idleExpiry)
		r.srcMu.Lock()
		curSrc = r.globalSrcCnt[srcBkt]
		r.srcMu.Unlock()
	}
	if curSrc >= r.perSrcCap {
		return ReplayPerSourceCap
	}
	if len(sh.free) == 0 {
		return ReplayTotalCap
	}

	r.srcMu.Lock()
	if r.globalSrcCnt[srcBkt] >= r.perSrcCap {
		r.srcMu.Unlock()
		return ReplayPerSourceCap
	}
	r.globalSrcCnt[srcBkt]++
	r.srcMu.Unlock()

	slotIdx := sh.free[len(sh.free)-1]
	sh.free = sh.free[:len(sh.free)-1]
	var bm [replayWindowWords]uint64
	bm[0] = 1
	sh.slots[slotIdx] = replaySlot{
		key:        key,
		srcBucket:  srcBkt,
		maxSeq:     seq,
		bitmap:     bm,
		lastSeenNs: nowNs,
		occupied:   true,
	}
	sh.index[key] = slotIdx
	r.active.Add(1)
	return ReplayAccept
}

// Utilization returns the ratio of currently occupied replay slots to total capacity (0..1).
func (r *ReplaySlab) Utilization() float64 {
	if r == nil || r.totalCap <= 0 {
		return 0
	}
	v := float64(r.active.Load()) / float64(r.totalCap)
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// SweepIdle evicts expired replay slots across all shards and returns the updated utilization ratio.
func (r *ReplaySlab) SweepIdle(nowNs int64) float64 {
	if r == nil {
		return 0
	}
	cutoff := nowNs - r.idleExpiry
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		r.gcShardLocked(sh, cutoff)
		sh.mu.Unlock()
	}
	return r.Utilization()
}

func (r *ReplaySlab) gcShardLocked(sh *replayShard, cutoffNs int64) {
	for i := range sh.slots {
		sl := &sh.slots[i]
		if !sl.occupied || sl.lastSeenNs >= cutoffNs {
			continue
		}
		delete(sh.index, sl.key)
		r.srcMu.Lock()
		if c := r.globalSrcCnt[sl.srcBucket]; c <= 1 {
			delete(r.globalSrcCnt, sl.srcBucket)
		} else {
			r.globalSrcCnt[sl.srcBucket] = c - 1
		}
		r.srcMu.Unlock()
		*sl = replaySlot{}
		sh.free = append(sh.free, i)
		r.active.Add(-1)
	}
}

func acceptSlidingWindow1024(maxSeq *uint64, bitmap *[replayWindowWords]uint64, seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > *maxSeq {
		shift := seq - *maxSeq
		if shift >= replayWindowBits {
			*bitmap = [replayWindowWords]uint64{1}
		} else {
			shiftLeft1024(bitmap, uint(shift))
			bitmap[0] |= 1
		}
		*maxSeq = seq
		return true
	}
	diff := *maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	word := diff / 64
	bit := diff % 64
	mask := uint64(1) << bit
	if bitmap[word]&mask != 0 {
		return false
	}
	bitmap[word] |= mask
	return true
}

func shiftLeft1024(bm *[replayWindowWords]uint64, shift uint) {
	wordShift := shift / 64
	bitShift := shift % 64
	if wordShift >= replayWindowWords {
		*bm = [replayWindowWords]uint64{}
		return
	}
	for i := replayWindowWords - 1; i >= int(wordShift); i-- {
		v := bm[i-int(wordShift)] << bitShift
		if bitShift > 0 && i-int(wordShift)-1 >= 0 {
			v |= bm[i-int(wordShift)-1] >> (64 - bitShift)
		}
		bm[i] = v
	}
	for i := 0; i < int(wordShift); i++ {
		bm[i] = 0
	}
}

// UnauthReplayKey keys the fixed 4096-entry exact-tuple LRU for auth: none listeners.
// Keying on (SrcBucket, InstanceID, Seq) prevents a single spoofed MaxUint64 packet
// from bricking an unauthenticated stream.
type UnauthReplayKey struct {
	SrcIP      [16]byte
	InstanceID [8]byte
	Seq        uint64
}

// UnauthLRU is a fixed 4096-entry exact-tuple LRU replay filter for unauthenticated listeners.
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

// CheckAndAdvance rejects seq==0 or recently seen (src, instanceID, seq) tuples.
func (u *UnauthLRU) CheckAndAdvance(srcAddr netip.Addr, instanceID [8]byte, seq uint64) bool {
	if seq == 0 {
		return false
	}
	key := UnauthReplayKey{SrcIP: srcBucketKey(srcAddr), InstanceID: instanceID, Seq: seq}
	u.mu.Lock()
	defer u.mu.Unlock()

	if el, ok := u.m[key]; ok {
		u.ll.MoveToFront(el)
		return false
	}
	if u.ll.Len() >= u.cap {
		back := u.ll.Back()
		if back != nil {
			u.ll.Remove(back)
			delete(u.m, back.Value.(UnauthReplayKey))
		}
	}
	u.m[key] = u.ll.PushFront(key)
	return true
}
