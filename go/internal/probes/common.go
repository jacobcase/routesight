// Package probes implements the 5 v1 probe runners (ICMP Echo, UDP two-way,
// TCP connect/TLS/app-ping, Paris path analysis, and PMTUD DF sweep), sender.state
// persistence, and OWD/IPDV tracking (docs/design.md §Probes).
package probes

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jacobcase/routesight/go/internal/platform"
)

// Outcome is the normalized result of one probe measurement cycle.
type Outcome struct {
	ProbeName            string        `json:"probe_name,omitempty"`
	TargetName           string        `json:"target_name,omitempty"`
	Family               string        `json:"family,omitempty"`
	DstAddr              netip.Addr    `json:"dst_addr,omitempty"`
	Success              bool          `json:"success"`
	ErrorReason          string        `json:"error_reason,omitempty"`
	RTT                  time.Duration `json:"rtt_ns,omitempty"`
	ConnectTime          time.Duration `json:"connect_time_ns,omitempty"`
	TLSTime              time.Duration `json:"tls_time_ns,omitempty"`
	ConnectFailed        bool          `json:"connect_failed,omitempty"`
	ConnectFailureReason string        `json:"connect_failure_reason,omitempty"`
	ClosedReason         string        `json:"closed_reason,omitempty"`
	OWDForward           time.Duration `json:"owd_forward_ns,omitempty"`
	OWDReverse           time.Duration `json:"owd_reverse_ns,omitempty"`
	RawOWDForward        time.Duration `json:"raw_owd_forward_ns,omitempty"`
	RawOWDReverse        time.Duration `json:"raw_owd_reverse_ns,omitempty"`
	Jitter               time.Duration `json:"jitter_ns,omitempty"`
	IPDVForward          time.Duration `json:"ipdv_forward_ns,omitempty"`
	IPDVReverse          time.Duration `json:"ipdv_reverse_ns,omitempty"`
	OWDRebased           bool          `json:"owd_rebased,omitempty"`
	Reordered            bool          `json:"reordered,omitempty"`
	BurstDeliveryRatio   float64       `json:"burst_delivery_ratio,omitempty"`
	BurstCompletion      time.Duration `json:"burst_completion_ns,omitempty"`
	BurstMaxIntraDelay   time.Duration `json:"burst_max_intra_delay_ns,omitempty"`
	HopLimitChanged      bool          `json:"hop_limit_changed,omitempty"`
	DSCPMismatch         bool          `json:"dscp_mismatch,omitempty"`
	ICMPError            string        `json:"icmp_error,omitempty"`
	Retransmits          uint32        `json:"retransmits,omitempty"`
	HopCount             int           `json:"hop_count,omitempty"`
	Reached              bool          `json:"reached,omitempty"`
	PathChanged          bool          `json:"path_changed,omitempty"`
	PathMTU              int           `json:"path_mtu,omitempty"`
	PrevPathMTU          int           `json:"prev_path_mtu,omitempty"`
	NextHopMTU           int           `json:"next_hop_mtu,omitempty"`
	MTUChanged           bool          `json:"mtu_changed,omitempty"`
	HadPTB               bool          `json:"had_ptb,omitempty"`
	HadTimeout           bool          `json:"had_timeout,omitempty"`
	TimestampNs          int64         `json:"timestamp_ns,omitempty"`
}

// SenderState persists the per-agent 32-byte instance_salt and monotonic
// seq_floor across restarts so Wire InstanceIDs and HMAC sequence numbers never
// collide after a reboot (docs/security-spec.md §Sender state).
// NextSeq never blocks on disk fsync; floor advances asynchronously with 1<<40 stride.
type SenderState struct {
	mu         sync.Mutex
	path       string
	salt       [32]byte
	seqFloor   atomic.Uint64
	seqCur     atomic.Uint64
	persisting atomic.Bool
}

type senderStateDisk struct {
	InstanceSaltHex string `json:"instance_salt_hex"`
	SeqFloor        uint64 `json:"seq_floor"`
}

const seqFloorStride uint64 = 1 << 40

// LoadOrInitSenderState loads stateDir/sender.state or creates a new 0600 file.
// On every load, seq_cur starts at max(1, now_ns, disk.SeqFloor) and seq_floor
// advances by 1<<40 so sequence numbers stay strictly monotonic across crashes
// without ever blocking NextSeq on disk I/O.
func LoadOrInitSenderState(stateDir string) (*SenderState, bool, error) {
	path := filepath.Join(stateDir, "sender.state")
	ss := &SenderState{path: path}
	var reset bool

	nowNS := uint64(time.Now().UnixNano())
	if nowNS < 1 {
		nowNS = 1
	}

	raw, _, err := platform.ReadRegularFileLimited(path, 64*1024, true)
	if err == nil {
		var disk senderStateDisk
		if jerr := json.Unmarshal(raw, &disk); jerr == nil {
			if b, herr := hex.DecodeString(disk.InstanceSaltHex); herr == nil && len(b) == 32 {
				copy(ss.salt[:], b)
				startSeq := disk.SeqFloor
				if nowNS > startSeq {
					startSeq = nowNS
				}
				if startSeq < 1 {
					startSeq = 1
				}
				nextFloor := startSeq + seqFloorStride
				if err := ss.persistLocked(nextFloor); err != nil {
					return nil, false, err
				}
				ss.seqCur.Store(startSeq)
				ss.seqFloor.Store(nextFloor)
				return ss, false, nil
			}
		}
		reset = true
	} else if !errors.Is(err, os.ErrNotExist) {
		reset = true
	}

	if _, err := rand.Read(ss.salt[:]); err != nil {
		return nil, reset, err
	}
	nextFloor := nowNS + seqFloorStride
	if err := ss.persistLocked(nextFloor); err != nil {
		return nil, reset, err
	}
	ss.seqCur.Store(nowNS)
	ss.seqFloor.Store(nextFloor)
	return ss, reset, nil
}

// Salt returns the agent's 32-byte wire InstanceID salt.
func (s *SenderState) Salt() [32]byte {
	if s == nil {
		return [32]byte{}
	}
	return s.salt
}

// NextSeq returns a strictly monotonic sequence number without blocking on disk fsync.
// When approaching the persisted floor, it triggers an asynchronous floor bump.
func (s *SenderState) NextSeq() uint64 {
	if s == nil {
		return uint64(time.Now().UnixNano())
	}
	v := s.seqCur.Add(1)
	floor := s.seqFloor.Load()
	if v+seqFloorStride/4 >= floor && s.persisting.CompareAndSwap(false, true) {
		go func(target uint64) {
			defer s.persisting.Store(false)
			s.mu.Lock()
			if target > s.seqFloor.Load() {
				if err := s.persistLocked(target); err == nil {
					s.seqFloor.Store(target)
				}
			}
			s.mu.Unlock()
		}(v + seqFloorStride)
	}
	return v
}

func (s *SenderState) persistLocked(floor uint64) error {
	disk := senderStateDisk{
		InstanceSaltHex: hex.EncodeToString(s.salt[:]),
		SeqFloor:        floor,
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if err := platform.WriteFileAtomic(s.path, b, 0o600); err != nil {
		return err
	}
	_, err = platform.HardenStateFile(s.path)
	return err
}

const (
	owdWindowBuckets  = 10
	owdBucketDuration = int64(time.Minute)
	defaultRebaseNs   = int64(500 * time.Microsecond) // 0.5 ms rebase threshold on D = min_rtt - (base_up + base_down)
)

type owdMinBucket struct {
	minuteIdx int64
	valid     bool
	minFwd    int64
	minRev    int64
	minRTT    int64
}

// OWDTracker computes relative one-way delay (queueing delay above trailing
// 10×1-minute sliding minimum baseline), clock-step rebase detection, and
// per-direction RFC 3550 IPDV jitter. Strictly zero allocations per Observe.
type OWDTracker struct {
	mu             sync.Mutex
	initialized    bool
	baseFwdNs      int64
	baseRevNs      int64
	buckets        [owdWindowBuckets]owdMinBucket
	lastRTTNs      int64
	lastFwdNs      int64
	lastRevNs      int64
	hasLast        bool
	rebaseThreshNs int64 // step threshold triggering rebase event
}

// NewOWDTracker creates a tracker with optional step rebase threshold.
// If rebaseThreshold <= 0, defaults to 0.5 ms on D = min_rtt - (base_up + base_down).
func NewOWDTracker(rebaseThreshold time.Duration) *OWDTracker {
	thresh := rebaseThreshold.Nanoseconds()
	if thresh <= 0 {
		thresh = defaultRebaseNs
	}
	return &OWDTracker{rebaseThreshNs: thresh}
}

// Observe ingests one RTT + forward/reverse timestamp delta (in ns) and returns
// (queueFwd, queueRev, ipdv, rebased). Strictly zero heap allocations.
func (o *OWDTracker) Observe(rttNs, rawFwdNs, rawRevNs int64) (queueFwd, queueRev, ipdv time.Duration, rebased bool) {
	qf, qr, ipdvOut, _, _, reb := o.ObserveDirectional(rttNs, rawFwdNs, rawRevNs, platform.BootTimeNow().Nanoseconds())
	return qf, qr, ipdvOut, reb
}

// ObserveDirectional computes queueing delays, RTT IPDV, per-direction IPDV,
// and rebase detection over trailing 10×1-minute minima. Strictly zero allocations.
func (o *OWDTracker) ObserveDirectional(rttNs, rawFwdNs, rawRevNs, nowMonoNs int64) (queueFwd, queueRev, ipdvRTT, ipdvFwd, ipdvRev time.Duration, rebased bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	minIdx := nowMonoNs / owdBucketDuration
	slot := int(minIdx % owdWindowBuckets)
	if slot < 0 {
		slot += owdWindowBuckets
	}

	if !o.initialized {
		o.initialized = true
		o.baseFwdNs = rawFwdNs
		o.baseRevNs = rawRevNs
		o.buckets[slot] = owdMinBucket{minuteIdx: minIdx, valid: true, minFwd: rawFwdNs, minRev: rawRevNs, minRTT: rttNs}
	} else {
		// Detect abrupt clock step / rebase: either both legs jump > rebaseThreshNs,
		// or trailing D = min_rtt - (base_up + base_down) diverges past threshold.
		if abs64(rawFwdNs-o.baseFwdNs) > o.rebaseThreshNs && abs64(rawRevNs-o.baseRevNs) > o.rebaseThreshNs {
			o.resetBucketsLocked(slot, minIdx, rttNs, rawFwdNs, rawRevNs)
			rebased = true
		} else {
			b := &o.buckets[slot]
			if !b.valid || b.minuteIdx != minIdx {
				*b = owdMinBucket{minuteIdx: minIdx, valid: true, minFwd: rawFwdNs, minRev: rawRevNs, minRTT: rttNs}
			} else {
				if rawFwdNs < b.minFwd {
					b.minFwd = rawFwdNs
				}
				if rawRevNs < b.minRev {
					b.minRev = rawRevNs
				}
				if rttNs < b.minRTT {
					b.minRTT = rttNs
				}
			}
			// Recompute sliding 10-minute minima across valid buckets.
			var minF, minR, minRTTVal int64
			found := false
			for i := range o.buckets {
				bk := &o.buckets[i]
				if !bk.valid || minIdx-bk.minuteIdx >= owdWindowBuckets {
					bk.valid = false
					continue
				}
				if !found {
					minF, minR, minRTTVal = bk.minFwd, bk.minRev, bk.minRTT
					found = true
				} else {
					if bk.minFwd < minF {
						minF = bk.minFwd
					}
					if bk.minRev < minR {
						minR = bk.minRev
					}
					if bk.minRTT < minRTTVal {
						minRTTVal = bk.minRTT
					}
				}
			}
			if found {
				o.baseFwdNs = minF
				o.baseRevNs = minR
				// Check D = min_rtt - (base_up + base_down) discrepancy against rebase threshold.
				d := abs64(minRTTVal - (o.baseFwdNs + o.baseRevNs))
				if o.rebaseThreshNs <= defaultRebaseNs && d > defaultRebaseNs && abs64(rawFwdNs-o.lastFwdNs) > defaultRebaseNs {
					o.resetBucketsLocked(slot, minIdx, rttNs, rawFwdNs, rawRevNs)
					rebased = true
				}
			}
		}
	}

	if o.hasLast {
		ipdvRTT = time.Duration(abs64(rttNs - o.lastRTTNs))
		ipdvFwd = time.Duration(abs64(rawFwdNs - o.lastFwdNs))
		ipdvRev = time.Duration(abs64(rawRevNs - o.lastRevNs))
	}
	o.lastRTTNs = rttNs
	o.lastFwdNs = rawFwdNs
	o.lastRevNs = rawRevNs
	o.hasLast = true

	qf := rawFwdNs - o.baseFwdNs
	if qf < 0 {
		qf = 0
	}
	qr := rawRevNs - o.baseRevNs
	if qr < 0 {
		qr = 0
	}
	return time.Duration(qf), time.Duration(qr), ipdvRTT, ipdvFwd, ipdvRev, rebased
}

func (o *OWDTracker) resetBucketsLocked(slot int, minIdx, rttNs, rawFwdNs, rawRevNs int64) {
	for i := range o.buckets {
		o.buckets[i].valid = false
	}
	o.buckets[slot] = owdMinBucket{minuteIdx: minIdx, valid: true, minFwd: rawFwdNs, minRev: rawRevNs, minRTT: rttNs}
	o.baseFwdNs = rawFwdNs
	o.baseRevNs = rawRevNs
}

func abs64(v int64) int64 {
	if v < 0 {
		if v == math.MinInt64 {
			return math.MaxInt64
		}
		return -v
	}
	return v
}

// FormatInstanceKey builds the canonical spec wire InstanceID key:
// "<probe>/<target>/<family>" (Decision 10; docs/design.md §Probe instance IDs).
func FormatInstanceKey(probe, target, family string) string {
	if family == "" {
		family = "ipv4"
	}
	return fmt.Sprintf("%s/%s/%s", probe, target, family)
}
