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
	ProbeName   string        `json:"probe_name,omitempty"`
	TargetName  string        `json:"target_name,omitempty"`
	DstAddr     netip.Addr    `json:"dst_addr,omitempty"`
	Success     bool          `json:"success"`
	ErrorReason string        `json:"error_reason,omitempty"`
	RTT         time.Duration `json:"rtt_ns,omitempty"`
	ConnectTime time.Duration `json:"connect_time_ns,omitempty"`
	TLSTime     time.Duration `json:"tls_time_ns,omitempty"`
	OWDForward  time.Duration `json:"owd_forward_ns,omitempty"`
	OWDReverse  time.Duration `json:"owd_reverse_ns,omitempty"`
	Jitter      time.Duration `json:"jitter_ns,omitempty"`
	Retransmits uint32        `json:"retransmits,omitempty"`
	HopCount    int           `json:"hop_count,omitempty"`
	PathMTU     int           `json:"path_mtu,omitempty"`
	TimestampNs int64         `json:"timestamp_ns,omitempty"`
}

// SenderState persists the per-agent 32-byte instance_salt and monotonic
// seq_floor across restarts so Wire InstanceIDs and HMAC sequence numbers never
// collide after a reboot (docs/security-spec.md §Sender state).
type SenderState struct {
	mu       sync.Mutex
	path     string
	salt     [32]byte
	seqFloor atomic.Uint64
	seqCur   atomic.Uint64
}

type senderStateDisk struct {
	InstanceSaltHex string `json:"instance_salt_hex"`
	SeqFloor        uint64 `json:"seq_floor"`
}

const seqFloorStride = 10000

// LoadOrInitSenderState loads stateDir/sender.state or creates a new 0600 file.
// On every load, seq_floor advances by seqFloorStride so sequence numbers stay
// strictly higher than any pre-crash transmitted packet.
func LoadOrInitSenderState(stateDir string) (*SenderState, bool, error) {
	path := filepath.Join(stateDir, "sender.state")
	ss := &SenderState{path: path}
	var reset bool

	raw, _, err := platform.ReadRegularFileLimited(path, 64*1024, true)
	if err == nil {
		var disk senderStateDisk
		if jerr := json.Unmarshal(raw, &disk); jerr == nil {
			if b, herr := hex.DecodeString(disk.InstanceSaltHex); herr == nil && len(b) == 32 {
				copy(ss.salt[:], b)
				startSeq := disk.SeqFloor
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
	if err := ss.persistLocked(seqFloorStride); err != nil {
		return nil, reset, err
	}
	ss.seqCur.Store(0)
	ss.seqFloor.Store(seqFloorStride)
	return ss, reset, nil
}

// Salt returns the agent's 32-byte wire InstanceID salt.
func (s *SenderState) Salt() [32]byte { return s.salt }

// NextSeq returns a strictly monotonic sequence number, periodically advancing
// the persisted floor on disk before advancing the in-memory floor.
func (s *SenderState) NextSeq() uint64 {
	v := s.seqCur.Add(1)
	if v >= s.seqFloor.Load() {
		s.mu.Lock()
		if v >= s.seqFloor.Load() {
			newFloor := v + seqFloorStride
			if err := s.persistLocked(newFloor); err == nil {
				s.seqFloor.Store(newFloor)
			}
		}
		s.mu.Unlock()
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

// OWDTracker computes relative one-way delay (queueing delay above sliding min
// baseline), rebase detection (for clock steps), and RFC 3550 IPDV jitter.
type OWDTracker struct {
	mu           sync.Mutex
	initialized  bool
	baseFwdNs    int64
	baseRevNs    int64
	lastRTTNs    int64
	hasLastRTT   bool
	rebaseThresh int64 // ns step threshold triggering rebase event
}

// NewOWDTracker creates a tracker with rebase threshold (default 500 ms).
func NewOWDTracker(rebaseThreshold time.Duration) *OWDTracker {
	if rebaseThreshold <= 0 {
		rebaseThreshold = 500 * time.Millisecond
	}
	return &OWDTracker{rebaseThresh: rebaseThreshold.Nanoseconds()}
}

// Observe ingests one RTT + forward/reverse timestamp delta (in ns) and returns
// (queueFwd, queueRev, ipdv, rebased).
func (o *OWDTracker) Observe(rttNs, rawFwdNs, rawRevNs int64) (queueFwd, queueRev, ipdv time.Duration, rebased bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if !o.initialized {
		o.initialized = true
		o.baseFwdNs = rawFwdNs
		o.baseRevNs = rawRevNs
	} else {
		// Detect abrupt clock step / rebase if both deltas jump by > threshold.
		if abs64(rawFwdNs-o.baseFwdNs) > o.rebaseThresh && abs64(rawRevNs-o.baseRevNs) > o.rebaseThresh {
			o.baseFwdNs = rawFwdNs
			o.baseRevNs = rawRevNs
			rebased = true
		} else {
			if rawFwdNs < o.baseFwdNs {
				o.baseFwdNs = rawFwdNs
			}
			if rawRevNs < o.baseRevNs {
				o.baseRevNs = rawRevNs
			}
		}
	}

	if o.hasLastRTT {
		ipdv = time.Duration(abs64(rttNs - o.lastRTTNs))
	}
	o.lastRTTNs = rttNs
	o.hasLastRTT = true

	qf := rawFwdNs - o.baseFwdNs
	if qf < 0 {
		qf = 0
	}
	qr := rawRevNs - o.baseRevNs
	if qr < 0 {
		qr = 0
	}
	return time.Duration(qf), time.Duration(qr), ipdv, rebased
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

// FormatInstanceKey builds a stable instance identifier string for wire.DeriveInstanceID.
func FormatInstanceKey(testSet, probe, target string) string {
	return fmt.Sprintf("%s/%s/%s", testSet, probe, target)
}
