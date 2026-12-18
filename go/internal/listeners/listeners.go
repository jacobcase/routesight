package listeners

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/jacobcase/routesight/go/internal/wire/cursor"
	"github.com/prometheus/client_golang/prometheus"
	"go4.org/netipx"
	"golang.org/x/time/rate"
)

const (
	tcpStallDeadline    = 30 * time.Second
	defaultMaxConns     = 4096
	defaultIdleTime     = 10 * time.Minute
	defaultPerSrcRate   = 5.0
	defaultPerSrcBurst  = 10
	socketBuffer4MiB    = 4 * 1024 * 1024
	udpMaxDatagramBytes = 65535
)

const (
	ProtoUDP        = "udp"
	ProtoTCPAppPing = "tcp-app-ping"
)

// Metrics holds Prometheus listener counters & gauges matching docs/design.md §Metric catalog.
type Metrics struct {
	AuthFailures     *prometheus.CounterVec
	ReplayDrops      *prometheus.CounterVec
	WireDrops        *prometheus.CounterVec
	RequestsReceived *prometheus.CounterVec
	ReplayStateUtil  *prometheus.GaugeVec
	TCPConnDrops     *prometheus.CounterVec
}

// NewMetrics registers listener auth-failure, replay-drop, wire-drop, request-received, and replay-utilization metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		AuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_listener_auth_failures_total",
			Help: "Total listener HMAC authentication failures by listener and reason.",
		}, []string{"listener", "reason"}),
		ReplayDrops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_listener_replay_drops_total",
			Help: "Total listener replay/cap drops by listener and reason.",
		}, []string{"listener", "reason"}),
		WireDrops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_wire_drop_total",
			Help: "Total packets dropped at wire framing/parsing by listener and reason.",
		}, []string{"listener", "reason"}),
		RequestsReceived: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_requests_received_total",
			Help: "Total valid probe requests reflected by listener and protocol (for per-direction loss join).",
		}, []string{"listener", "protocol"}),
		ReplayStateUtil: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "routesight_replay_state_utilization_ratio",
			Help: "Ratio of active anti-replay slab slots to total capacity per listener.",
		}, []string{"listener"}),
		TCPConnDrops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_listener_tcp_conn_drops_total",
			Help: "Total TCP connections dropped at accept by listener and reason.",
		}, []string{"listener", "reason"}),
	}
	if reg != nil {
		reg.MustRegister(m.AuthFailures, m.ReplayDrops, m.WireDrops, m.RequestsReceived, m.ReplayStateUtil, m.TCPConnDrops)
	}
	return m
}

type dirPair struct {
	proto string
	src   uint32
	dst   uint32
}

type signerEntry struct {
	keyID           uint32
	primary         bool
	reqSigner       *wirehmac.Signer
	replySigner     *wirehmac.Signer
	activatesBootNs int64 // 0 means immediately active
	expiresBootNs   int64 // 0 means unbounded
	hasWindow       bool
}

// KeyRing stores pooled zero-alloc directional HMAC signers separated by
// protocol ("udp" vs "tcp-app-ping") and direction (request vs reply),
// enforcing monotonic BootTimeNow() validity windows and grace windows,
// swapped atomically on bundle reload with fail-closed expiry (Decision 3).
type KeyRing struct {
	mu                sync.RWMutex
	byPair            map[dirPair][]signerEntry
	primary           map[dirPair]signerEntry
	inboundSkewGrace  int64 // default 30s
	inboundDriftGrace int64 // default 60s
	totalEntries      int
}

// NewKeyRing builds a KeyRing from bundle KeyEntry protos.
func NewKeyRing(entries []*v1.KeyEntry) *KeyRing {
	kr := &KeyRing{
		inboundSkewGrace:  int64(30 * time.Second),
		inboundDriftGrace: int64(60 * time.Second),
	}
	kr.Replace(entries)
	return kr
}

// SetGraceWindows updates the monotonic inbound skew and drift grace windows.
func (kr *KeyRing) SetGraceWindows(skewGrace, driftGrace time.Duration) {
	kr.mu.Lock()
	if skewGrace > 0 {
		kr.inboundSkewGrace = skewGrace.Nanoseconds()
	}
	if driftGrace > 0 {
		kr.inboundDriftGrace = driftGrace.Nanoseconds()
	}
	kr.mu.Unlock()
}

// Count returns the number of loaded key entries in the ring.
func (kr *KeyRing) Count() int {
	kr.mu.RLock()
	n := kr.totalEntries
	kr.mu.RUnlock()
	return n
}

// KeysInWindow returns how many unique key IDs are currently within their valid
// monotonic window for role ("sender" or "receiver").
func (kr *KeyRing) KeysInWindow(role string) int {
	nowBoot := platform.BootTimeNow().Nanoseconds()
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	seen := make(map[uint32]struct{})
	for _, list := range kr.byPair {
		for _, se := range list {
			if role == "sender" {
				if se.isSenderValid(nowBoot) {
					seen[se.keyID] = struct{}{}
				}
			} else {
				if se.isReceiverValid(nowBoot, kr.inboundSkewGrace, kr.inboundDriftGrace) {
					seen[se.keyID] = struct{}{}
				}
			}
		}
	}
	return len(seen)
}

func (se signerEntry) isSenderValid(nowBoot int64) bool {
	if !se.hasWindow {
		return true
	}
	if se.activatesBootNs > 0 && nowBoot < se.activatesBootNs {
		return false
	}
	if se.expiresBootNs > 0 && nowBoot > se.expiresBootNs {
		return false
	}
	return true
}

func (se signerEntry) isReceiverValid(nowBoot, skewGrace, driftGrace int64) bool {
	if !se.hasWindow {
		return true
	}
	if se.activatesBootNs > 0 && nowBoot+skewGrace < se.activatesBootNs {
		return false
	}
	if se.expiresBootNs > 0 && nowBoot > se.expiresBootNs+driftGrace {
		return false
	}
	return true
}

// Replace atomically swaps all active signers from a newly reconciled bundle.
// Entries missing a distinct 32-byte ReplyPairKey fail closed and are skipped
// (never aliasing the request key as the reply key).
func (kr *KeyRing) Replace(entries []*v1.KeyEntry) {
	nowBoot := platform.BootTimeNow().Nanoseconds()
	byPair := make(map[dirPair][]signerEntry)
	primary := make(map[dirPair]signerEntry)
	var total int

	for _, e := range entries {
		if len(e.GetPairKey()) != 32 || len(e.GetReplyPairKey()) != 32 {
			// Fail closed: both directional pair keys are mandatory.
			continue
		}
		var reqK, repK wirehmac.Key
		copy(reqK[:], e.GetPairKey())
		copy(repK[:], e.GetReplyPairKey())
		reqSigner := wirehmac.NewSigner(reqK)
		repSigner := wirehmac.NewSigner(repK)

		proto := e.GetProtocol()
		if proto == "" {
			proto = ProtoUDP
		}

		se := signerEntry{
			keyID:       e.GetKeyId(),
			primary:     e.GetPrimary(),
			reqSigner:   reqSigner,
			replySigner: repSigner,
		}
		if e.GetActivatesInNs() != 0 || e.GetExpiresInNs() != 0 {
			se.hasWindow = true
			if e.GetActivatesInNs() > 0 {
				se.activatesBootNs = nowBoot + e.GetActivatesInNs()
			}
			if e.GetExpiresInNs() > 0 {
				se.expiresBootNs = nowBoot + e.GetExpiresInNs()
			}
		}

		dp := dirPair{proto: proto, src: e.GetSenderAgentId(), dst: e.GetPeerAgentId()}
		if se.primary {
			byPair[dp] = append([]signerEntry{se}, byPair[dp]...)
			primary[dp] = se
		} else {
			byPair[dp] = append(byPair[dp], se)
		}
		total++
	}
	kr.mu.Lock()
	kr.byPair = byPair
	kr.primary = primary
	kr.totalEntries = total
	kr.mu.Unlock()
}

// VerifyRequest validates an incoming request MAC for (proto, senderID -> peerID)
// across active keys within their monotonic receiver window (plus grace) and
// returns the paired reply-direction Signer on success.
func (kr *KeyRing) VerifyRequest(proto string, senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte) *wirehmac.Signer {
	signer, _ := kr.VerifyRequestDetailed(proto, senderID, peerID, input, tag, platform.BootTimeNow().Nanoseconds())
	return signer
}

// VerifyRequestDetailed validates an incoming request MAC and returns the reason
// on failure ("unknown_sender", "expired_window", "bad_mac"). Zero-alloc hot path.
func (kr *KeyRing) VerifyRequestDetailed(proto string, senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte, nowBootNs int64) (*wirehmac.Signer, string) {
	kr.mu.RLock()
	list := kr.byPair[dirPair{proto: proto, src: senderID, dst: peerID}]
	skewGrace := kr.inboundSkewGrace
	driftGrace := kr.inboundDriftGrace
	kr.mu.RUnlock()
	if len(list) == 0 {
		return nil, "unknown_sender"
	}
	anyInWindow := false
	for i := range list {
		se := list[i]
		if !se.isReceiverValid(nowBootNs, skewGrace, driftGrace) {
			continue
		}
		anyInWindow = true
		if se.reqSigner.Verify16(input, tag) {
			return se.replySigner, ""
		}
	}
	if !anyInWindow {
		return nil, "expired_window"
	}
	return nil, "bad_mac"
}

// VerifyReply validates an incoming reply MAC for (proto, senderID -> peerID)
// using the reply-direction signer across keys within their receiver window.
func (kr *KeyRing) VerifyReply(proto string, senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte) bool {
	nowBootNs := platform.BootTimeNow().Nanoseconds()
	kr.mu.RLock()
	list := kr.byPair[dirPair{proto: proto, src: senderID, dst: peerID}]
	skewGrace := kr.inboundSkewGrace
	driftGrace := kr.inboundDriftGrace
	kr.mu.RUnlock()
	for i := range list {
		se := list[i]
		if !se.isReceiverValid(nowBootNs, skewGrace, driftGrace) {
			continue
		}
		if se.replySigner.Verify16(input, tag) {
			return true
		}
	}
	return false
}

// PrimaryFor returns the active primary (keyID, reqSigner, replySigner, ok)
// for outbound (proto, senderID -> peerID), failing closed if the primary key's
// monotonic validity window has expired (Decision 3).
func (kr *KeyRing) PrimaryFor(proto string, senderID, peerID uint32) (uint32, *wirehmac.Signer, *wirehmac.Signer, bool) {
	nowBoot := platform.BootTimeNow().Nanoseconds()
	kr.mu.RLock()
	dp := dirPair{proto: proto, src: senderID, dst: peerID}
	se, ok := kr.primary[dp]
	if ok && se.isSenderValid(nowBoot) {
		kr.mu.RUnlock()
		return se.keyID, se.reqSigner, se.replySigner, true
	}
	// Fallback to any other active key in window for this pair if primary is pending/expired.
	list := kr.byPair[dp]
	kr.mu.RUnlock()
	for i := range list {
		if list[i].isSenderValid(nowBoot) {
			return list[i].keyID, list[i].reqSigner, list[i].replySigner, true
		}
	}
	return 0, nil, nil, false
}

// ListenerStats exposes atomic listener counters for telemetry and tests.
type ListenerStats struct {
	PacketsReceived  atomic.Uint64
	PacketsReflected atomic.Uint64
	AuthFailures     atomic.Uint64
	ReplayDrops      atomic.Uint64
	WireDrops        atomic.Uint64
}

// ListenerOptions supplies optional host-local security boundaries (such as
// forbidden agent/CP key paths for Named TLS Option isolation) when starting listeners.
type ListenerOptions struct {
	ForbiddenTLSKeyPaths []string
}

// UDPListener implements the Probe 2 (UDP two-way) reflector.
type UDPListener struct {
	spec        *v1.ListenerSpec
	selfAgentID uint32
	keys        *KeyRing
	emitter     *events.Emitter
	acl         *netipx.IPSet
	hmacSlab    *ReplaySlab
	unauthLRU   *UnauthLRU
	conns       []*net.UDPConn
	metrics     *Metrics
	reqRecvCtr  prometheus.Counter
	replayGauge prometheus.Gauge
	Stats       ListenerStats

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartUDPListener binds and starts a Probe 2 UDP reflector (using up to
// min(4, GOMAXPROCS) SO_REUSEPORT workers for explicit ports, 4 MiB socket buffers,
// 65,535 B datagram buffers, MSG_TRUNC handling, and ACL enforcement on auth: none).
func StartUDPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter, m ...*Metrics) (*UDPListener, error) {
	var aclSet *netipx.IPSet
	if spec.GetAuth() != v1.AuthMode_AUTH_MODE_HMAC && len(spec.GetAclSourceCidrs()) > 0 {
		var err error
		aclSet, err = config.CompileACLSet(spec.GetAclSourceCidrs(), nil)
		if err != nil {
			return nil, fmt.Errorf("udp listener %s acl: %w", spec.GetName(), err)
		}
	}

	bind := spec.GetBind()
	if bind == "" {
		bind = "0.0.0.0"
	}
	addrStr := net.JoinHostPort(bind, fmt.Sprintf("%d", spec.GetPort()))
	uaddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return nil, err
	}
	isIPv6 := uaddr.IP != nil && uaddr.IP.To4() == nil

	numWorkers := 1
	if spec.GetPort() > 0 {
		// Multiple SO_REUSEPORT workers on explicit ports (capped at 4).
		if p := runtime.GOMAXPROCS(0); p > 1 {
			numWorkers = p
			if numWorkers > 4 {
				numWorkers = 4
			}
		}
	}

	bindOne := func() (*net.UDPConn, error) {
		lc := net.ListenConfig{
			Control: func(_, _ string, raw syscall.RawConn) error {
				_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
					IPv6:        isIPv6,
					BufferBytes: socketBuffer4MiB,
					RecvPktInfo: true,
					ReusePort:   numWorkers > 1,
				})
				return nil
			},
		}
		pc, err := lc.ListenPacket(parent, "udp", addrStr)
		if err != nil {
			return nil, err
		}
		conn, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, fmt.Errorf("unexpected packet conn type %T", pc)
		}
		return conn, nil
	}

	var conns []*net.UDPConn
	first, err := bindOne()
	if err != nil {
		return nil, fmt.Errorf("udp listener %s bind %s: %w", spec.GetName(), addrStr, err)
	}
	conns = append(conns, first)
	for i := 1; i < numWorkers; i++ {
		c, berr := bindOne()
		if berr != nil {
			// Platform may not support SO_REUSEPORT sharing; fall back cleanly to already bound sockets.
			break
		}
		conns = append(conns, c)
	}

	idleGC := defaultIdleExpiry
	if spec.GetReplayStateIdleGcMs() > 0 {
		idleGC = time.Duration(spec.GetReplayStateIdleGcMs()) * time.Millisecond
	}

	ctx, cancel := context.WithCancel(parent)
	l := &UDPListener{
		spec:        spec,
		selfAgentID: selfAgentID,
		keys:        keys,
		emitter:     emitter,
		acl:         aclSet,
		conns:       conns,
		cancel:      cancel,
	}
	if len(m) > 0 && m[0] != nil {
		l.metrics = m[0]
		l.reqRecvCtr = m[0].RequestsReceived.WithLabelValues(spec.GetName(), ProtoUDP)
		if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			l.replayGauge = m[0].ReplayStateUtil.WithLabelValues(spec.GetName())
		}
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), idleGC)
		if l.replayGauge != nil {
			l.wg.Add(1)
			go func() {
				defer l.wg.Done()
				sweepReplayUtilLoop(ctx, l.hmacSlab, l.replayGauge)
			}()
		}
	} else {
		l.unauthLRU = NewUnauthLRU(defaultUnauthLRU)
	}
	for _, c := range conns {
		l.wg.Add(1)
		go l.serveLoop(ctx, c)
	}
	return l, nil
}

// NewUDPProcessor builds an in-memory UDPListener processor without binding a socket (for unit tests).
func NewUDPProcessor(spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter) *UDPListener {
	var aclSet *netipx.IPSet
	if spec.GetAuth() != v1.AuthMode_AUTH_MODE_HMAC && len(spec.GetAclSourceCidrs()) > 0 {
		aclSet, _ = config.CompileACLSet(spec.GetAclSourceCidrs(), nil)
	}
	l := &UDPListener{
		spec:        spec,
		selfAgentID: selfAgentID,
		keys:        keys,
		emitter:     emitter,
		acl:         aclSet,
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), defaultIdleExpiry)
	} else {
		l.unauthLRU = NewUnauthLRU(defaultUnauthLRU)
	}
	return l
}

// Addr returns the bound UDP address.
func (l *UDPListener) Addr() net.Addr {
	if len(l.conns) == 0 {
		return nil
	}
	return l.conns[0].LocalAddr()
}

// Close stops all UDP reflector workers and closes sockets.
func (l *UDPListener) Close() error {
	if l.cancel != nil {
		l.cancel()
	}
	var firstErr error
	for _, c := range l.conns {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.wg.Wait()
	return firstErr
}

func (l *UDPListener) serveLoop(ctx context.Context, conn *net.UDPConn) {
	defer l.wg.Done()
	buf := make([]byte, udpMaxDatagramBytes)
	oob := make([]byte, 256)
	for {
		n, _, flags, raddr, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		l.Stats.PacketsReceived.Add(1)
		if flags&syscall.MSG_TRUNC != 0 {
			l.incWireDrop("oversize")
			continue
		}
		srcIP := raddr.Addr().Unmap()
		if !srcIP.IsValid() || srcIP.IsMulticast() || srcIP.IsUnspecified() {
			l.incWireDrop("not_unicast")
			continue
		}
		if srcIP.Is4() {
			b4 := srcIP.As4()
			if b4 == [4]byte{255, 255, 255, 255} {
				l.incWireDrop("not_unicast")
				continue
			}
		}
		replyLen, ok := l.ProcessPacket(ctx, buf[:n], srcIP)
		if !ok {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(buf[:replyLen], raddr); err == nil {
			l.Stats.PacketsReflected.Add(1)
			if l.reqRecvCtr != nil {
				l.reqRecvCtr.Inc()
			}
			if l.replayGauge != nil && l.hmacSlab != nil {
				l.replayGauge.Set(l.hmacSlab.Utilization())
			}
		}
	}
}

func (l *UDPListener) incWireDrop(reason string) {
	l.Stats.WireDrops.Add(1)
	if l.metrics != nil {
		l.metrics.WireDrops.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *UDPListener) incAuthFail(reason string) {
	l.Stats.AuthFailures.Add(1)
	if l.metrics != nil {
		l.metrics.AuthFailures.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *UDPListener) incReplayDrop(reason string) {
	l.Stats.ReplayDrops.Add(1)
	if l.metrics != nil {
		l.metrics.ReplayDrops.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
	if l.replayGauge != nil && l.hmacSlab != nil {
		l.replayGauge.Set(l.hmacSlab.Utilization())
	}
}

func sweepReplayUtilLoop(ctx context.Context, slab *ReplaySlab, g prometheus.Gauge) {
	tk := time.NewTicker(30 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			g.Set(slab.SweepIdle(platform.BootTimeNow().Nanoseconds()))
		}
	}
}

// ProcessPacket validates one Probe 2 UDP request in-place and rewrites it into a reply.
// Strictly zero allocations on the valid hot path.
func (l *UDPListener) ProcessPacket(ctx context.Context, pkt []byte, srcIP netip.Addr) (int, bool) {
	rxMonoNs := platform.BootTimeNow().Nanoseconds()
	rxWallNs := time.Now().UnixNano()
	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC

	// Enforce source_cidrs ACL before wire decode on auth: none listeners.
	if !requireHMAC && l.acl != nil && !l.acl.Contains(srcIP) {
		l.incAuthFail("acl_denied")
		return 0, false
	}

	req, err := wire.DecodeProbe2(pkt, requireHMAC)
	if err != nil {
		var de *wire.DropError
		if errors.As(err, &de) {
			l.incWireDrop(string(de.Reason))
			if de.Reason == wire.DropReservedNonzero && l.emitter != nil {
				l.emitter.Emit(ctx, events.ListenerReservedNonzero, map[string]any{
					"listener":  l.spec.GetName(),
					"source_ip": srcIP.String(),
				})
			}
		} else {
			l.incWireDrop("bad_magic")
		}
		return 0, false
	}

	var replySigner *wirehmac.Signer
	if requireHMAC {
		if l.keys == nil || l.selfAgentID == 0 || req.TargetAgentID != l.selfAgentID {
			l.incAuthFail("unknown_sender")
			l.emit(ctx, events.ListenerAuthFail, srcIP, "unknown_sender")
			return 0, false
		}
		s, failReason := l.keys.VerifyRequestDetailed(ProtoUDP, req.SenderAgentID, l.selfAgentID, wire.Probe2MACInput(pkt), req.HMACTag, rxMonoNs)
		if s == nil {
			l.incAuthFail(failReason)
			l.emit(ctx, events.ListenerAuthFail, srcIP, failReason)
			return 0, false
		}
		res := l.hmacSlab.CheckAndAdvance(ReplayKey{
			SenderAgentID: req.SenderAgentID,
			InstanceID:    req.InstanceID,
		}, srcIP, req.Seq, rxMonoNs)
		switch res {
		case ReplayAccept:
		case ReplayPerSourceCap:
			l.incReplayDrop("per_source_cap")
			l.emit(ctx, events.ListenerReplayStatePerSrcCap, srcIP, "per_source_cap")
			return 0, false
		case ReplayTotalCap:
			l.incReplayDrop("total_cap")
			l.emit(ctx, events.ListenerReplayDrop, srcIP, "total_cap")
			return 0, false
		case ReplayBelowWindow:
			l.incReplayDrop("below_window")
			l.emit(ctx, events.ListenerReplayDrop, srcIP, "below_window")
			return 0, false
		default:
			l.incReplayDrop("duplicate")
			l.emit(ctx, events.ListenerReplayDrop, srcIP, "duplicate")
			return 0, false
		}
		replySigner = s
	} else {
		if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID, req.Seq) {
			l.incReplayDrop("duplicate")
			l.emit(ctx, events.ListenerReplayDrop, srcIP, "duplicate")
			return 0, false
		}
	}

	txMonoNs := platform.BootTimeNow().Nanoseconds()
	recv100 := uint32((rxWallNs / 100) & 0xffffffff)
	reflect100 := uint32(0)
	if txMonoNs > rxMonoNs {
		d := (txMonoNs - rxMonoNs) / 100
		if d > 0xffffffff {
			d = 0xffffffff
		}
		reflect100 = uint32(d)
	}
	wire.WriteProbe2ReplyInPlace(pkt, recv100, reflect100, l.selfAgentID, replySigner)
	return len(pkt), true
}

func (l *UDPListener) emit(ctx context.Context, typ events.Type, src netip.Addr, reason string) {
	if l.emitter != nil {
		l.emitter.Emit(ctx, typ, map[string]any{
			"listener":  l.spec.GetName(),
			"source_ip": src.String(),
			"reason":    reason,
		})
	}
}

// TCPListener implements the Probe 3 (TCP app-ping + optional TLS) reflector
// with connection caps, per-source /24 or /48 CIDR caps and rate limiting,
// deferred frame buffer allocation, 30 s stall deadline, 10 m default idle
// timeout, and close-on-first-auth-fail.
type TCPListener struct {
	spec          *v1.ListenerSpec
	selfAgentID   uint32
	keys          *KeyRing
	emitter       *events.Emitter
	acl           *netipx.IPSet
	hmacSlab      *ReplaySlab
	unauthLRU     *UnauthLRU
	ln            net.Listener
	connSem       chan struct{}
	acceptLim     *rate.Limiter
	perSrcRate    rate.Limit
	perSrcBurst   int
	idleTimeout   time.Duration
	perSrcMaxConn int
	srcConnMu     sync.Mutex
	srcConns      map[[16]byte]int
	srcLimiters   map[[16]byte]*rate.Limiter
	metrics       *Metrics
	reqRecvCtr    prometheus.Counter
	replayGauge   prometheus.Gauge
	Stats         ListenerStats

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartTCPListener binds and starts a Probe 3 TCP (or TLS) app-ping reflector.
func StartTCPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter, m ...*Metrics) (*TCPListener, error) {
	return StartTCPListenerWithOptions(parent, spec, selfAgentID, keys, emitter, ListenerOptions{}, m...)
}

// StartTCPListenerWithOptions binds and starts a Probe 3 TCP (or TLS) reflector
// with explicit host-local TLS isolation options.
func StartTCPListenerWithOptions(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter, opts ListenerOptions, m ...*Metrics) (*TCPListener, error) {
	var aclSet *netipx.IPSet
	if spec.GetAuth() != v1.AuthMode_AUTH_MODE_HMAC && len(spec.GetAclSourceCidrs()) > 0 {
		var err error
		aclSet, err = config.CompileACLSet(spec.GetAclSourceCidrs(), nil)
		if err != nil {
			return nil, fmt.Errorf("tcp listener %s acl: %w", spec.GetName(), err)
		}
	}

	bind := spec.GetBind()
	if bind == "" {
		bind = "0.0.0.0"
	}
	addrStr := net.JoinHostPort(bind, fmt.Sprintf("%d", spec.GetPort()))
	rawLn, err := net.Listen("tcp", addrStr)
	if err != nil {
		return nil, fmt.Errorf("tcp listener %s bind %s: %w", spec.GetName(), addrStr, err)
	}

	ln := rawLn
	if spec.GetTlsOption() != "" {
		tlsCfg, terr := tlsutil.ProbeListenerTLSConfigFromOption(
			spec.GetTlsCaPem(),
			spec.GetTlsCertPath(),
			spec.GetTlsKeyPath(),
			opts.ForbiddenTLSKeyPaths,
		)
		if terr != nil {
			_ = rawLn.Close()
			return nil, fmt.Errorf("tcp listener %s tls_option %q: %w", spec.GetName(), spec.GetTlsOption(), terr)
		}
		ln = tls.NewListener(rawLn, tlsCfg)
	}

	maxConns := int(spec.GetMaxConns())
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	perSrcMax := int(spec.GetMaxConnsPerSource())
	if perSrcMax <= 0 {
		perSrcMax = maxConns / 8
		if perSrcMax < 16 {
			perSrcMax = 16
		}
	}
	if perSrcMax > maxConns {
		perSrcMax = maxConns
	}
	idle := time.Duration(spec.GetIdleTimeoutMs()) * time.Millisecond
	if idle <= 0 {
		idle = defaultIdleTime
	}
	perSrcRate := rate.Limit(defaultPerSrcRate)
	if spec.GetTcpPostAcceptRate() > 0 {
		perSrcRate = rate.Limit(spec.GetTcpPostAcceptRate())
	}
	perSrcBurst := defaultPerSrcBurst
	if spec.GetTcpPostAcceptBurst() > 0 {
		perSrcBurst = int(spec.GetTcpPostAcceptBurst())
	}
	idleGC := defaultIdleExpiry
	if spec.GetReplayStateIdleGcMs() > 0 {
		idleGC = time.Duration(spec.GetReplayStateIdleGcMs()) * time.Millisecond
	}

	ctx, cancel := context.WithCancel(parent)
	l := &TCPListener{
		spec:          spec,
		selfAgentID:   selfAgentID,
		keys:          keys,
		emitter:       emitter,
		acl:           aclSet,
		ln:            ln,
		connSem:       make(chan struct{}, maxConns),
		acceptLim:     rate.NewLimiter(rate.Limit(maxConns), maxConns),
		perSrcRate:    perSrcRate,
		perSrcBurst:   perSrcBurst,
		idleTimeout:   idle,
		perSrcMaxConn: perSrcMax,
		srcConns:      make(map[[16]byte]int),
		srcLimiters:   make(map[[16]byte]*rate.Limiter),
		cancel:        cancel,
	}
	if len(m) > 0 && m[0] != nil {
		l.metrics = m[0]
		l.reqRecvCtr = m[0].RequestsReceived.WithLabelValues(spec.GetName(), ProtoTCPAppPing)
		if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			l.replayGauge = m[0].ReplayStateUtil.WithLabelValues(spec.GetName())
		}
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), idleGC)
		if l.replayGauge != nil {
			l.wg.Add(1)
			go func() {
				defer l.wg.Done()
				sweepReplayUtilLoop(ctx, l.hmacSlab, l.replayGauge)
			}()
		}
	} else {
		l.unauthLRU = NewUnauthLRU(defaultUnauthLRU)
	}
	l.wg.Add(1)
	go l.acceptLoop(ctx)
	return l, nil
}

// Addr returns the bound TCP address.
func (l *TCPListener) Addr() net.Addr { return l.ln.Addr() }

// Close stops accepting new TCP connections, unblocks active connections, and waits for exit.
func (l *TCPListener) Close() error {
	l.cancel()
	err := l.ln.Close()
	l.wg.Wait()
	return err
}

func (l *TCPListener) incWireDrop(reason string) {
	l.Stats.WireDrops.Add(1)
	if l.metrics != nil {
		l.metrics.WireDrops.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *TCPListener) incAuthFail(reason string) {
	l.Stats.AuthFailures.Add(1)
	if l.metrics != nil {
		l.metrics.AuthFailures.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *TCPListener) incReplayDrop(reason string) {
	l.Stats.ReplayDrops.Add(1)
	if l.metrics != nil {
		l.metrics.ReplayDrops.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *TCPListener) incConnDrop(reason string) {
	if l.metrics != nil {
		l.metrics.TCPConnDrops.WithLabelValues(l.spec.GetName(), reason).Inc()
	}
}

func (l *TCPListener) allowPerSrcRate(srcBkt [16]byte) bool {
	l.srcConnMu.Lock()
	lim, ok := l.srcLimiters[srcBkt]
	if !ok {
		if len(l.srcLimiters) >= 4096 {
			// Evict stale limiter entries when map grows past bound.
			for k := range l.srcLimiters {
				if l.srcConns[k] == 0 {
					delete(l.srcLimiters, k)
					if len(l.srcLimiters) < 3072 {
						break
					}
				}
			}
		}
		lim = rate.NewLimiter(l.perSrcRate, l.perSrcBurst)
		l.srcLimiters[srcBkt] = lim
	}
	l.srcConnMu.Unlock()
	return lim.Allow()
}

func (l *TCPListener) acceptLoop(ctx context.Context) {
	defer l.wg.Done()
	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !l.acceptLim.Allow() {
			l.incConnDrop("rate_limited")
			_ = conn.Close()
			continue
		}
		var srcIP netip.Addr
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			srcIP, _ = netip.AddrFromSlice(ta.IP)
			srcIP = srcIP.Unmap()
		}
		if !requireHMAC && l.acl != nil && !l.acl.Contains(srcIP) {
			l.incConnDrop("acl_denied")
			_ = conn.Close()
			continue
		}
		srcBkt := srcBucketKey(srcIP)
		if !l.allowPerSrcRate(srcBkt) {
			l.incConnDrop("per_source_rate")
			_ = conn.Close()
			continue
		}
		l.srcConnMu.Lock()
		if l.srcConns[srcBkt] >= l.perSrcMaxConn {
			l.srcConnMu.Unlock()
			l.incConnDrop("per_source_cap")
			_ = conn.Close()
			continue
		}
		l.srcConns[srcBkt]++
		l.srcConnMu.Unlock()

		select {
		case l.connSem <- struct{}{}:
			l.wg.Add(1)
			go l.handleConn(ctx, conn, srcIP, srcBkt)
		default:
			l.releaseSrcConn(srcBkt)
			l.incConnDrop("max_conns")
			_ = conn.Close()
		}
	}
}

func (l *TCPListener) releaseSrcConn(srcBkt [16]byte) {
	l.srcConnMu.Lock()
	if c := l.srcConns[srcBkt]; c <= 1 {
		delete(l.srcConns, srcBkt)
	} else {
		l.srcConns[srcBkt] = c - 1
	}
	l.srcConnMu.Unlock()
}

func (l *TCPListener) handleConn(ctx context.Context, conn net.Conn, srcIP netip.Addr, srcBkt [16]byte) {
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		_ = conn.Close()
		l.releaseSrcConn(srcBkt)
		<-l.connSem
		l.wg.Done()
	}()

	if tc, ok := conn.(*net.TCPConn); ok {
		if raw, err := tc.SyscallConn(); err == nil {
			_, _ = platform.SetTCPUserTimeout(raw, tcpStallDeadline)
		}
	} else if tlsConn, ok := conn.(*tls.Conn); ok {
		if tc, ok := tlsConn.NetConn().(*net.TCPConn); ok {
			if raw, err := tc.SyscallConn(); err == nil {
				_, _ = platform.SetTCPUserTimeout(raw, tcpStallDeadline)
			}
		}
	}

	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	var hdr [2]byte
	// Defer frame buffer allocations until after the first 2-byte length header
	// passes wire.ValidateProbe3Len so idle/garbage sockets allocate nothing.
	var bodyBuf []byte
	var frameOut []byte

	for {
		_ = conn.SetReadDeadline(time.Now().Add(l.idleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		hr := cursor.NewReader(hdr[:])
		frameLen, err := hr.ReadUint16()
		if err != nil {
			return
		}
		if err := wire.ValidateProbe3Len(frameLen, requireHMAC); err != nil {
			var de *wire.DropError
			if errors.As(err, &de) {
				l.incWireDrop(string(de.Reason))
			} else {
				l.incWireDrop("oversize")
			}
			return
		}
		if bodyBuf == nil {
			bodyBuf = make([]byte, wire.Probe3MaxLen)
			frameOut = make([]byte, 2+wire.Probe3MaxLen)
		}
		body := bodyBuf[:frameLen]
		_ = conn.SetReadDeadline(time.Now().Add(tcpStallDeadline))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		l.Stats.PacketsReceived.Add(1)

		rxNs := platform.BootTimeNow().Nanoseconds()
		req, err := wire.DecodeProbe3Body(body, requireHMAC)
		if err != nil {
			var de *wire.DropError
			if errors.As(err, &de) {
				l.incWireDrop(string(de.Reason))
			} else {
				l.incWireDrop("bad_magic")
			}
			return
		}

		var replySigner *wirehmac.Signer
		if requireHMAC {
			if l.keys == nil || l.selfAgentID == 0 || req.TargetAgentID != l.selfAgentID {
				l.incAuthFail("unknown_sender")
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerAuthFail, map[string]any{"listener": l.spec.GetName(), "source_ip": srcIP.String(), "reason": "unknown_sender"})
				}
				return
			}
			s, failReason := l.keys.VerifyRequestDetailed(ProtoTCPAppPing, req.SenderAgentID, l.selfAgentID, wire.Probe3MACInput(body), req.HMACTag, rxNs)
			if s == nil {
				l.incAuthFail(failReason)
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerAuthFail, map[string]any{"listener": l.spec.GetName(), "source_ip": srcIP.String(), "reason": failReason})
				}
				return // close immediately on first auth failure
			}
			res := l.hmacSlab.CheckAndAdvance(ReplayKey{
				SenderAgentID: req.SenderAgentID,
				InstanceID:    req.InstanceID,
			}, srcIP, req.Seq, rxNs)
			if res != ReplayAccept {
				reason := "duplicate"
				switch res {
				case ReplayBelowWindow:
					reason = "below_window"
				case ReplayPerSourceCap:
					reason = "per_source_cap"
				case ReplayTotalCap:
					reason = "total_cap"
				}
				l.incReplayDrop(reason)
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerReplayDrop, map[string]any{"listener": l.spec.GetName(), "source_ip": srcIP.String(), "reason": reason})
				}
				return
			}
			replySigner = s
		} else {
			if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID, req.Seq) {
				l.incReplayDrop("duplicate")
				return
			}
		}

		wire.WriteProbe3ReplyBodyInPlace(body, l.selfAgentID, time.Now().UnixNano(), replySigner)
		fw := cursor.NewWriter(frameOut[:2])
		_ = fw.WriteUint16(frameLen)
		copy(frameOut[2:2+frameLen], body)
		_ = conn.SetWriteDeadline(time.Now().Add(tcpStallDeadline))
		if _, err := conn.Write(frameOut[:2+frameLen]); err != nil {
			return
		}
		l.Stats.PacketsReflected.Add(1)
		if l.reqRecvCtr != nil {
			l.reqRecvCtr.Inc()
		}
		if l.replayGauge != nil && l.hmacSlab != nil {
			l.replayGauge.Set(l.hmacSlab.Utilization())
		}
		if ctx.Err() != nil {
			return
		}
	}
}
