package listeners

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
)

const (
	tcpStallDeadline = 30 * time.Second
	defaultMaxConns  = 1024
	defaultIdleTime  = 60 * time.Second
)

const (
	ProtoUDP        = "udp"
	ProtoTCPAppPing = "tcp-app-ping"
)

// Metrics holds Prometheus listener counters & gauges matching dashboards/alerts/routesight.yaml.
type Metrics struct {
	AuthFailures     *prometheus.CounterVec
	ReplayDrops      *prometheus.CounterVec
	RequestsReceived *prometheus.CounterVec
	ReplayStateUtil  *prometheus.GaugeVec
}

// NewMetrics registers listener auth-failure, replay-drop, request-received, and replay-utilization metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		AuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_listener_auth_failures_total",
			Help: "Total listener HMAC authentication failures by listener.",
		}, []string{"listener"}),
		ReplayDrops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_listener_replay_drops_total",
			Help: "Total listener replay/cap drops by listener.",
		}, []string{"listener"}),
		RequestsReceived: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "routesight_requests_received_total",
			Help: "Total valid probe requests reflected by listener and protocol (for per-direction loss join).",
		}, []string{"listener", "protocol"}),
		ReplayStateUtil: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "routesight_replay_state_utilization_ratio",
			Help: "Ratio of active anti-replay slab slots to total capacity per listener.",
		}, []string{"listener"}),
	}
	if reg != nil {
		reg.MustRegister(m.AuthFailures, m.ReplayDrops, m.RequestsReceived, m.ReplayStateUtil)
	}
	return m
}

type dirPair struct {
	proto string
	src   uint32
	dst   uint32
}

type signerEntry struct {
	keyID       uint32
	primary     bool
	reqSigner   *wirehmac.Signer
	replySigner *wirehmac.Signer
}

// KeyRing stores pooled zero-alloc directional HMAC signers separated by
// protocol ("udp" vs "tcp-app-ping") and direction (request vs reply),
// swapped atomically on bundle reload with 2-generation overlap.
type KeyRing struct {
	mu      sync.RWMutex
	byPair  map[dirPair][]signerEntry
	primary map[dirPair]signerEntry
}

// NewKeyRing builds a KeyRing from bundle KeyEntry protos.
func NewKeyRing(entries []*v1.KeyEntry) *KeyRing {
	kr := &KeyRing{}
	kr.Replace(entries)
	return kr
}

// Replace atomically swaps all active signers from a newly reconciled bundle.
func (kr *KeyRing) Replace(entries []*v1.KeyEntry) {
	byPair := make(map[dirPair][]signerEntry)
	primary := make(map[dirPair]signerEntry)
	for _, e := range entries {
		if len(e.GetPairKey()) != 32 {
			continue
		}
		var reqK wirehmac.Key
		copy(reqK[:], e.GetPairKey())
		reqSigner := wirehmac.NewSigner(reqK)

		repSigner := reqSigner
		if len(e.GetReplyPairKey()) == 32 {
			var repK wirehmac.Key
			copy(repK[:], e.GetReplyPairKey())
			repSigner = wirehmac.NewSigner(repK)
		}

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
		dp := dirPair{proto: proto, src: e.GetSenderAgentId(), dst: e.GetPeerAgentId()}
		if se.primary {
			byPair[dp] = append([]signerEntry{se}, byPair[dp]...)
			primary[dp] = se
		} else {
			byPair[dp] = append(byPair[dp], se)
		}
	}
	kr.mu.Lock()
	kr.byPair = byPair
	kr.primary = primary
	kr.mu.Unlock()
}

// VerifyRequest validates an incoming request MAC for (proto, senderID -> peerID)
// across active (primary + optional secondary) keys and returns the paired
// reply-direction Signer on success.
func (kr *KeyRing) VerifyRequest(proto string, senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte) *wirehmac.Signer {
	kr.mu.RLock()
	list := kr.byPair[dirPair{proto: proto, src: senderID, dst: peerID}]
	kr.mu.RUnlock()
	for _, se := range list {
		if se.reqSigner.Verify16(input, tag) {
			return se.replySigner
		}
	}
	return nil
}

// VerifyReply validates an incoming reply MAC for (proto, senderID -> peerID)
// using the reply-direction signer across active (primary + optional secondary) keys.
func (kr *KeyRing) VerifyReply(proto string, senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte) bool {
	kr.mu.RLock()
	list := kr.byPair[dirPair{proto: proto, src: senderID, dst: peerID}]
	kr.mu.RUnlock()
	for _, se := range list {
		if se.replySigner.Verify16(input, tag) {
			return true
		}
	}
	return false
}

// PrimaryFor returns the active primary (keyID, reqSigner, replySigner, ok)
// for outbound (proto, senderID -> peerID).
func (kr *KeyRing) PrimaryFor(proto string, senderID, peerID uint32) (uint32, *wirehmac.Signer, *wirehmac.Signer, bool) {
	kr.mu.RLock()
	se, ok := kr.primary[dirPair{proto: proto, src: senderID, dst: peerID}]
	kr.mu.RUnlock()
	return se.keyID, se.reqSigner, se.replySigner, ok
}

// ListenerStats exposes atomic listener counters for telemetry and tests.
type ListenerStats struct {
	PacketsReceived  atomic.Uint64
	PacketsReflected atomic.Uint64
	AuthFailures     atomic.Uint64
	ReplayDrops      atomic.Uint64
}

// UDPListener implements the Probe 2 (UDP two-way) reflector.
type UDPListener struct {
	spec            *v1.ListenerSpec
	selfAgentID     uint32
	keys            *KeyRing
	emitter         *events.Emitter
	hmacSlab        *ReplaySlab
	unauthLRU       *UnauthLRU
	conn            *net.UDPConn
	authFailCtr     prometheus.Counter
	replayCtr       prometheus.Counter
	reqRecvCtr      prometheus.Counter
	replayUtilGauge prometheus.Gauge
	Stats           ListenerStats

	cancel context.CancelFunc
	done   chan struct{}
}

// StartUDPListener binds and starts a Probe 2 UDP reflector.
func StartUDPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter, m ...*Metrics) (*UDPListener, error) {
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
	lc := net.ListenConfig{
		Control: func(_, _ string, raw syscall.RawConn) error {
			// Apply SO_REUSEPORT before bind().
			_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
				IPv6:        isIPv6,
				BufferBytes: 2 * 1024 * 1024,
				RecvPktInfo: true,
				ReusePort:   true,
			})
			return nil
		},
	}
	pc, err := lc.ListenPacket(parent, "udp", addrStr)
	if err != nil {
		return nil, fmt.Errorf("udp listener %s bind %s: %w", spec.GetName(), addrStr, err)
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("udp listener %s: unexpected packet conn type %T", spec.GetName(), pc)
	}

	ctx, cancel := context.WithCancel(parent)
	l := &UDPListener{
		spec:        spec,
		selfAgentID: selfAgentID,
		keys:        keys,
		emitter:     emitter,
		conn:        conn,
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	if len(m) > 0 && m[0] != nil {
		l.authFailCtr = m[0].AuthFailures.WithLabelValues(spec.GetName())
		l.replayCtr = m[0].ReplayDrops.WithLabelValues(spec.GetName())
		l.reqRecvCtr = m[0].RequestsReceived.WithLabelValues(spec.GetName(), ProtoUDP)
		if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			l.replayUtilGauge = m[0].ReplayStateUtil.WithLabelValues(spec.GetName())
		}
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), defaultIdleExpiry)
		if l.replayUtilGauge != nil {
			go sweepReplayUtilLoop(ctx, l.hmacSlab, l.replayUtilGauge)
		}
	} else {
		l.unauthLRU = NewUnauthLRU(defaultUnauthLRU)
	}
	go l.serveLoop(ctx)
	return l, nil
}

// NewUDPProcessor builds an in-memory UDPListener processor without binding a socket (for unit tests).
func NewUDPProcessor(spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter) *UDPListener {
	l := &UDPListener{
		spec:        spec,
		selfAgentID: selfAgentID,
		keys:        keys,
		emitter:     emitter,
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
	if l.conn == nil {
		return nil
	}
	return l.conn.LocalAddr()
}

// Close stops the UDP reflector and closes its socket.
func (l *UDPListener) Close() error {
	if l.cancel != nil {
		l.cancel()
	}
	if l.conn == nil {
		return nil
	}
	err := l.conn.Close()
	<-l.done
	return err
}

func (l *UDPListener) serveLoop(ctx context.Context) {
	defer close(l.done)
	buf := make([]byte, 2048)
	for {
		n, raddr, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		l.Stats.PacketsReceived.Add(1)
		srcIP := raddr.Addr().Unmap()
		if !srcIP.IsValid() || srcIP.IsMulticast() || srcIP.IsUnspecified() {
			continue
		}
		replyLen, ok := l.ProcessPacket(ctx, buf[:n], srcIP)
		if !ok {
			continue
		}
		if _, err := l.conn.WriteToUDPAddrPort(buf[:replyLen], raddr); err == nil {
			l.Stats.PacketsReflected.Add(1)
			if l.reqRecvCtr != nil {
				l.reqRecvCtr.Inc()
			}
			if l.replayUtilGauge != nil && l.hmacSlab != nil {
				l.replayUtilGauge.Set(l.hmacSlab.Utilization())
			}
		}
	}
}

func (l *UDPListener) incAuthFail() {
	l.Stats.AuthFailures.Add(1)
	if l.authFailCtr != nil {
		l.authFailCtr.Inc()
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

func (l *UDPListener) incReplayDrop() {
	l.Stats.ReplayDrops.Add(1)
	if l.replayCtr != nil {
		l.replayCtr.Inc()
	}
	if l.replayUtilGauge != nil && l.hmacSlab != nil {
		l.replayUtilGauge.Set(l.hmacSlab.Utilization())
	}
}

// ProcessPacket validates one Probe 2 UDP request in-place and rewrites it into a reply.
func (l *UDPListener) ProcessPacket(ctx context.Context, pkt []byte, srcIP netip.Addr) (int, bool) {
	rxMonoNs := platform.BootTimeNow().Nanoseconds()
	rxWallNs := time.Now().UnixNano()
	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	req, err := wire.DecodeProbe2(pkt, requireHMAC)
	if err != nil {
		var de *wire.DropError
		if errors.As(err, &de) && de.Reason == wire.DropReservedNonzero && l.emitter != nil {
			l.emitter.Emit(ctx, events.ListenerReservedNonzero, map[string]any{"listener": l.spec.GetName(), "src": srcIP.String()})
		}
		return 0, false
	}

	var replySigner *wirehmac.Signer
	if requireHMAC {
		if l.keys == nil || l.selfAgentID == 0 || req.TargetAgentID != l.selfAgentID {
			l.incAuthFail()
			l.emit(ctx, events.ListenerAuthFail, srcIP)
			return 0, false
		}
		s := l.keys.VerifyRequest(ProtoUDP, req.SenderAgentID, l.selfAgentID, wire.Probe2MACInput(pkt), req.HMACTag)
		if s == nil {
			l.incAuthFail()
			l.emit(ctx, events.ListenerAuthFail, srcIP)
			return 0, false
		}
		res := l.hmacSlab.CheckAndAdvance(ReplayKey{
			SenderAgentID: req.SenderAgentID,
			InstanceID:    req.InstanceID,
		}, srcIP, req.Seq, rxMonoNs)
		switch res {
		case ReplayAccept:
		case ReplayPerSourceCap:
			l.incReplayDrop()
			l.emit(ctx, events.ListenerReplayStatePerSrcCap, srcIP)
			return 0, false
		default:
			l.incReplayDrop()
			l.emit(ctx, events.ListenerReplayDrop, srcIP)
			return 0, false
		}
		replySigner = s
	} else {
		if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID, req.Seq) {
			l.incReplayDrop()
			l.emit(ctx, events.ListenerReplayDrop, srcIP)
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

func (l *UDPListener) emit(ctx context.Context, typ events.Type, src netip.Addr) {
	if l.emitter != nil {
		l.emitter.Emit(ctx, typ, map[string]any{"listener": l.spec.GetName(), "src": src.String()})
	}
}

// TCPListener implements the Probe 3 (TCP app-ping) reflector with connection caps,
// per-source CIDR caps, post-accept rate limiting, 30 s stall deadline, idle timeout,
// and close-on-first-auth-fail.
type TCPListener struct {
	spec            *v1.ListenerSpec
	selfAgentID     uint32
	keys            *KeyRing
	emitter         *events.Emitter
	hmacSlab        *ReplaySlab
	unauthLRU       *UnauthLRU
	ln              net.Listener
	connSem         chan struct{}
	acceptLim       *rate.Limiter
	idleTimeout     time.Duration
	perSrcMaxConn   int
	srcConnMu       sync.Mutex
	srcConns        map[[16]byte]int
	authFailCtr     prometheus.Counter
	replayCtr       prometheus.Counter
	reqRecvCtr      prometheus.Counter
	replayUtilGauge prometheus.Gauge
	Stats           ListenerStats

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartTCPListener binds and starts a Probe 3 TCP app-ping reflector.
func StartTCPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter, m ...*Metrics) (*TCPListener, error) {
	bind := spec.GetBind()
	if bind == "" {
		bind = "0.0.0.0"
	}
	addrStr := net.JoinHostPort(bind, fmt.Sprintf("%d", spec.GetPort()))
	ln, err := net.Listen("tcp", addrStr)
	if err != nil {
		return nil, fmt.Errorf("tcp listener %s bind %s: %w", spec.GetName(), addrStr, err)
	}
	maxConns := int(spec.GetMaxConns())
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	perSrcMax := maxConns / 8
	if perSrcMax < 16 {
		perSrcMax = 16
	}
	if perSrcMax > maxConns {
		perSrcMax = maxConns
	}
	idle := time.Duration(spec.GetIdleTimeoutMs()) * time.Millisecond
	if idle <= 0 {
		idle = defaultIdleTime
	}

	ctx, cancel := context.WithCancel(parent)
	l := &TCPListener{
		spec:          spec,
		selfAgentID:   selfAgentID,
		keys:          keys,
		emitter:       emitter,
		ln:            ln,
		connSem:       make(chan struct{}, maxConns),
		acceptLim:     rate.NewLimiter(rate.Limit(maxConns), maxConns),
		idleTimeout:   idle,
		perSrcMaxConn: perSrcMax,
		srcConns:      make(map[[16]byte]int),
		cancel:        cancel,
	}
	if len(m) > 0 && m[0] != nil {
		l.authFailCtr = m[0].AuthFailures.WithLabelValues(spec.GetName())
		l.replayCtr = m[0].ReplayDrops.WithLabelValues(spec.GetName())
		l.reqRecvCtr = m[0].RequestsReceived.WithLabelValues(spec.GetName(), ProtoTCPAppPing)
		if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
			l.replayUtilGauge = m[0].ReplayStateUtil.WithLabelValues(spec.GetName())
		}
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), defaultIdleExpiry)
		if l.replayUtilGauge != nil {
			go sweepReplayUtilLoop(ctx, l.hmacSlab, l.replayUtilGauge)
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

func (l *TCPListener) incAuthFail() {
	l.Stats.AuthFailures.Add(1)
	if l.authFailCtr != nil {
		l.authFailCtr.Inc()
	}
}

func (l *TCPListener) incReplayDrop() {
	l.Stats.ReplayDrops.Add(1)
	if l.replayCtr != nil {
		l.replayCtr.Inc()
	}
}

func (l *TCPListener) acceptLoop(ctx context.Context) {
	defer l.wg.Done()
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !l.acceptLim.Allow() {
			_ = conn.Close()
			continue
		}
		var srcIP netip.Addr
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			srcIP, _ = netip.AddrFromSlice(ta.IP)
			srcIP = srcIP.Unmap()
		}
		srcBkt := srcBucketKey(srcIP)
		l.srcConnMu.Lock()
		if l.srcConns[srcBkt] >= l.perSrcMaxConn {
			l.srcConnMu.Unlock()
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
	// Immediately close conn when listener ctx cancels so Close() never stalls on idleTimeout.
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
	}

	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	var hdr [2]byte
	bodyBuf := make([]byte, wire.Probe3MaxLen)
	frameOut := make([]byte, 2+wire.Probe3MaxLen)

	for {
		// Use configured idleTimeout between frames; use tcpStallDeadline mid-frame.
		_ = conn.SetReadDeadline(time.Now().Add(l.idleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint16(hdr[:])
		if err := wire.ValidateProbe3Len(frameLen, requireHMAC); err != nil {
			l.incAuthFail()
			return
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
			l.incAuthFail()
			return
		}

		var replySigner *wirehmac.Signer
		if requireHMAC {
			if l.keys == nil || l.selfAgentID == 0 || req.TargetAgentID != l.selfAgentID {
				l.incAuthFail()
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerAuthFail, map[string]any{"listener": l.spec.GetName(), "src": srcIP.String()})
				}
				return
			}
			s := l.keys.VerifyRequest(ProtoTCPAppPing, req.SenderAgentID, l.selfAgentID, wire.Probe3MACInput(body), req.HMACTag)
			if s == nil {
				l.incAuthFail()
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerAuthFail, map[string]any{"listener": l.spec.GetName(), "src": srcIP.String()})
				}
				return // close immediately on first auth failure
			}
			if l.hmacSlab.CheckAndAdvance(ReplayKey{
				SenderAgentID: req.SenderAgentID,
				InstanceID:    req.InstanceID,
			}, srcIP, req.Seq, rxNs) != ReplayAccept {
				l.incReplayDrop()
				if l.emitter != nil {
					l.emitter.Emit(ctx, events.ListenerReplayDrop, map[string]any{"listener": l.spec.GetName(), "src": srcIP.String()})
				}
				return
			}
			replySigner = s
		} else {
			if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID, req.Seq) {
				l.incReplayDrop()
				return
			}
		}

		wire.WriteProbe3ReplyBodyInPlace(body, l.selfAgentID, time.Now().UnixNano(), replySigner)
		binary.BigEndian.PutUint16(frameOut[:2], frameLen)
		copy(frameOut[2:2+frameLen], body)
		_ = conn.SetWriteDeadline(time.Now().Add(tcpStallDeadline))
		if _, err := conn.Write(frameOut[:2+frameLen]); err != nil {
			return
		}
		l.Stats.PacketsReflected.Add(1)
		if l.reqRecvCtr != nil {
			l.reqRecvCtr.Inc()
		}
		if l.replayUtilGauge != nil && l.hmacSlab != nil {
			l.replayUtilGauge.Set(l.hmacSlab.Utilization())
		}
		if ctx.Err() != nil {
			return
		}
	}
}
