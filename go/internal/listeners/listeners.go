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
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/wire"
	"golang.org/x/time/rate"
)

const (
	tcpStallDeadline = 30 * time.Second
	defaultMaxConns  = 1024
	defaultIdleTime  = 60 * time.Second
)

type dirPair struct {
	src uint32
	dst uint32
}

type signerEntry struct {
	keyID   uint32
	primary bool
	signer  *wirehmac.Signer
}

// KeyRing stores pooled zero-alloc HMAC signers swapped atomically on bundle reload.
// Supports 2-generation overlap (trying primary first, then secondary).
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
		var k wirehmac.Key
		copy(k[:], e.GetPairKey())
		se := signerEntry{
			keyID:   e.GetKeyId(),
			primary: e.GetPrimary(),
			signer:  wirehmac.NewSigner(k),
		}
		dp := dirPair{src: e.GetSenderAgentId(), dst: e.GetPeerAgentId()}
		if se.primary {
			// Put primary first for fast-path verification.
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

// Verify tries the active (primary + optional secondary) signers for (senderID, peerID)
// and returns the matching Signer if valid.
func (kr *KeyRing) Verify(senderID, peerID uint32, input []byte, tag [wirehmac.TagSize]byte) *wirehmac.Signer {
	kr.mu.RLock()
	list := kr.byPair[dirPair{src: senderID, dst: peerID}]
	kr.mu.RUnlock()
	for _, se := range list {
		if se.signer.Verify16(input, tag) {
			return se.signer
		}
	}
	return nil
}

// PrimaryFor returns the active primary (keyID, Signer) for outbound (senderID -> peerID).
func (kr *KeyRing) PrimaryFor(senderID, peerID uint32) (uint32, *wirehmac.Signer, bool) {
	kr.mu.RLock()
	se, ok := kr.primary[dirPair{src: senderID, dst: peerID}]
	kr.mu.RUnlock()
	return se.keyID, se.signer, ok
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
	spec        *v1.ListenerSpec
	selfAgentID uint32
	keys        *KeyRing
	emitter     *events.Emitter
	hmacSlab    *ReplaySlab
	unauthLRU   *UnauthLRU
	conn        *net.UDPConn
	Stats       ListenerStats

	cancel context.CancelFunc
	done   chan struct{}
}

// StartUDPListener binds and starts a Probe 2 UDP reflector.
func StartUDPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter) (*UDPListener, error) {
	bind := spec.GetBind()
	if bind == "" {
		bind = "0.0.0.0"
	}
	addrStr := net.JoinHostPort(bind, fmt.Sprintf("%d", spec.GetPort()))
	uaddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, fmt.Errorf("udp listener %s bind %s: %w", spec.GetName(), addrStr, err)
	}
	if raw, err := conn.SyscallConn(); err == nil {
		_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
			IPv6:        uaddr.IP.To4() == nil,
			BufferBytes: 2 * 1024 * 1024,
			RecvPktInfo: true,
			ReusePort:   true,
		})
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
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), defaultIdleExpiry)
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
		}
	}
}

// ProcessPacket validates one Probe 2 UDP request in-place and rewrites it into a reply.
func (l *UDPListener) ProcessPacket(ctx context.Context, pkt []byte, srcIP netip.Addr) (int, bool) {
	rxNs := platform.BootTimeNow().Nanoseconds()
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
		if l.keys == nil {
			l.Stats.AuthFailures.Add(1)
			l.emit(ctx, events.ListenerAuthFail, srcIP)
			return 0, false
		}
		s := l.keys.Verify(req.SenderAgentID, l.selfAgentID, wire.Probe2MACInput(pkt), req.HMACTag)
		if s == nil {
			l.Stats.AuthFailures.Add(1)
			l.emit(ctx, events.ListenerAuthFail, srcIP)
			return 0, false
		}
		res := l.hmacSlab.CheckAndAdvance(ReplayKey{
			SenderAgentID: req.SenderAgentID,
			InstanceID:    req.InstanceID.Lo32(),
		}, srcIP, req.Seq, rxNs)
		switch res {
		case ReplayAccept:
		case ReplayPerSourceCap:
			l.Stats.ReplayDrops.Add(1)
			l.emit(ctx, events.ListenerReplayStatePerSrcCap, srcIP)
			return 0, false
		default:
			l.Stats.ReplayDrops.Add(1)
			l.emit(ctx, events.ListenerReplayDrop, srcIP)
			return 0, false
		}
		replySigner = s
	} else {
		if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID.Lo32(), req.Seq) {
			l.Stats.ReplayDrops.Add(1)
			l.emit(ctx, events.ListenerReplayDrop, srcIP)
			return 0, false
		}
	}

	txNs := platform.BootTimeNow().Nanoseconds()
	recv100 := uint32((rxNs / 100) & 0xffffffff)
	reflect100 := uint32(0)
	if txNs > rxNs {
		d := (txNs - rxNs) / 100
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
// post-accept rate limiting, 30 s stall deadline, idle timeout, and close-on-first-auth-fail.
type TCPListener struct {
	spec        *v1.ListenerSpec
	selfAgentID uint32
	keys        *KeyRing
	emitter     *events.Emitter
	hmacSlab    *ReplaySlab
	unauthLRU   *UnauthLRU
	ln          net.Listener
	connSem     chan struct{}
	acceptLim   *rate.Limiter
	idleTimeout time.Duration
	Stats       ListenerStats

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartTCPListener binds and starts a Probe 3 TCP app-ping reflector.
func StartTCPListener(parent context.Context, spec *v1.ListenerSpec, selfAgentID uint32, keys *KeyRing, emitter *events.Emitter) (*TCPListener, error) {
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
	idle := time.Duration(spec.GetIdleTimeoutMs()) * time.Millisecond
	if idle <= 0 {
		idle = defaultIdleTime
	}

	ctx, cancel := context.WithCancel(parent)
	l := &TCPListener{
		spec:        spec,
		selfAgentID: selfAgentID,
		keys:        keys,
		emitter:     emitter,
		ln:          ln,
		connSem:     make(chan struct{}, maxConns),
		acceptLim:   rate.NewLimiter(rate.Limit(maxConns), maxConns),
		idleTimeout: idle,
		cancel:      cancel,
	}
	if spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC {
		l.hmacSlab = NewReplaySlab(int(spec.GetReplayStateTotal()), int(spec.GetReplayStatePerSource()), defaultIdleExpiry)
	} else {
		l.unauthLRU = NewUnauthLRU(defaultUnauthLRU)
	}
	l.wg.Add(1)
	go l.acceptLoop(ctx)
	return l, nil
}

// Addr returns the bound TCP address.
func (l *TCPListener) Addr() net.Addr { return l.ln.Addr() }

// Close stops accepting new TCP connections and waits for active handlers to exit.
func (l *TCPListener) Close() error {
	l.cancel()
	err := l.ln.Close()
	l.wg.Wait()
	return err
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
		select {
		case l.connSem <- struct{}{}:
			l.wg.Add(1)
			go l.handleConn(ctx, conn)
		default:
			_ = conn.Close()
		}
	}
}

func (l *TCPListener) handleConn(ctx context.Context, conn net.Conn) {
	defer func() {
		_ = conn.Close()
		<-l.connSem
		l.wg.Done()
	}()
	var srcIP netip.Addr
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP, _ = netip.AddrFromSlice(ta.IP)
		srcIP = srcIP.Unmap()
	}

	requireHMAC := l.spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	var hdr [2]byte
	bodyBuf := make([]byte, wire.Probe3MaxLen)
	frameOut := make([]byte, 2+wire.Probe3MaxLen)

	for {
		dl := l.idleTimeout
		if dl > tcpStallDeadline {
			dl = tcpStallDeadline
		}
		_ = conn.SetReadDeadline(time.Now().Add(dl))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint16(hdr[:])
		if err := wire.ValidateProbe3Len(frameLen, requireHMAC); err != nil {
			l.Stats.AuthFailures.Add(1)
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
			l.Stats.AuthFailures.Add(1)
			return
		}

		var signer *wirehmac.Signer
		if requireHMAC {
			if l.keys == nil {
				l.Stats.AuthFailures.Add(1)
				return
			}
			s := l.keys.Verify(req.SenderAgentID, l.selfAgentID, wire.Probe3MACInput(body), req.HMACTag)
			if s == nil {
				l.Stats.AuthFailures.Add(1)
				return // close immediately on first auth failure
			}
			if l.hmacSlab.CheckAndAdvance(ReplayKey{
				SenderAgentID: req.SenderAgentID,
				InstanceID:    req.InstanceID.Lo32(),
			}, srcIP, req.Seq, rxNs) != ReplayAccept {
				l.Stats.ReplayDrops.Add(1)
				return
			}
			signer = s
		} else {
			if !l.unauthLRU.CheckAndAdvance(srcIP, req.InstanceID.Lo32(), req.Seq) {
				l.Stats.ReplayDrops.Add(1)
				return
			}
		}

		wire.WriteProbe3ReplyBodyInPlace(body, l.selfAgentID, platform.BootTimeNow().Nanoseconds(), signer)
		binary.BigEndian.PutUint16(frameOut[:2], frameLen)
		copy(frameOut[2:2+frameLen], body)
		_ = conn.SetWriteDeadline(time.Now().Add(tcpStallDeadline))
		if _, err := conn.Write(frameOut[:2+frameLen]); err != nil {
			return
		}
		l.Stats.PacketsReflected.Add(1)
		if ctx.Err() != nil {
			return
		}
	}
}
