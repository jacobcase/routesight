package probes

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/icmperr"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/jacobcase/routesight/go/internal/wire/cursor"
)

// RunEnv supplies shared agent runtime dependencies to probe executions.
type RunEnv struct {
	SelfAgentID          uint32
	SenderState          *SenderState
	KeyRing              *listeners.KeyRing
	Demuxer              *icmperr.Demuxer
	Emitter              *events.Emitter
	TLSClient            *tls.Config
	TCPConn              *TCPPersistentConn // optional persistent connection state for Probe 3
	ForbiddenTLSKeyPaths []string
	ChainID              string
}

// TCPPersistentConn holds a long-lived Probe 3 TCP/TLS connection with
// connection_max_lifetime rotation and kernel retransmit tracking.
type TCPPersistentConn struct {
	mu             sync.Mutex
	rawConn        net.Conn
	ioConn         net.Conn
	dst            netip.Addr
	port           uint32
	expiresAt      time.Time
	lastRetransmit uint64
}

// Close tears down any active persistent Probe 3 connection.
func (p *TCPPersistentConn) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.ioConn != nil {
		_ = p.ioConn.Close()
	} else if p.rawConn != nil {
		_ = p.rawConn.Close()
	}
	p.ioConn = nil
	p.rawConn = nil
	p.mu.Unlock()
}

func familyForAddr(dst netip.Addr) string {
	if dst.Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// RunOnce executes one measurement cycle of spec against resolved target IP dst.
func RunOnce(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, owd *OWDTracker) Outcome {
	nowNs := platform.BootTimeNow().Nanoseconds()
	fam := familyForAddr(dst)
	base := Outcome{
		ProbeName:   spec.GetProbeName(),
		TargetName:  spec.GetTargetName(),
		Family:      fam,
		DstAddr:     dst,
		TimestampNs: nowNs,
	}
	timeout := time.Duration(spec.GetTimeoutMs()) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var salt [32]byte
	if env.SenderState != nil {
		salt = env.SenderState.Salt()
	}
	instID := wire.DeriveInstanceID(salt, env.SelfAgentID,
		FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), fam))

	switch spec.GetType() {
	case v1.ProbeType_PROBE_TYPE_ICMP:
		return runICMP(pctx, env, spec, dst, instID, base)
	case v1.ProbeType_PROBE_TYPE_UDP_TWOWAY:
		return runUDPTwoWay(pctx, env, spec, dst, instID, owd, base)
	case v1.ProbeType_PROBE_TYPE_TCP:
		return runTCP(pctx, env, spec, dst, instID, base)
	case v1.ProbeType_PROBE_TYPE_PATH:
		return runPath(pctx, env, spec, dst, instID, base)
	case v1.ProbeType_PROBE_TYPE_PMTUD:
		return runPMTUD(pctx, env, spec, dst, instID, base)
	default:
		base.ErrorReason = "unsupported_probe_type"
		return base
	}
}

var (
	icmpRxPool = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}
	udpRxPool  = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}
)

// EncodeICMPEchoPacket writes an ICMPv4 or ICMPv6 Echo Request into dst using
// the masked 16-bit Echo.ID (uint16(instance_id_lo & 0xffff)) and the full
// RouteSight ICMP body. For IPv6 the checksum field is left zero so the kernel
// computes it over the IPv6 pseudo-header per RFC 3542. Zero-alloc hot path.
func EncodeICMPEchoPacket(dst []byte, ipv6 bool, instID wire.InstanceID, seq uint32, tsNs int64, payloadBytes int) (int, error) {
	if payloadBytes < wire.ICMPBodyMinSize {
		payloadBytes = wire.ICMPBodyMinSize
	}
	total := 8 + payloadBytes
	if len(dst) < total {
		return 0, fmt.Errorf("icmp buffer too small: %d < %d", len(dst), total)
	}
	var echoType byte = 8
	if ipv6 {
		echoType = 128
	}
	w := cursor.NewWriter(dst[:8])
	_ = w.WriteUint8(echoType)
	_ = w.WriteUint8(0)
	_ = w.WriteUint16(0)
	_ = w.WriteUint16(instID.EchoID())
	_ = w.WriteUint16(uint16(seq))
	if _, err := wire.EncodeICMPBody(dst[8:total], wire.ICMPBody{
		InstanceIDLo: instID.Lo32(),
		Seq:          seq,
		TimestampNS:  tsNs,
	}, payloadBytes); err != nil {
		return 0, err
	}
	if !ipv6 {
		cw := cursor.NewWriter(dst[2:4])
		_ = cw.WriteUint16(icmpChecksum(dst[:total]))
	}
	return total, nil
}

// MatchICMPEchoReply parses a raw ICMPv4 (with optional outer IPv4 header) or
// ICMPv6 packet and verifies type, code==0, masked Echo.ID, uint16(seq), and
// the full 32-bit InstanceIDLo + 32-bit Seq inside the RouteSight ICMP body.
// Zero-alloc hot path.
func MatchICMPEchoReply(raw []byte, ipv6 bool, instID wire.InstanceID, seq uint32) (wire.ICMPBody, bool) {
	msg := raw
	var replyType byte
	if ipv6 {
		replyType = 129
	} else if len(msg) >= 20 && (msg[0]>>4) == 4 {
		ihl := int(msg[0]&0x0f) * 4
		if ihl >= 20 && len(msg) >= ihl+8 {
			msg = msg[ihl:]
		}
	}
	if len(msg) < 8+wire.ICMPBodyMinSize || msg[0] != replyType || msg[1] != 0 {
		return wire.ICMPBody{}, false
	}
	r := cursor.NewReader(msg[4:8])
	gotID, _ := r.ReadUint16()
	gotSeq16, _ := r.ReadUint16()
	if gotID != instID.EchoID() || gotSeq16 != uint16(seq) {
		return wire.ICMPBody{}, false
	}
	body, err := wire.DecodeICMPBody(msg[8:])
	if err != nil || body.InstanceIDLo != instID.Lo32() || body.Seq != seq {
		return wire.ICMPBody{}, false
	}
	return body, true
}

// Probe 1: ICMP Echo with kernel ICMP_FILTER and full payload round-trip verification.
func runICMP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	network := "ip4:icmp"
	if dst.Is6() {
		network = "ip6:ipv6-icmp"
	}

	conn, err := net.Dial(network, dst.String())
	if err != nil {
		out.ErrorReason = "icmp_socket_error"
		return out
	}
	defer func() { _ = conn.Close() }()

	if ipConn, ok := conn.(*net.IPConn); ok {
		if raw, err := ipConn.SyscallConn(); err == nil {
			_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
				IPv6:         dst.Is6(),
				DSCP:         uint8(spec.GetDscp()),
				DontFragment: spec.GetDontFragment(),
			})
			_ = platform.SetICMPFilter(raw, dst.Is6())
		}
	}

	seq := uint32(env.SenderState.NextSeq())
	payloadBytes := int(spec.GetPayloadBytes())
	if payloadBytes < wire.ICMPBodyMinSize {
		payloadBytes = wire.ICMPBodyMinSize
	}
	txPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(txPtr)
	pkt := *txPtr
	if len(pkt) < 8+payloadBytes {
		pkt = make([]byte, 8+payloadBytes)
	}

	t0 := platform.BootTimeNow().Nanoseconds()
	pktLen, err := EncodeICMPEchoPacket(pkt, dst.Is6(), instID, seq, t0, payloadBytes)
	if err != nil {
		out.ErrorReason = "encode_failed"
		return out
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tSend := platform.BootTimeNow().Nanoseconds()
	if _, err := conn.Write(pkt[:pktLen]); err != nil {
		if errors.Is(err, syscall.EMSGSIZE) {
			out.ErrorReason = "emsgsize"
			return out
		}
		out.ErrorReason = "send_failed"
		return out
	}

	rxPtr := icmpRxPool.Get().(*[]byte)
	defer icmpRxPool.Put(rxPtr)
	buf := *rxPtr
	for {
		n, err := conn.Read(buf)
		tRecv := platform.BootTimeNow().Nanoseconds()
		if err != nil {
			out.ErrorReason = "timeout"
			return out
		}
		body, ok := MatchICMPEchoReply(buf[:n], dst.Is6(), instID, seq)
		if !ok || body.TimestampNS != t0 {
			continue
		}
		if tRecv > tSend {
			out.RTT = time.Duration(tRecv - tSend)
		}
		out.Success = true
		return out
	}
}

// Probe 2: UDP Two-Way with clamped reflect_delay_100ns, trailing 10×1-min OWD/IPDV,
// tight send/recv timestamps, and non-serialized burst pacing.
func runUDPTwoWay(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, owd *OWDTracker, out Outcome) Outcome {
	port := spec.GetTargetPort()
	if port == 0 {
		out.ErrorReason = "missing_target_port"
		return out
	}
	requireHMAC := spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
	var reqSigner *wirehmac.Signer
	if requireHMAC {
		if env.KeyRing == nil {
			out.ErrorReason = "missing_keyring"
			return out
		}
		_, s, _, ok := env.KeyRing.PrimaryFor(listeners.ProtoUDP, env.SelfAgentID, spec.GetTargetAgentId())
		if !ok || s == nil {
			out.ErrorReason = "no_pair_key"
			return out
		}
		reqSigner = s
	}

	raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, uint16(port)))
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		out.ErrorReason = "udp_dial_error"
		return out
	}
	defer func() { _ = conn.Close() }()

	if raw, err := conn.SyscallConn(); err == nil {
		_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
			IPv6:         dst.Is6(),
			DSCP:         uint8(spec.GetDscp()),
			DontFragment: spec.GetDontFragment(),
		})
	}

	pktSize := wire.Probe2HeaderSize
	if requireHMAC {
		pktSize = wire.Probe2MinSizeAuthHMAC
	}
	if int(spec.GetPayloadBytes()) > pktSize {
		pktSize = int(spec.GetPayloadBytes())
		if pktSize > wire.Probe2MaxSize {
			pktSize = wire.Probe2MaxSize
		}
	}

	burst := int(spec.GetBurstSize())
	if burst < 1 {
		burst = 1
	}
	spacing := time.Duration(spec.GetBurstSpacingMs()) * time.Millisecond

	if burst == 1 {
		return runUDPTwoWaySingle(ctx, env, spec, dst, conn, instID, pktSize, requireHMAC, reqSigner, owd, out)
	}
	return runUDPTwoWayBurst(ctx, env, spec, dst, conn, instID, pktSize, burst, spacing, requireHMAC, reqSigner, owd, out)
}

func runUDPTwoWaySingle(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, conn *net.UDPConn, instID wire.InstanceID, pktSize int, requireHMAC bool, reqSigner *wirehmac.Signer, owd *OWDTracker, out Outcome) Outcome {
	txPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(txPtr)
	rxPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(rxPtr)
	txBuf := (*txPtr)[:pktSize]
	rxBuf := *rxPtr

	seq := env.SenderState.NextSeq()
	t1Wall := time.Now().UnixNano()
	n, err := wire.EncodeProbe2(txBuf, wire.Probe2Frame{
		Version:       wire.Probe2VersionV1,
		InstanceID:    instID,
		Seq:           seq,
		TimestampNS:   t1Wall,
		SenderAgentID: env.SelfAgentID,
		TargetAgentID: spec.GetTargetAgentId(),
	}, pktSize, reqSigner)
	if err != nil {
		out.ErrorReason = "encode_error"
		return out
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Take monotonic send timestamp tightly around socket Write (outside encode/HMAC).
	t0Mono := platform.BootTimeNow().Nanoseconds()
	if _, err := conn.Write(txBuf[:n]); err != nil {
		out.ErrorReason = "send_failed"
		return out
	}

	for {
		rn, rerr := conn.Read(rxBuf)
		t1Mono := platform.BootTimeNow().Nanoseconds()
		t4Wall := time.Now().UnixNano()
		if rerr != nil {
			out.ErrorReason = "timeout"
			return out
		}
		rep, derr := wire.DecodeProbe2(rxBuf[:rn], requireHMAC)
		if derr != nil || rep.InstanceID != instID || rep.Seq != seq {
			continue
		}
		if spec.GetTargetAgentId() != 0 && rep.SenderAgentID != spec.GetTargetAgentId() {
			out.ErrorReason = "reply_sender_mismatch"
			continue
		}
		if requireHMAC && !env.KeyRing.VerifyReply(listeners.ProtoUDP, env.SelfAgentID, spec.GetTargetAgentId(), wire.Probe2MACInput(rxBuf[:rn]), rep.HMACTag) {
			out.ErrorReason = "reply_hmac_fail"
			continue
		}

		netRTT, qf, qr, ipdv, ipdvFwd, ipdvRev, rawFwd, rawRev, rebased := computeProbe2Detailed(t0Mono, t1Mono, t1Wall, t4Wall, rep, owd)
		out.Success = true
		out.ErrorReason = ""
		out.RTT = time.Duration(netRTT)
		out.BurstDeliveryRatio = 1.0
		if owd != nil {
			out.OWDForward = qf
			out.OWDReverse = qr
			out.RawOWDForward = time.Duration(rawFwd)
			out.RawOWDReverse = time.Duration(rawRev)
			out.Jitter = ipdv
			out.IPDVForward = ipdvFwd
			out.IPDVReverse = ipdvRev
			out.OWDRebased = rebased
			if rebased && env.Emitter != nil {
				env.Emitter.Emit(ctx, events.ProbeOWDRebase, map[string]any{
					"probe_instance": FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), out.Family),
					"dst":            dst.String(),
					"family":         out.Family,
				})
			}
		}
		return out
	}
}

// runUDPTwoWayBurst paces all burst packets on spacing concurrently with a
// dedicated reader goroutine so burst pacing never serializes behind per-packet RTT.
func runUDPTwoWayBurst(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, conn *net.UDPConn, instID wire.InstanceID, pktSize, burst int, spacing time.Duration, requireHMAC bool, reqSigner *wirehmac.Signer, owd *OWDTracker, out Outcome) Outcome {
	type sentEntry struct {
		seq    uint64
		t0Mono int64
		t1Wall int64
	}
	type rxEntry struct {
		seq    uint64
		t1Mono int64
		t4Wall int64
		rep    wire.Probe2Frame
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	var sentMu sync.Mutex
	sentBySeq := make(map[uint64]sentEntry, burst)
	rxCh := make(chan rxEntry, burst)

	// Start concurrent receiver goroutine before sending first burst packet.
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		rxPtr := udpRxPool.Get().(*[]byte)
		defer udpRxPool.Put(rxPtr)
		rxBuf := *rxPtr
		got := 0
		for got < burst {
			rn, rerr := conn.Read(rxBuf)
			t1Mono := platform.BootTimeNow().Nanoseconds()
			t4Wall := time.Now().UnixNano()
			if rerr != nil {
				return
			}
			rep, derr := wire.DecodeProbe2(rxBuf[:rn], requireHMAC)
			if derr != nil || rep.InstanceID != instID {
				continue
			}
			if spec.GetTargetAgentId() != 0 && rep.SenderAgentID != spec.GetTargetAgentId() {
				continue
			}
			if requireHMAC && !env.KeyRing.VerifyReply(listeners.ProtoUDP, env.SelfAgentID, spec.GetTargetAgentId(), wire.Probe2MACInput(rxBuf[:rn]), rep.HMACTag) {
				continue
			}
			rxCh <- rxEntry{seq: rep.Seq, t1Mono: t1Mono, t4Wall: t4Wall, rep: rep}
			got++
		}
	}()

	txPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(txPtr)
	txBuf := (*txPtr)[:pktSize]

	var firstSendMono int64
	sentCount := 0
	for i := 0; i < burst; i++ {
		if i > 0 && spacing > 0 {
			timer := time.NewTimer(spacing)
			select {
			case <-ctx.Done():
				timer.Stop()
				goto collect
			case <-timer.C:
			}
		}
		seq := env.SenderState.NextSeq()
		t1Wall := time.Now().UnixNano()
		n, err := wire.EncodeProbe2(txBuf, wire.Probe2Frame{
			Version:       wire.Probe2VersionV1,
			InstanceID:    instID,
			Seq:           seq,
			TimestampNS:   t1Wall,
			SenderAgentID: env.SelfAgentID,
			TargetAgentID: spec.GetTargetAgentId(),
		}, pktSize, reqSigner)
		if err != nil {
			continue
		}
		t0Mono := platform.BootTimeNow().Nanoseconds()
		if firstSendMono == 0 {
			firstSendMono = t0Mono
		}
		sentMu.Lock()
		sentBySeq[seq] = sentEntry{seq: seq, t0Mono: t0Mono, t1Wall: t1Wall}
		sentMu.Unlock()
		if _, err := conn.Write(txBuf[:n]); err == nil {
			sentCount++
		}
	}

collect:
	<-rxDone
	close(rxCh)

	var totalRTT int64
	var successes int
	var lastSeq uint64
	var lastRxMono int64
	var maxIntraDelay int64
	var lastArrivalMono int64

	for rx := range rxCh {
		sentMu.Lock()
		se, ok := sentBySeq[rx.seq]
		delete(sentBySeq, rx.seq)
		sentMu.Unlock()
		if !ok {
			continue
		}
		if lastSeq != 0 && rx.seq < lastSeq {
			out.Reordered = true
		}
		lastSeq = rx.seq
		if lastRxMono > 0 && rx.t1Mono > lastRxMono {
			gap := rx.t1Mono - lastRxMono
			if gap > maxIntraDelay {
				maxIntraDelay = gap
			}
		}
		lastRxMono = rx.t1Mono
		lastArrivalMono = rx.t1Mono

		netRTT, qf, qr, ipdv, ipdvFwd, ipdvRev, rawFwd, rawRev, rebased := computeProbe2Detailed(se.t0Mono, rx.t1Mono, se.t1Wall, rx.t4Wall, rx.rep, owd)
		totalRTT += netRTT
		successes++
		if owd != nil {
			out.OWDForward = qf
			out.OWDReverse = qr
			out.RawOWDForward = time.Duration(rawFwd)
			out.RawOWDReverse = time.Duration(rawRev)
			out.Jitter = ipdv
			out.IPDVForward = ipdvFwd
			out.IPDVReverse = ipdvRev
			if rebased {
				out.OWDRebased = true
			}
		}
	}

	if sentCount > 0 {
		out.BurstDeliveryRatio = float64(successes) / float64(sentCount)
	}
	if firstSendMono > 0 && lastArrivalMono > firstSendMono {
		out.BurstCompletion = time.Duration(lastArrivalMono - firstSendMono)
	}
	if maxIntraDelay > 0 {
		out.BurstMaxIntraDelay = time.Duration(maxIntraDelay)
	}
	if successes == 0 {
		out.ErrorReason = "timeout"
		return out
	}
	out.Success = true
	out.ErrorReason = ""
	out.RTT = time.Duration(totalRTT / int64(successes))
	return out
}

// Probe 3: TCP Connect + optional Named TLS Option handshake + optional framed
// Probe 3 App-Ping with long-lived persistent connection reuse, connection_max_lifetime
// jittered rotation, TCP_USER_TIMEOUT, kernel retransmit delta, and bare mode (Decision 9).
func runTCP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	port := spec.GetTargetPort()
	if port == 0 {
		out.ErrorReason = "missing_target_port"
		return out
	}

	bare := spec.GetBare()
	usePersistent := env.TCPConn != nil && !bare && spec.GetAppPing()

	var rawConn net.Conn
	var ioConn net.Conn
	var reused bool

	if usePersistent {
		env.TCPConn.mu.Lock()
		if env.TCPConn.ioConn != nil && env.TCPConn.dst == dst && env.TCPConn.port == port {
			if !env.TCPConn.expiresAt.IsZero() && time.Now().After(env.TCPConn.expiresAt) {
				_ = env.TCPConn.ioConn.Close()
				env.TCPConn.ioConn = nil
				env.TCPConn.rawConn = nil
				out.ClosedReason = "max_lifetime"
			} else {
				rawConn = env.TCPConn.rawConn
				ioConn = env.TCPConn.ioConn
				reused = true
			}
		}
		env.TCPConn.mu.Unlock()
	}

	if !reused {
		addr := net.JoinHostPort(dst.String(), fmt.Sprintf("%d", port))
		userTimeout := time.Duration(spec.GetTcpUserTimeoutMs()) * time.Millisecond
		if userTimeout <= 0 {
			userTimeout = 30 * time.Second
		}
		dialer := &net.Dialer{
			Control: func(_, _ string, raw syscall.RawConn) error {
				_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
					IPv6: dst.Is6(),
					DSCP: uint8(spec.GetDscp()),
				})
				_, _ = platform.SetTCPUserTimeout(raw, userTimeout)
				return nil
			},
		}

		t0 := platform.BootTimeNow().Nanoseconds()
		c, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			out.ConnectFailed = true
			out.ConnectFailureReason = classifyNetErr(err)
			out.ErrorReason = "tcp_connect_failed"
			return out
		}
		rawConn = c
		tConn := platform.BootTimeNow().Nanoseconds()
		if tConn > t0 {
			out.ConnectTime = time.Duration(tConn - t0)
			out.RTT = out.ConnectTime
		}

		ioConn = rawConn
		if spec.GetTls() || spec.GetTlsOption() != "" {
			serverName := spec.GetTlsServerName()
			if serverName == "" {
				serverName = spec.GetTargetAddress()
			}
			var tlsCfg *tls.Config
			if spec.GetTlsOption() != "" {
				var terr error
				tlsCfg, terr = tlsutil.ProbeTLSConfigFromOption(
					spec.GetTlsCaPem(),
					spec.GetTlsCertPath(),
					spec.GetTlsKeyPath(),
					serverName,
					env.ForbiddenTLSKeyPaths,
				)
				if terr != nil {
					_ = rawConn.Close()
					out.ConnectFailed = true
					out.ConnectFailureReason = "tls_config_error"
					out.ErrorReason = "tls_config_failed"
					return out
				}
			} else {
				tlsCfg = tlsutil.ProbeTLSConfig(env.TLSClient, serverName)
			}
			tTLS0 := platform.BootTimeNow().Nanoseconds()
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				out.ConnectFailed = true
				out.ConnectFailureReason = "tls_handshake_failed"
				out.ClosedReason = "tls_error"
				out.ErrorReason = "tls_handshake_failed"
				return out
			}
			tTLS1 := platform.BootTimeNow().Nanoseconds()
			if tTLS1 > tTLS0 {
				out.TLSTime = time.Duration(tTLS1 - tTLS0)
			}
			ioConn = tlsConn
		}

		if usePersistent {
			maxLife := time.Duration(spec.GetConnectionMaxLifetimeMs()) * time.Millisecond
			if maxLife <= 0 {
				maxLife = 10 * time.Minute
			}
			// Jitter lifetime across [0.9, 1.1] to avoid synchronized reconnect storms.
			jittered := time.Duration(float64(maxLife) * (0.9 + 0.2*rand.Float64())) //nolint:gosec // G404: non-cryptographic reconnect jitter
			env.TCPConn.mu.Lock()
			if env.TCPConn.ioConn != nil {
				_ = env.TCPConn.ioConn.Close()
			}
			env.TCPConn.rawConn = rawConn
			env.TCPConn.ioConn = ioConn
			env.TCPConn.dst = dst
			env.TCPConn.port = port
			env.TCPConn.expiresAt = time.Now().Add(jittered)
			env.TCPConn.lastRetransmit = 0
			env.TCPConn.mu.Unlock()
		} else {
			defer func() { _ = ioConn.Close() }()
		}
	}

	dropPersistent := func(reason string) {
		out.ClosedReason = reason
		if usePersistent {
			env.TCPConn.Close()
		}
	}

	if spec.GetAppPing() && !bare {
		requireHMAC := spec.GetAuth() == v1.AuthMode_AUTH_MODE_HMAC
		var reqSigner *wirehmac.Signer
		if requireHMAC {
			if env.KeyRing == nil {
				out.ErrorReason = "missing_keyring"
				return out
			}
			_, s, _, ok := env.KeyRing.PrimaryFor(listeners.ProtoTCPAppPing, env.SelfAgentID, spec.GetTargetAgentId())
			if !ok || s == nil {
				out.ErrorReason = "no_pair_key"
				return out
			}
			reqSigner = s
		}
		bodySize := wire.Probe3MinLenNoHMAC
		if requireHMAC {
			bodySize = wire.Probe3MinLenHMAC
		}
		if int(spec.GetPayloadBytes()) > bodySize {
			bodySize = int(spec.GetPayloadBytes())
			if bodySize > wire.Probe3MaxLen {
				bodySize = wire.Probe3MaxLen
			}
		}
		pktSize := 2 + bodySize
		buf := make([]byte, pktSize)
		seq := env.SenderState.NextSeq()
		_, err := wire.EncodeProbe3(buf, wire.Probe3Frame{
			SenderAgentID:   env.SelfAgentID,
			TargetAgentID:   spec.GetTargetAgentId(),
			InstanceID:      instID,
			Seq:             seq,
			SendTimestampNS: time.Now().UnixNano(),
		}, pktSize, reqSigner)
		if err != nil {
			out.ErrorReason = "encode_error"
			return out
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = ioConn.SetDeadline(dl)
		}
		tPing0 := platform.BootTimeNow().Nanoseconds()
		if _, err := ioConn.Write(buf); err != nil {
			dropPersistent(classifyNetErr(err))
			out.ErrorReason = "app_ping_write_failed"
			return out
		}
		var rxHdr [2]byte
		if _, err := io.ReadFull(ioConn, rxHdr[:]); err != nil {
			dropPersistent(classifyNetErr(err))
			out.ErrorReason = "app_ping_read_failed"
			return out
		}
		hr := cursor.NewReader(rxHdr[:])
		repLen, _ := hr.ReadUint16()
		if err := wire.ValidateProbe3Len(repLen, requireHMAC); err != nil {
			dropPersistent("protocol_error")
			out.ErrorReason = "app_ping_bad_length"
			return out
		}
		rxBody := make([]byte, repLen)
		if _, err := io.ReadFull(ioConn, rxBody); err != nil {
			dropPersistent(classifyNetErr(err))
			out.ErrorReason = "app_ping_read_failed"
			return out
		}
		tPing1 := platform.BootTimeNow().Nanoseconds()
		reply, err := wire.DecodeProbe3Body(rxBody, requireHMAC)
		if err != nil || reply.InstanceID != instID || reply.Seq != seq {
			dropPersistent("protocol_error")
			out.ErrorReason = "app_ping_mismatch"
			return out
		}
		if spec.GetTargetAgentId() != 0 && reply.SenderAgentID != spec.GetTargetAgentId() {
			dropPersistent("protocol_error")
			out.ErrorReason = "app_ping_sender_mismatch"
			return out
		}
		if requireHMAC && !env.KeyRing.VerifyReply(listeners.ProtoTCPAppPing, env.SelfAgentID, spec.GetTargetAgentId(), wire.Probe3MACInput(rxBody), reply.HMACTag) {
			dropPersistent("auth_failed")
			out.ErrorReason = "app_ping_hmac_fail"
			return out
		}
		if tPing1 > tPing0 {
			out.RTT = time.Duration(tPing1 - tPing0)
		}
	}

	// Capture kernel TCP retransmits delta from TCP_INFO.
	if tc, ok := rawConn.(*net.TCPConn); ok {
		if retrans, err := platform.GetTCPRetransmits(tc); err == nil {
			if usePersistent {
				env.TCPConn.mu.Lock()
				if retrans >= env.TCPConn.lastRetransmit {
					out.Retransmits = uint32(retrans - env.TCPConn.lastRetransmit)
				}
				env.TCPConn.lastRetransmit = retrans
				env.TCPConn.mu.Unlock()
			} else {
				out.Retransmits = uint32(retrans)
			}
		}
	}

	out.Success = true
	return out
}

func classifyNetErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, io.EOF) {
		return "peer_fin"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "peer_reset"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "io_error"
}

// Probe 6: Paris Path Analysis (Decision 10):
// Supports icmp (64B), udp (UDP-Paris checksum compensation), and tcp_syn.
// Matches incoming demuxer events to current TTL probe and uses exact reached semantics.
func runPath(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	maxHops := int(spec.GetMaxHops())
	if maxHops <= 0 || maxHops > 64 {
		maxHops = 30
	}
	switch spec.GetPathProtocol() {
	case "icmp":
		return runPathICMP(ctx, env, spec, dst, instID, maxHops, out)
	case "tcp_syn", "tcp":
		return runPathTCPSYN(ctx, env, spec, dst, instID, maxHops, out)
	default:
		return runPathUDPParis(ctx, env, spec, dst, instID, maxHops, out)
	}
}

func perHopTimeout(spec *v1.ProbeSpec) time.Duration {
	if spec.GetTimeoutMs() > 0 {
		d := time.Duration(spec.GetTimeoutMs()) * time.Millisecond
		if d > 2*time.Second {
			return time.Second
		}
		if d >= 200*time.Millisecond {
			return d
		}
	}
	return time.Second
}

func runPathUDPParis(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, maxHops int, out Outcome) Outcome {
	port := spec.GetTargetPort()
	if port == 0 {
		port = 33434
	}
	raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, uint16(port)))
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		out.ErrorReason = "path_socket_error"
		return out
	}
	defer func() { _ = conn.Close() }()

	laddr := conn.LocalAddr().(*net.UDPAddr)
	var errCh <-chan icmperr.Event
	var unsub func()
	if env.Demuxer != nil {
		errCh, unsub = env.Demuxer.Subscribe(icmperr.MatchKey{
			Proto:      17,
			SrcPort:    uint16(laddr.Port),
			DstPort:    uint16(port),
			TargetAddr: dst,
		})
		defer unsub()
	}

	hopWait := perHopTimeout(spec)
	var hops []string
	tStart := platform.BootTimeNow().Nanoseconds()
	payload := make([]byte, 20)
	pw := cursor.NewWriter(payload[:8])
	_ = pw.WriteUint32(wire.Magic)
	_ = pw.WriteUint32(instID.Lo32())
	targetChecksum := uint16(instID.EchoID())

	reached := false
ttlLoop:
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if raw, err := conn.SyscallConn(); err == nil {
			_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
				IPv6: dst.Is6(),
				TTL:  ttl,
				DSCP: uint8(spec.GetDscp()),
			})
		}
		// Encode TTL and UDP-Paris checksum compensation bytes so the 5-tuple + UDP checksum
		// remain invariant across TTLs (constant ECMP flow hash).
		seq := uint16(ttl)
		sw := cursor.NewWriter(payload[8:12])
		_ = sw.WriteUint16(seq)
		_ = sw.WriteUint16(0)
		srcSlice := laddr.IP.To4()
		dstSlice := dst.AsSlice()
		if dst.Is6() {
			srcSlice = laddr.IP.To16()
		}
		_ = wire.ComputeUDPParisCompensation(srcSlice, dstSlice, uint16(laddr.Port), uint16(port), payload, targetChecksum)

		hopT0 := platform.BootTimeNow().Nanoseconds()
		_, _ = conn.Write(payload)

		hopAddr := "*"
		var hopRTT time.Duration
		var quotedTOS uint8
		if errCh != nil {
			hopTimer := time.NewTimer(hopWait)
		waitEv:
			for {
				select {
				case ev := <-errCh:
					// Ignore stale ICMP errors captured before this hop's send timestamp.
					if ev.BootTimeNs < hopT0 {
						continue
					}
					hopTimer.Stop()
					hopAddr = ev.Responder.String()
					quotedTOS = ev.QuotedTOS
					if ev.BootTimeNs > hopT0 {
						hopRTT = time.Duration(ev.BootTimeNs - hopT0)
					}
					// Exact UDP reached check: Port Unreachable only (ICMPv4 3/3, ICMPv6 1/4).
					if (!dst.Is6() && ev.ICMPType == 3 && ev.ICMPCode == 3) ||
						(dst.Is6() && ev.ICMPType == 1 && ev.ICMPCode == 4) {
						reached = true
					}
					break waitEv
				case <-hopTimer.C:
					break waitEv
				case <-ctx.Done():
					hopTimer.Stop()
					break ttlLoop
				}
			}
		}
		hops = append(hops, hopAddr)
		emitPathHop(ctx, env, spec, dst, out.Family, ttl, hopAddr, hopRTT, quotedTOS)
		if reached {
			break
		}
	}

	return finishPath(ctx, env, spec, dst, out, hops, reached, tStart)
}

func runPathICMP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, maxHops int, out Outcome) Outcome {
	network := "ip4:icmp"
	var proto uint8 = 1
	if dst.Is6() {
		network = "ip6:ipv6-icmp"
		proto = 58
	}
	conn, err := net.Dial(network, dst.String())
	if err != nil {
		out.ErrorReason = "path_socket_error"
		return out
	}
	defer func() { _ = conn.Close() }()

	var errCh <-chan icmperr.Event
	var unsub func()
	if env.Demuxer != nil {
		errCh, unsub = env.Demuxer.Subscribe(icmperr.MatchKey{
			Proto:      proto,
			EchoID:     instID.EchoID(),
			TargetAddr: dst,
		})
		defer unsub()
	}

	hopWait := perHopTimeout(spec)
	var hops []string
	tStart := platform.BootTimeNow().Nanoseconds()
	reached := false
	// Spec Probe 6 ICMP uses 64-byte ICMP packet (8B header + 56B payload).
	pkt := make([]byte, 64)

icmpLoop:
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if ipConn, ok := conn.(*net.IPConn); ok {
			if raw, err := ipConn.SyscallConn(); err == nil {
				_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
					IPv6: dst.Is6(),
					TTL:  ttl,
					DSCP: uint8(spec.GetDscp()),
				})
			}
		}
		seq := uint32(env.SenderState.NextSeq())
		hopT0 := platform.BootTimeNow().Nanoseconds()
		n, err := EncodeICMPEchoPacket(pkt, dst.Is6(), instID, seq, hopT0, 56)
		if err != nil {
			break
		}
		_, _ = conn.Write(pkt[:n])

		hopAddr := "*"
		var hopRTT time.Duration
		var quotedTOS uint8
		if errCh != nil {
			hopTimer := time.NewTimer(hopWait)
		waitICMP:
			for {
				select {
				case ev := <-errCh:
					// Strictly match ev.Seq (16-bit quoted or 32-bit body) to current TTL send.
					if ev.BootTimeNs < hopT0 || uint16(ev.Seq) != uint16(seq) {
						continue
					}
					hopTimer.Stop()
					hopAddr = ev.Responder.String()
					quotedTOS = ev.QuotedTOS
					if ev.BootTimeNs > hopT0 {
						hopRTT = time.Duration(ev.BootTimeNs - hopT0)
					}
					// Exact ICMP reached check: Echo Reply only.
					if ev.IsEchoReply {
						reached = true
					}
					break waitICMP
				case <-hopTimer.C:
					break waitICMP
				case <-ctx.Done():
					hopTimer.Stop()
					break icmpLoop
				}
			}
		}
		hops = append(hops, hopAddr)
		emitPathHop(ctx, env, spec, dst, out.Family, ttl, hopAddr, hopRTT, quotedTOS)
		if reached {
			break
		}
	}
	return finishPath(ctx, env, spec, dst, out, hops, reached, tStart)
}

func runPathTCPSYN(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, maxHops int, out Outcome) Outcome {
	port := spec.GetTargetPort()
	if port == 0 {
		port = 443
	}
	hopWait := perHopTimeout(spec)
	addr := net.JoinHostPort(dst.String(), fmt.Sprintf("%d", port))

	var hops []string
	tStart := platform.BootTimeNow().Nanoseconds()
	reached := false

tcpLoop:
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		var localPort uint16
		var errCh <-chan icmperr.Event
		var unsub func()

		d := &net.Dialer{
			Timeout: hopWait,
			Control: func(_, _ string, raw syscall.RawConn) error {
				_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
					IPv6: dst.Is6(),
					TTL:  ttl,
					DSCP: uint8(spec.GetDscp()),
				})
				return nil
			},
		}
		if env.Demuxer != nil {
			errCh, unsub = env.Demuxer.Subscribe(icmperr.MatchKey{
				Proto:      6,
				DstPort:    uint16(port),
				TargetAddr: dst,
			})
		}

		hopT0 := platform.BootTimeNow().Nanoseconds()
		hopCtx, hopCancel := context.WithTimeout(ctx, hopWait)
		c, derr := d.DialContext(hopCtx, "tcp", addr)
		hopT1 := platform.BootTimeNow().Nanoseconds()
		hopCancel()

		hopAddr := "*"
		var hopRTT time.Duration
		var quotedTOS uint8
		if derr == nil {
			if ta, ok := c.LocalAddr().(*net.TCPAddr); ok {
				localPort = uint16(ta.Port)
			}
			_ = localPort
			_ = c.Close() // Immediately close; TCP-SYN trace never sends app payload.
			hopAddr = dst.String()
			hopRTT = time.Duration(max(0, hopT1-hopT0))
			reached = true
		} else if errors.Is(derr, syscall.ECONNREFUSED) {
			// RST from target confirms destination reached.
			hopAddr = dst.String()
			hopRTT = time.Duration(max(0, hopT1-hopT0))
			reached = true
		} else if errCh != nil {
			select {
			case ev := <-errCh:
				if ev.BootTimeNs >= hopT0 {
					hopAddr = ev.Responder.String()
					quotedTOS = ev.QuotedTOS
					if ev.BootTimeNs > hopT0 {
						hopRTT = time.Duration(ev.BootTimeNs - hopT0)
					}
				}
			default:
			}
		}
		if unsub != nil {
			unsub()
		}
		if ctx.Err() != nil {
			break tcpLoop
		}
		hops = append(hops, hopAddr)
		emitPathHop(ctx, env, spec, dst, out.Family, ttl, hopAddr, hopRTT, quotedTOS)
		if reached {
			break
		}
	}
	return finishPath(ctx, env, spec, dst, out, hops, reached, tStart)
}

func emitPathHop(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, family string, ttl int, hopAddr string, hopRTT time.Duration, quotedTOS uint8) {
	if env.Emitter == nil {
		return
	}
	attrs := map[string]any{
		"probe_instance": FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), family),
		"dst":            dst.String(),
		"family":         family,
		"ttl":            ttl,
		"responder_addr": hopAddr,
		"quoted_tos":     quotedTOS,
		"rtt_ms":         hopRTT.Seconds() * 1000,
	}
	if env.ChainID != "" {
		attrs["chain_id"] = env.ChainID
	}
	env.Emitter.Emit(ctx, events.ProbePathHop, attrs)
}

func finishPath(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, out Outcome, hops []string, reached bool, tStart int64) Outcome {
	out.HopCount = len(hops)
	out.RTT = time.Duration(max(0, platform.BootTimeNow().Nanoseconds()-tStart))
	out.Reached = reached
	out.Success = reached
	if !reached && out.ErrorReason == "" {
		out.ErrorReason = "target_not_reached"
	}
	if env.Emitter != nil {
		statusStr := "completed"
		if ctx.Err() != nil {
			statusStr = "shutdown"
		}
		attrs := map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), out.Family),
			"dst":            dst.String(),
			"family":         out.Family,
			"hops":           hops,
			"reached":        reached,
			"status":         statusStr,
		}
		if env.ChainID != "" {
			attrs["chain_id"] = env.ChainID
		}
		env.Emitter.Emit(ctx, events.ProbePathTrace, attrs)
	}
	return out
}

// Default discrete DF sweep link MTU ladders per Decision 10 / docs/design.md §Probe 7.
var (
	defaultPMTUDSizesV4 = []int{576, 1280, 1420, 1460, 1480, 1492, 1500, 1600, 4000}
	defaultPMTUDSizesV6 = []int{1280, 1420, 1480, 1492, 1500, 1600}
)

// Probe 7: Discrete DF Sweep PMTUD (Decision 10) with immediate PTB reaction,
// EMSGSIZE local_refusal ceiling capping, and per-size outcome telemetry.
func runPMTUD(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	minMTU := int(spec.GetMinMtu())
	maxMTU := int(spec.GetMaxMtu())
	var ladder []int
	if len(spec.GetPmtudSizes()) > 0 {
		for _, s := range spec.GetPmtudSizes() {
			ladder = append(ladder, int(s))
		}
		slices.Sort(ladder)
	} else if dst.Is6() {
		ladder = append([]int(nil), defaultPMTUDSizesV6...)
	} else {
		ladder = append([]int(nil), defaultPMTUDSizesV4...)
	}

	var sizes []int
	for _, s := range ladder {
		if minMTU > 0 && s < minMTU {
			continue
		}
		if maxMTU > 0 && s > maxMTU {
			continue
		}
		sizes = append(sizes, s)
	}
	if len(sizes) == 0 {
		if minMTU > 0 {
			sizes = []int{minMTU}
		} else {
			sizes = []int{1280}
		}
	}

	ipHdr := 20
	var proto uint8 = 1
	if dst.Is6() {
		ipHdr = 40
		proto = 58
	}

	var errCh <-chan icmperr.Event
	var unsub func()
	if env.Demuxer != nil {
		errCh, unsub = env.Demuxer.Subscribe(icmperr.MatchKey{
			Proto:      proto,
			EchoID:     instID.EchoID(),
			TargetAddr: dst,
		})
		defer unsub()
	}

	pace := time.Duration(spec.GetIntraSweepPaceMs()) * time.Millisecond
	if pace <= 0 {
		pace = 50 * time.Millisecond
	}
	stepTimeout := 500 * time.Millisecond

	outcomes := make(map[string]string, len(sizes))
	anySuccess := false
	best := 0
	ceiling := 0 // capped by EMSGSIZE local_refusal or PTB next_hop_mtu

	for i, sz := range sizes {
		if ctx.Err() != nil {
			break
		}
		if ceiling > 0 && sz > ceiling {
			outcomes[fmt.Sprintf("%d", sz)] = "skipped"
			continue
		}
		if i > 0 && pace > 0 {
			tm := time.NewTimer(pace)
			select {
			case <-ctx.Done():
				tm.Stop()
				break
			case <-tm.C:
			}
		}

		payloadBytes := sz - ipHdr - 8
		if payloadBytes < wire.ICMPBodyMinSize {
			payloadBytes = wire.ICMPBodyMinSize
		}
		subSpec := &v1.ProbeSpec{
			TestSetName:  spec.GetTestSetName(),
			ProbeName:    spec.GetProbeName(),
			TargetName:   spec.GetTargetName(),
			Type:         v1.ProbeType_PROBE_TYPE_ICMP,
			TimeoutMs:    uint64(stepTimeout.Milliseconds()),
			PayloadBytes: ptrU32(uint32(payloadBytes)),
			DontFragment: ptrBool(true),
			Dscp:         spec.Dscp,
		}

		stepCtx, stepCancel := context.WithTimeout(ctx, stepTimeout)
		resCh := make(chan Outcome, 1)
		go func() {
			resCh <- runICMP(stepCtx, env, subSpec, dst, instID, out)
		}()

		var stepRes Outcome
		var ptbMTU uint16
		var gotPTB bool

		select {
		case stepRes = <-resCh:
		case ev := <-errCh:
			if (!dst.Is6() && ev.ICMPType == 3 && ev.ICMPCode == 4) || (dst.Is6() && ev.ICMPType == 2) {
				gotPTB = true
				ptbMTU = ev.NextHopMTU
				stepCancel()
				<-resCh
			} else {
				stepRes = <-resCh
			}
		}
		stepCancel()

		if gotPTB {
			out.HadPTB = true
			if ptbMTU > 0 {
				out.NextHopMTU = int(ptbMTU)
				if ceiling == 0 || int(ptbMTU) < ceiling {
					ceiling = int(ptbMTU)
				}
			} else if ceiling == 0 || sz-1 < ceiling {
				ceiling = sz - 1
			}
			outcomes[fmt.Sprintf("%d", sz)] = fmt.Sprintf("ptb:%d", ptbMTU)
			continue
		}

		if stepRes.Success {
			anySuccess = true
			best = sz
			out.RTT = stepRes.RTT
			outcomes[fmt.Sprintf("%d", sz)] = "echo_reply"
		} else if stepRes.ErrorReason == "emsgsize" {
			outcomes[fmt.Sprintf("%d", sz)] = "local_refusal"
			if ceiling == 0 || sz-1 < ceiling {
				ceiling = sz - 1
			}
		} else {
			out.HadTimeout = true
			outcomes[fmt.Sprintf("%d", sz)] = "timeout"
		}
	}

	out.PathMTU = best
	out.Success = anySuccess && (minMTU == 0 || best >= minMTU)
	if !out.Success && out.ErrorReason == "" {
		out.ErrorReason = "pmtud_failed"
	}
	if env.Emitter != nil {
		attrs := map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetProbeName(), spec.GetTargetName(), out.Family),
			"dst":            dst.String(),
			"family":         out.Family,
			"path_mtu":       best,
			"outcomes":       outcomes,
		}
		if env.ChainID != "" {
			attrs["chain_id"] = env.ChainID
		}
		env.Emitter.Emit(ctx, events.ProbePMTUDSweep, attrs)
	}
	return out
}

// ComputeProbe2Metrics calculates the clamped network RTT and optional OWD/IPDV
// queueing deltas for a matched Probe 2 reply without heap allocations.
func ComputeProbe2Metrics(t0Mono, t1Mono, t1Wall, t4Wall int64, reply wire.Probe2Frame, owd *OWDTracker) (netRTT int64, qf, qr, ipdv time.Duration, rebased bool) {
	netRTT, qf, qr, ipdv, _, _, _, _, rebased = computeProbe2Detailed(t0Mono, t1Mono, t1Wall, t4Wall, reply, owd)
	return netRTT, qf, qr, ipdv, rebased
}

func computeProbe2Detailed(t0Mono, t1Mono, t1Wall, t4Wall int64, reply wire.Probe2Frame, owd *OWDTracker) (netRTT int64, qf, qr, ipdv, ipdvFwd, ipdvRev time.Duration, rawFwdNs, rawRevNs int64, rebased bool) {
	rawRTT := t1Mono - t0Mono
	if rawRTT < 0 {
		rawRTT = 0
	}
	reflectNs := int64(reply.ReflectDelay100) * 100
	if reflectNs > rawRTT {
		reflectNs = rawRTT
	}
	netRTT = rawRTT - reflectNs
	if owd != nil {
		t1_100 := uint32((t1Wall / 100) & 0xffffffff)
		t2_100 := reply.RecvTimestamp100
		t3_100 := t2_100 + reply.ReflectDelay100
		t4_100 := uint32((t4Wall / 100) & 0xffffffff)
		rawFwdNs = int64(int32(t2_100-t1_100)) * 100
		rawRevNs = int64(int32(t4_100-t3_100)) * 100
		qf, qr, ipdv, ipdvFwd, ipdvRev, rebased = owd.ObserveDirectional(netRTT, rawFwdNs, rawRevNs, t1Mono)
	}
	return netRTT, qf, qr, ipdv, ipdvFwd, ipdvRev, rawFwdNs, rawRevNs, rebased
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ptrU32(v uint32) *uint32 { return &v }
func ptrBool(v bool) *bool    { return &v }
