package probes

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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
)

// RunEnv supplies shared agent runtime dependencies to probe executions.
type RunEnv struct {
	SelfAgentID uint32
	SenderState *SenderState
	KeyRing     *listeners.KeyRing
	Demuxer     *icmperr.Demuxer
	Emitter     *events.Emitter
	TLSClient   *tls.Config
}

// RunOnce executes one measurement cycle of spec against resolved target IP dst.
func RunOnce(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, owd *OWDTracker) Outcome {
	nowNs := platform.BootTimeNow().Nanoseconds()
	base := Outcome{
		ProbeName:   spec.GetProbeName(),
		TargetName:  spec.GetTargetName(),
		DstAddr:     dst,
		TimestampNs: nowNs,
	}
	timeout := time.Duration(spec.GetTimeoutMs()) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	instID := wire.DeriveInstanceID(env.SenderState.Salt(), env.SelfAgentID,
		FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()))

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
	udpRxPool  = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}
)

// EncodeICMPEchoPacket writes an ICMPv4 or ICMPv6 Echo Request into dst using
// the masked 16-bit Echo.ID (uint16(instance_id_lo & 0xffff)) and the full
// RouteSight ICMP body. For IPv6 the checksum field is left zero so the kernel
// computes it over the IPv6 pseudo-header per RFC 3542.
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
	dst[0] = echoType
	dst[1] = 0
	dst[2] = 0
	dst[3] = 0
	binary.BigEndian.PutUint16(dst[4:6], instID.EchoID())
	binary.BigEndian.PutUint16(dst[6:8], uint16(seq))
	if _, err := wire.EncodeICMPBody(dst[8:total], wire.ICMPBody{
		InstanceIDLo: instID.Lo32(),
		Seq:          seq,
		TimestampNS:  tsNs,
	}, payloadBytes); err != nil {
		return 0, err
	}
	if !ipv6 {
		binary.BigEndian.PutUint16(dst[2:4], icmpChecksum(dst[:total]))
	}
	return total, nil
}

// MatchICMPEchoReply parses a raw ICMPv4 (with optional outer IPv4 header) or
// ICMPv6 packet and verifies type, code==0, masked Echo.ID, uint16(seq), and
// the full 32-bit InstanceIDLo + 32-bit Seq inside the RouteSight ICMP body.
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
	if binary.BigEndian.Uint16(msg[4:6]) != instID.EchoID() || binary.BigEndian.Uint16(msg[6:8]) != uint16(seq) {
		return wire.ICMPBody{}, false
	}
	body, err := wire.DecodeICMPBody(msg[8:])
	if err != nil || body.InstanceIDLo != instID.Lo32() || body.Seq != seq {
		return wire.ICMPBody{}, false
	}
	return body, true
}

// Probe 1: ICMP Echo (supports unprivileged udp4/udp6 ICMP sockets and raw fallback).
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
		if err != nil {
			out.ErrorReason = "timeout"
			return out
		}
		t1 := platform.BootTimeNow().Nanoseconds()
		if _, ok := MatchICMPEchoReply(buf[:n], dst.Is6(), instID, seq); !ok {
			continue
		}
		if t1 > t0 {
			out.RTT = time.Duration(t1 - t0)
		}
		out.Success = true
		return out
	}
}

// Probe 2: UDP Two-Way with clamped reflect_delay_100ns, OWD/IPDV, and optional burst pacing.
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

	txPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(txPtr)
	rxPtr := udpRxPool.Get().(*[]byte)
	defer udpRxPool.Put(rxPtr)
	txBuf := (*txPtr)[:pktSize]
	rxBuf := *rxPtr
	var totalRTT int64
	var successes int

burstLoop:
	for i := 0; i < burst; i++ {
		if i > 0 && spacing > 0 {
			timer := time.NewTimer(spacing)
			select {
			case <-ctx.Done():
				timer.Stop()
				break burstLoop
			case <-timer.C:
			}
		}
		seq := env.SenderState.NextSeq()
		t0Mono := platform.BootTimeNow().Nanoseconds()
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
		if _, err := conn.Write(txBuf[:n]); err != nil {
			out.ErrorReason = "send_failed"
			continue
		}

		// Loop reads until we receive the reply matching (instID, seq) or hit deadline.
		var reply wire.Probe2Frame
		var rn int
		matched := false
		for {
			var rerr error
			rn, rerr = conn.Read(rxBuf)
			if rerr != nil {
				out.ErrorReason = "timeout"
				break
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
			reply = rep
			matched = true
			break
		}
		if !matched {
			continue
		}

		t1Mono := platform.BootTimeNow().Nanoseconds()
		t4Wall := time.Now().UnixNano()

		netRTT, qf, qr, ipdv, rebased := ComputeProbe2Metrics(t0Mono, t1Mono, t1Wall, t4Wall, reply, owd)
		totalRTT += netRTT
		successes++
		if owd != nil {
			out.OWDForward = qf
			out.OWDReverse = qr
			out.Jitter = ipdv
			if rebased && env.Emitter != nil {
				env.Emitter.Emit(ctx, events.ProbeOWDRebase, map[string]any{
					"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
				})
			}
		}
	}

	if successes == 0 {
		if out.ErrorReason == "" {
			out.ErrorReason = "timeout"
		}
		return out
	}
	out.Success = true
	out.ErrorReason = ""
	out.RTT = time.Duration(totalRTT / int64(successes))
	return out
}

// Probe 3: TCP Connect + optional TLS 1.3 handshake + optional framed Probe 3 App-Ping.
func runTCP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	port := spec.GetTargetPort()
	if port == 0 {
		out.ErrorReason = "missing_target_port"
		return out
	}
	addr := net.JoinHostPort(dst.String(), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{
		Control: func(_, _ string, raw syscall.RawConn) error {
			_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
				IPv6: dst.Is6(),
				DSCP: uint8(spec.GetDscp()),
			})
			_, _ = platform.SetTCPUserTimeout(raw, time.Duration(spec.GetTimeoutMs())*time.Millisecond)
			return nil
		},
	}

	t0 := platform.BootTimeNow().Nanoseconds()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		out.ErrorReason = "tcp_connect_failed"
		return out
	}
	defer func() { _ = rawConn.Close() }()
	tConn := platform.BootTimeNow().Nanoseconds()
	if tConn > t0 {
		out.ConnectTime = time.Duration(tConn - t0)
		out.RTT = out.ConnectTime
	}

	if tc, ok := rawConn.(*net.TCPConn); ok {
		if retrans, err := platform.GetTCPRetransmits(tc); err == nil {
			out.Retransmits = uint32(retrans)
		}
	}

	ioConn := rawConn
	if spec.GetTls() {
		serverName := spec.GetTlsServerName()
		if serverName == "" {
			serverName = spec.GetTargetAddress()
		}
		tlsCfg := tlsutil.ProbeTLSConfig(env.TLSClient, serverName)
		tTLS0 := platform.BootTimeNow().Nanoseconds()
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			out.ErrorReason = "tls_handshake_failed"
			return out
		}
		tTLS1 := platform.BootTimeNow().Nanoseconds()
		if tTLS1 > tTLS0 {
			out.TLSTime = time.Duration(tTLS1 - tTLS0)
		}
		ioConn = tlsConn
	}

	if spec.GetAppPing() {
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
		tPing0 := platform.BootTimeNow().Nanoseconds()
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
		if _, err := ioConn.Write(buf); err != nil {
			out.ErrorReason = "app_ping_write_failed"
			return out
		}
		var rxHdr [2]byte
		if _, err := io.ReadFull(ioConn, rxHdr[:]); err != nil {
			out.ErrorReason = "app_ping_read_failed"
			return out
		}
		repLen := binary.BigEndian.Uint16(rxHdr[:])
		if err := wire.ValidateProbe3Len(repLen, requireHMAC); err != nil {
			out.ErrorReason = "app_ping_bad_length"
			return out
		}
		rxBody := make([]byte, repLen)
		if _, err := io.ReadFull(ioConn, rxBody); err != nil {
			out.ErrorReason = "app_ping_read_failed"
			return out
		}
		tPing1 := platform.BootTimeNow().Nanoseconds()
		reply, err := wire.DecodeProbe3Body(rxBody, requireHMAC)
		if err != nil || reply.InstanceID != instID || reply.Seq != seq {
			out.ErrorReason = "app_ping_mismatch"
			return out
		}
		if spec.GetTargetAgentId() != 0 && reply.SenderAgentID != spec.GetTargetAgentId() {
			out.ErrorReason = "app_ping_sender_mismatch"
			return out
		}
		if requireHMAC && !env.KeyRing.VerifyReply(listeners.ProtoTCPAppPing, env.SelfAgentID, spec.GetTargetAgentId(), wire.Probe3MACInput(rxBody), reply.HMACTag) {
			out.ErrorReason = "app_ping_hmac_fail"
			return out
		}
		if tPing1 > tPing0 {
			out.RTT = time.Duration(tPing1 - tPing0)
		}
	}

	out.Success = true
	return out
}

// Probe 6: Paris Path Analysis (TTL 1..max_hops with constant flow hash).
func runPath(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	maxHops := int(spec.GetMaxHops())
	if maxHops <= 0 || maxHops > 64 {
		maxHops = 30
	}
	if spec.GetPathProtocol() == "icmp" {
		return runPathICMP(ctx, env, spec, dst, instID, maxHops, out)
	}

	port := spec.GetTargetPort()
	if port == 0 {
		port = 33434
	}

	// Open UDP socket with fixed source port for Paris constant flow-hash.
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

	var hops []string
	tStart := platform.BootTimeNow().Nanoseconds()
	payload := make([]byte, 16)
	binary.BigEndian.PutUint32(payload[0:4], wire.Magic)
	binary.BigEndian.PutUint32(payload[4:8], instID.Lo32())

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
		hopT0 := platform.BootTimeNow().Nanoseconds()
		_, _ = conn.Write(payload)

		var hopAddr string
		var hopRTT time.Duration
		if errCh != nil {
			hopTimer := time.NewTimer(150 * time.Millisecond)
			select {
			case ev := <-errCh:
				hopTimer.Stop()
				hopAddr = ev.Responder.String()
				if ev.BootTimeNs > hopT0 {
					hopRTT = time.Duration(ev.BootTimeNs - hopT0)
				}
				if ev.Responder == dst || (ev.ICMPType == 3 && !dst.Is6()) || (ev.ICMPType == 1 && dst.Is6()) {
					reached = true
				}
			case <-hopTimer.C:
				hopAddr = "*"
			case <-ctx.Done():
				hopTimer.Stop()
				break ttlLoop
			}
		} else {
			hopAddr = "*"
		}
		hops = append(hops, hopAddr)
		if env.Emitter != nil {
			env.Emitter.Emit(ctx, events.ProbePathHop, map[string]any{
				"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
				"ttl":            ttl,
				"hop":            hopAddr,
				"rtt_ms":         hopRTT.Seconds() * 1000,
			})
		}
		if reached {
			break
		}
	}

	out.HopCount = len(hops)
	out.RTT = time.Duration(platform.BootTimeNow().Nanoseconds() - tStart)
	out.Success = reached
	if !reached && out.ErrorReason == "" {
		out.ErrorReason = "target_not_reached"
	}
	if env.Emitter != nil {
		env.Emitter.Emit(ctx, events.ProbePathTrace, map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"dst":            dst.String(),
			"hops":           hops,
			"reached":        reached,
		})
	}
	return out
}

func runPathICMP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, maxHops int, out Outcome) Outcome {
	network := "ip4:icmp"
	var echoType byte = 8
	var proto uint8 = 1
	if dst.Is6() {
		network = "ip6:ipv6-icmp"
		echoType = 128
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

	var hops []string
	tStart := platform.BootTimeNow().Nanoseconds()
	reached := false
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
		pkt := make([]byte, 8+wire.ICMPBodyMinSize)
		pkt[0] = echoType
		binary.BigEndian.PutUint16(pkt[4:6], instID.EchoID())
		binary.BigEndian.PutUint16(pkt[6:8], uint16(seq))
		hopT0 := platform.BootTimeNow().Nanoseconds()
		_, _ = wire.EncodeICMPBody(pkt[8:], wire.ICMPBody{
			InstanceIDLo: instID.Lo32(),
			Seq:          seq,
			TimestampNS:  hopT0,
		}, wire.ICMPBodyMinSize)
		if !dst.Is6() {
			binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))
		}
		_, _ = conn.Write(pkt)

		var hopAddr string
		var hopRTT time.Duration
		if errCh != nil {
			hopTimer := time.NewTimer(150 * time.Millisecond)
			select {
			case ev := <-errCh:
				hopTimer.Stop()
				hopAddr = ev.Responder.String()
				if ev.BootTimeNs > hopT0 {
					hopRTT = time.Duration(ev.BootTimeNs - hopT0)
				}
				if ev.IsEchoReply || ev.Responder == dst {
					reached = true
				}
			case <-hopTimer.C:
				hopAddr = "*"
			case <-ctx.Done():
				hopTimer.Stop()
				break icmpLoop
			}
		} else {
			hopAddr = "*"
		}
		hops = append(hops, hopAddr)
		if env.Emitter != nil {
			env.Emitter.Emit(ctx, events.ProbePathHop, map[string]any{
				"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
				"ttl":            ttl,
				"hop":            hopAddr,
				"rtt_ms":         hopRTT.Seconds() * 1000,
			})
		}
		if reached {
			break
		}
	}
	out.HopCount = len(hops)
	out.RTT = time.Duration(platform.BootTimeNow().Nanoseconds() - tStart)
	out.Success = reached
	if !reached && out.ErrorReason == "" {
		out.ErrorReason = "target_not_reached"
	}
	if env.Emitter != nil {
		env.Emitter.Emit(ctx, events.ProbePathTrace, map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"dst":            dst.String(),
			"hops":           hops,
			"reached":        reached,
		})
	}
	return out
}

// Probe 7: PMTUD binary search with DontFragment=true between min_mtu and max_mtu.
func runPMTUD(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	lo := int(spec.GetMinMtu())
	if lo <= 0 {
		lo = 1280
	}
	hi := int(spec.GetMaxMtu())
	if hi <= 0 {
		hi = 1500
	}
	if lo > hi {
		lo, hi = hi, lo
	}
	minRequired := lo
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

	anySuccess := false
	best := 0
	for lo <= hi && ctx.Err() == nil {
		mid := (lo + hi) / 2
		payloadBytes := mid - ipHdr - 8
		if payloadBytes < wire.ICMPBodyMinSize {
			payloadBytes = wire.ICMPBodyMinSize
		}
		subSpec := &v1.ProbeSpec{
			TestSetName:  spec.GetTestSetName(),
			ProbeName:    spec.GetProbeName(),
			TargetName:   spec.GetTargetName(),
			Type:         v1.ProbeType_PROBE_TYPE_ICMP,
			TimeoutMs:    500,
			PayloadBytes: ptrU32(uint32(payloadBytes)),
			DontFragment: ptrBool(true),
			Dscp:         spec.Dscp,
		}
		stepCtx, stepCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		res := runICMP(stepCtx, env, subSpec, dst, instID, out)
		stepCancel()

		if res.Success {
			anySuccess = true
			best = mid
			out.RTT = res.RTT
			lo = mid + 1
		} else {
			nextHi := mid - 1
			// Drain any Packet Too Big / Frag Needed hint from the ICMP demuxer to tighten hi.
			if errCh != nil {
				for drained := true; drained; {
					select {
					case ev := <-errCh:
						if ev.NextHopMTU > 0 && int(ev.NextHopMTU) < nextHi {
							nextHi = int(ev.NextHopMTU)
						}
					default:
						drained = false
					}
				}
			}
			hi = nextHi
		}
	}

	out.PathMTU = best
	out.Success = anySuccess && best >= minRequired
	if !out.Success && out.ErrorReason == "" {
		out.ErrorReason = "pmtud_failed"
	}
	if env.Emitter != nil {
		env.Emitter.Emit(ctx, events.ProbePMTUDSweep, map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"dst":            dst.String(),
			"path_mtu":       best,
		})
	}
	return out
}

// ComputeProbe2Metrics calculates the clamped network RTT and optional OWD/IPDV
// queueing deltas for a matched Probe 2 reply without heap allocations.
func ComputeProbe2Metrics(t0Mono, t1Mono, t1Wall, t4Wall int64, reply wire.Probe2Frame, owd *OWDTracker) (netRTT int64, qf, qr, ipdv time.Duration, rebased bool) {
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
		// Compute real 32-bit 100ns signed OWD legs from wall-clock timestamps:
		//   fwd = t2 - t1,  rev = t4 - t3  where t3 = t2 + reflect_delay_100ns
		t1_100 := uint32((t1Wall / 100) & 0xffffffff)
		t2_100 := reply.RecvTimestamp100
		t3_100 := t2_100 + reply.ReflectDelay100
		t4_100 := uint32((t4Wall / 100) & 0xffffffff)
		rawFwdNs := int64(int32(t2_100-t1_100)) * 100
		rawRevNs := int64(int32(t4_100-t3_100)) * 100
		qf, qr, ipdv, rebased = owd.Observe(netRTT, rawFwdNs, rawRevNs)
	}
	return netRTT, qf, qr, ipdv, rebased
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
