package probes

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/icmperr"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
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

// Probe 1: ICMP Echo (supports unprivileged udp4/udp6 ICMP sockets and raw fallback).
func runICMP(ctx context.Context, env RunEnv, spec *v1.ProbeSpec, dst netip.Addr, instID wire.InstanceID, out Outcome) Outcome {
	network := "ip4:icmp"
	var echoType byte = 8
	var replyType byte
	if dst.Is6() {
		network = "ip6:ipv6-icmp"
		echoType = 128
		replyType = 129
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
	pkt := make([]byte, 8+payloadBytes)
	pkt[0] = echoType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], instID.EchoID())
	binary.BigEndian.PutUint16(pkt[6:8], uint16(seq))

	t0 := platform.BootTimeNow().Nanoseconds()
	_, _ = wire.EncodeICMPBody(pkt[8:], wire.ICMPBody{
		InstanceIDLo: instID.Lo32(),
		Seq:          seq,
		TimestampNS:  t0,
	}, payloadBytes)
	if !dst.Is6() {
		cs := icmpChecksum(pkt)
		binary.BigEndian.PutUint16(pkt[2:4], cs)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(pkt); err != nil {
		out.ErrorReason = "send_failed"
		return out
	}

	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			out.ErrorReason = "timeout"
			return out
		}
		t1 := platform.BootTimeNow().Nanoseconds()
		// Strip IPv4 header on raw ip4:icmp sockets if present.
		msg := buf[:n]
		if !dst.Is6() && len(msg) >= 20 && (msg[0]>>4) == 4 {
			ihl := int(msg[0]&0x0f) * 4
			if ihl >= 20 && len(msg) >= ihl+8 {
				msg = msg[ihl:]
			}
		}
		if len(msg) < 8+wire.ICMPBodyMinSize || msg[0] != replyType {
			continue
		}
		if binary.BigEndian.Uint16(msg[4:6]) != instID.EchoID() {
			continue
		}
		body, err := wire.DecodeICMPBody(msg[8:])
		if err != nil || body.InstanceIDLo != instID.Lo32() || body.Seq != seq {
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
	var signer *wirehmac.Signer
	if requireHMAC {
		if env.KeyRing == nil {
			out.ErrorReason = "missing_keyring"
			return out
		}
		_, s, ok := env.KeyRing.PrimaryFor(env.SelfAgentID, spec.GetTargetAgentId())
		if !ok || s == nil {
			out.ErrorReason = "no_pair_key"
			return out
		}
		signer = s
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

	txBuf := make([]byte, pktSize)
	rxBuf := make([]byte, 2048)
	var totalRTT int64
	var successes int

	for i := 0; i < burst; i++ {
		if i > 0 && spacing > 0 {
			select {
			case <-ctx.Done():
				break
			case <-time.After(spacing):
			}
		}
		seq := env.SenderState.NextSeq()
		t0 := platform.BootTimeNow().Nanoseconds()
		n, err := wire.EncodeProbe2(txBuf, wire.Probe2Frame{
			Version:       wire.Probe2VersionV1,
			InstanceID:    instID,
			Seq:           seq,
			TimestampNS:   t0,
			SenderAgentID: env.SelfAgentID,
			TargetAgentID: spec.GetTargetAgentId(),
		}, pktSize, signer)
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
		rn, err := conn.Read(rxBuf)
		if err != nil {
			out.ErrorReason = "timeout"
			continue
		}
		t1 := platform.BootTimeNow().Nanoseconds()
		reply, err := wire.DecodeProbe2(rxBuf[:rn], requireHMAC)
		if err != nil || reply.InstanceID != instID || reply.Seq != seq {
			out.ErrorReason = "reply_mismatch"
			continue
		}
		if requireHMAC && !signer.Verify16(wire.Probe2MACInput(rxBuf[:rn]), reply.HMACTag) {
			out.ErrorReason = "reply_hmac_fail"
			continue
		}

		rawRTT := t1 - t0
		if rawRTT < 0 {
			rawRTT = 0
		}
		// Clamp reflect_delay_100ns so it can never exceed rawRTT.
		reflectNs := int64(reply.ReflectDelay100) * 100
		if reflectNs > rawRTT {
			reflectNs = rawRTT
		}
		netRTT := rawRTT - reflectNs
		totalRTT += netRTT
		successes++

		if owd != nil {
			halfRTT := netRTT / 2
			qf, qr, ipdv, rebased := owd.Observe(netRTT, halfRTT, halfRTT)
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
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: spec.GetTlsServerName(),
		}
		if env.TLSClient != nil {
			tlsCfg = env.TLSClient.Clone()
			if spec.GetTlsServerName() != "" {
				tlsCfg.ServerName = spec.GetTlsServerName()
			}
		}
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
		var signer *wirehmac.Signer
		if requireHMAC {
			if env.KeyRing == nil {
				out.ErrorReason = "missing_keyring"
				return out
			}
			_, s, ok := env.KeyRing.PrimaryFor(env.SelfAgentID, spec.GetTargetAgentId())
			if !ok || s == nil {
				out.ErrorReason = "no_pair_key"
				return out
			}
			signer = s
		}
		pktSize := 2 + wire.Probe3MinLenNoHMAC
		if requireHMAC {
			pktSize = 2 + wire.Probe3MinLenHMAC
		}
		buf := make([]byte, pktSize)
		seq := env.SenderState.NextSeq()
		tPing0 := platform.BootTimeNow().Nanoseconds()
		_, err := wire.EncodeProbe3(buf, wire.Probe3Frame{
			SenderAgentID:   env.SelfAgentID,
			TargetAgentID:   spec.GetTargetAgentId(),
			InstanceID:      instID,
			Seq:             seq,
			SendTimestampNS: tPing0,
		}, pktSize, signer)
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
		if _, err := io.ReadFull(ioConn, buf); err != nil {
			out.ErrorReason = "app_ping_read_failed"
			return out
		}
		tPing1 := platform.BootTimeNow().Nanoseconds()
		body := buf[2:]
		reply, err := wire.DecodeProbe3Body(body, requireHMAC)
		if err != nil || reply.InstanceID != instID || reply.Seq != seq {
			out.ErrorReason = "app_ping_mismatch"
			return out
		}
		if requireHMAC && !signer.Verify16(wire.Probe3MACInput(body), reply.HMACTag) {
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
			select {
			case ev := <-errCh:
				hopAddr = ev.Responder.String()
				if ev.BootTimeNs > hopT0 {
					hopRTT = time.Duration(ev.BootTimeNs - hopT0)
				}
				if ev.Responder == dst || (ev.ICMPType == 3 && !dst.Is6()) || (ev.ICMPType == 1 && dst.Is6()) {
					reached = true
				}
			case <-time.After(150 * time.Millisecond):
				hopAddr = "*"
			case <-ctx.Done():
				break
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
	out.Success = reached || len(hops) > 0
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
	ipHdr := 20
	if dst.Is6() {
		ipHdr = 40
	}

	best := lo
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
		res := runICMP(ctx, env, subSpec, dst, instID, out)
		if res.Success {
			best = mid
			out.RTT = res.RTT
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	out.PathMTU = best
	out.Success = best >= int(spec.GetMinMtu())
	if env.Emitter != nil {
		env.Emitter.Emit(ctx, events.ProbePMTUDSweep, map[string]any{
			"probe_instance": FormatInstanceKey(spec.GetTestSetName(), spec.GetProbeName(), spec.GetTargetName()),
			"dst":            dst.String(),
			"path_mtu":       best,
		})
	}
	return out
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
