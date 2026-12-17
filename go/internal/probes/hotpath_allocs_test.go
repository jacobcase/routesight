//go:build !race

package probes_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/prometheus/client_golang/prometheus"
)

// TestProbe1AndProbe2HotPathZeroAllocs enforces the release-qualification gate
// (docs/release-qualification.md): steady-state Probe 1 (ICMPv4/v6) and
// Probe 2 (UDP two-way HMAC) send/receive + cached metric update paths MUST
// measure 0 allocs/op.
func TestProbe1AndProbe2HotPathZeroAllocs(t *testing.T) {
	reg := prometheus.NewRegistry()
	rttHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "test_probe_rtt_seconds",
		Help:    "test",
		Buckets: []float64{0.001, 0.01, 0.1},
	}, []string{"probe", "target"})
	sampleCounter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "test_probe_samples_total",
		Help: "test",
	}, []string{"probe", "target", "outcome"})
	reg.MustRegister(rttHist, sampleCounter)

	// Cached metric handles (zero label lookup per sample in steady state).
	p1Obs := rttHist.WithLabelValues("icmp", "edge-2")
	p1Cnt := sampleCounter.WithLabelValues("icmp", "edge-2", "ok")
	p2Obs := rttHist.WithLabelValues("udp_twoway", "edge-2")
	p2Cnt := sampleCounter.WithLabelValues("udp_twoway", "edge-2", "ok")

	var salt [32]byte
	salt[0] = 0x5a
	inst1 := wire.DeriveInstanceID(salt, 1, "ts/icmp/edge-2")
	icmpBuf := make([]byte, 8+wire.ICMPBodyMinSize)

	// Probe 1 steady-state hot path (IPv4 + IPv6 encode, reply transform, decode/match, metric update).
	var p1Seq uint32 = 1
	p1Allocs := testing.AllocsPerRun(500, func() {
		p1Seq++
		ipv6 := (p1Seq & 1) == 1
		n, err := probes.EncodeICMPEchoPacket(icmpBuf, ipv6, inst1, p1Seq, 1_000_000, wire.ICMPBodyMinSize)
		if err != nil {
			t.Fatal(err)
		}
		// Simulate echo reply in-place.
		if ipv6 {
			icmpBuf[0] = 129
		} else {
			icmpBuf[0] = 0
		}
		body, ok := probes.MatchICMPEchoReply(icmpBuf[:n], ipv6, inst1, p1Seq)
		if !ok || body.Seq != p1Seq {
			t.Fatal("probe 1 reply mismatch")
		}
		p1Obs.Observe(0.002)
		p1Cnt.Inc()
	})
	if p1Allocs != 0 {
		t.Fatalf("Probe 1 steady-state hot path allocated %.2f allocs/op (must be 0)", p1Allocs)
	}

	// Probe 2 steady-state hot path (HMAC request encode -> listener reflect -> HMAC reply verify -> OWD -> metric update).
	mk, _ := crypto.NewMasterKey(make([]byte, 32))
	psk, _ := crypto.GenerateRandomBytes(crypto.PSKSize)
	reqKey, err := crypto.DerivePairKey(mk, psk, crypto.ProtocolUDP, crypto.DirectionRequest, 1, 2, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	repKey, err := crypto.DerivePairKey(mk, psk, crypto.ProtocolUDP, crypto.DirectionReply, 1, 2, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	kr := listeners.NewKeyRing([]*v1.KeyEntry{
		{
			KeyId:         1,
			SenderAgentId: 1,
			PeerAgentId:   2,
			Protocol:      listeners.ProtoUDP,
			PairKey:       reqKey[:],
			ReplyPairKey:  repKey[:],
			Primary:       true,
		},
	})
	proc := listeners.NewUDPProcessor(&v1.ListenerSpec{
		Name: "udp_main",
		Auth: v1.AuthMode_AUTH_MODE_HMAC,
	}, 2, kr, nil)
	_, reqSigner, _, ok := kr.PrimaryFor(listeners.ProtoUDP, 1, 2)
	if !ok {
		t.Fatal("missing primary signer")
	}

	inst2 := wire.DeriveInstanceID(salt, 1, "ts/udp/edge-2")
	pkt := make([]byte, wire.Probe2MinSizeAuthHMAC)
	srcAddr := netip.MustParseAddr("192.0.2.10")
	ctx := context.Background()
	owd := probes.NewOWDTracker(100 * time.Millisecond)

	// Warm replay slab entry & OWD baseline.
	n, _ := wire.EncodeProbe2(pkt, wire.Probe2Frame{
		Version: wire.Probe2VersionV1, InstanceID: inst2, Seq: 1, TimestampNS: 1_000_000, SenderAgentID: 1, TargetAgentID: 2,
	}, len(pkt), reqSigner)
	_, _ = proc.ProcessPacket(ctx, pkt[:n], srcAddr)
	owd.Observe(2_000_000, 1_000_000, 1_000_000)

	var p2Seq uint64 = 10
	p2Allocs := testing.AllocsPerRun(500, func() {
		p2Seq++
		n, err := wire.EncodeProbe2(pkt, wire.Probe2Frame{
			Version:       wire.Probe2VersionV1,
			InstanceID:    inst2,
			Seq:           p2Seq,
			TimestampNS:   1_000_000,
			SenderAgentID: 1,
			TargetAgentID: 2,
		}, len(pkt), reqSigner)
		if err != nil {
			t.Fatal(err)
		}
		replyLen, ok := proc.ProcessPacket(ctx, pkt[:n], srcAddr)
		if !ok || replyLen != n {
			t.Fatal("listener rejected probe 2 packet")
		}
		rep, err := wire.DecodeProbe2(pkt[:replyLen], true)
		if err != nil || rep.InstanceID != inst2 || rep.Seq != p2Seq {
			t.Fatal("probe 2 decode mismatch")
		}
		if !kr.VerifyReply(listeners.ProtoUDP, 1, 2, wire.Probe2MACInput(pkt[:replyLen]), rep.HMACTag) {
			t.Fatal("probe 2 reply HMAC verify failed")
		}
		netRTT, _, _, _, _ := probes.ComputeProbe2Metrics(10_000_000, 12_500_000, 1_000_000, 3_500_000, rep, owd)
		p2Obs.Observe(float64(netRTT) / 1e9)
		p2Cnt.Inc()
	})
	if p2Allocs != 0 {
		t.Fatalf("Probe 2 steady-state hot path allocated %.2f allocs/op (must be 0)", p2Allocs)
	}

	// Verify dirty reused buffers never leak stale padding bytes onto the wire.
	dirtyICMP := make([]byte, 64)
	for i := range dirtyICMP {
		dirtyICMP[i] = 0xee
	}
	if _, err := probes.EncodeICMPEchoPacket(dirtyICMP, false, inst1, 100, 123, 56); err != nil {
		t.Fatal(err)
	}
	for i := 8 + wire.ICMPBodyMinSize; i < len(dirtyICMP); i++ {
		if dirtyICMP[i] != 0 {
			t.Fatalf("dirty ICMP padding leaked byte 0x%02x at offset %d", dirtyICMP[i], i)
		}
	}
	dirtyUDP := make([]byte, 128)
	for i := range dirtyUDP {
		dirtyUDP[i] = 0xdd
	}
	if _, err := wire.EncodeProbe2(dirtyUDP, wire.Probe2Frame{
		Version: wire.Probe2VersionV1, InstanceID: inst2, Seq: 9999, TimestampNS: 123, SenderAgentID: 1, TargetAgentID: 2,
	}, len(dirtyUDP), reqSigner); err != nil {
		t.Fatal(err)
	}
	for i := wire.Probe2HeaderSize; i < len(dirtyUDP)-16; i++ {
		if dirtyUDP[i] != 0 {
			t.Fatalf("dirty Probe 2 body leaked byte 0x%02x at offset %d", dirtyUDP[i], i)
		}
	}
}

func BenchmarkProbe1HotPath(b *testing.B) {
	var salt [32]byte
	inst := wire.DeriveInstanceID(salt, 1, "ts/icmp/edge-2")
	buf := make([]byte, 8+wire.ICMPBodyMinSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seq := uint32(i + 1)
		n, _ := probes.EncodeICMPEchoPacket(buf, false, inst, seq, 1_000_000, wire.ICMPBodyMinSize)
		buf[0] = 0
		_, _ = probes.MatchICMPEchoReply(buf[:n], false, inst, seq)
	}
}

func BenchmarkProbe2HotPath(b *testing.B) {
	mk, _ := crypto.NewMasterKey(make([]byte, 32))
	psk, _ := crypto.GenerateRandomBytes(crypto.PSKSize)
	reqKey, _ := crypto.DerivePairKey(mk, psk, crypto.ProtocolUDP, crypto.DirectionRequest, 1, 2, 1, 1)
	repKey, _ := crypto.DerivePairKey(mk, psk, crypto.ProtocolUDP, crypto.DirectionReply, 1, 2, 1, 1)
	kr := listeners.NewKeyRing([]*v1.KeyEntry{
		{KeyId: 1, SenderAgentId: 1, PeerAgentId: 2, Protocol: listeners.ProtoUDP, PairKey: reqKey[:], ReplyPairKey: repKey[:], Primary: true},
	})
	proc := listeners.NewUDPProcessor(&v1.ListenerSpec{Name: "udp_bench", Auth: v1.AuthMode_AUTH_MODE_HMAC}, 2, kr, nil)
	_, reqSigner, _, _ := kr.PrimaryFor(listeners.ProtoUDP, 1, 2)
	var salt [32]byte
	inst := wire.DeriveInstanceID(salt, 1, "ts/udp/edge-2")
	pkt := make([]byte, wire.Probe2MinSizeAuthHMAC)
	src := netip.MustParseAddr("192.0.2.10")
	ctx := context.Background()
	owd := probes.NewOWDTracker(100 * time.Millisecond)

	// Warm replay entry.
	_, _ = wire.EncodeProbe2(pkt, wire.Probe2Frame{Version: wire.Probe2VersionV1, InstanceID: inst, Seq: 1, TimestampNS: 1, SenderAgentID: 1, TargetAgentID: 2}, len(pkt), reqSigner)
	_, _ = proc.ProcessPacket(ctx, pkt, src)
	owd.Observe(2_000_000, 1_000_000, 1_000_000)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seq := uint64(i + 2)
		n, _ := wire.EncodeProbe2(pkt, wire.Probe2Frame{Version: wire.Probe2VersionV1, InstanceID: inst, Seq: seq, TimestampNS: 1_000_000, SenderAgentID: 1, TargetAgentID: 2}, len(pkt), reqSigner)
		rlen, _ := proc.ProcessPacket(ctx, pkt[:n], src)
		rep, _ := wire.DecodeProbe2(pkt[:rlen], true)
		_ = kr.VerifyReply(listeners.ProtoUDP, 1, 2, wire.Probe2MACInput(pkt[:rlen]), rep.HMACTag)
		_, _, _, _, _ = probes.ComputeProbe2Metrics(10_000_000, 12_000_000, 1_000_000, 3_000_000, rep, owd)
	}
}
