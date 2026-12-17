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
)

func TestSenderStatePersistenceAndMonotonicSeqFloor(t *testing.T) {
	dir := t.TempDir()
	ss1, reset1, err := probes.LoadOrInitSenderState(dir)
	if err != nil || reset1 {
		t.Fatalf("LoadOrInitSenderState 1: reset=%v err=%v", reset1, err)
	}
	salt1 := ss1.Salt()
	seq1 := ss1.NextSeq()
	if seq1 == 0 {
		t.Fatal("expected positive seq")
	}

	// Simulate restart: salt must be preserved and seq must jump strictly above previous floor.
	ss2, reset2, err := probes.LoadOrInitSenderState(dir)
	if err != nil || reset2 {
		t.Fatalf("LoadOrInitSenderState 2: reset=%v err=%v", reset2, err)
	}
	if ss2.Salt() != salt1 {
		t.Fatal("instance_salt changed across restart")
	}
	seq2 := ss2.NextSeq()
	if seq2 <= seq1 {
		t.Fatalf("expected post-restart seq %d > pre-restart seq %d", seq2, seq1)
	}
}

func TestOWDTrackerRebaseAndIPDV(t *testing.T) {
	tr := probes.NewOWDTracker(100 * time.Millisecond)
	qf1, qr1, ipdv1, reb1 := tr.Observe(10_000_000, 5_000_000, 5_000_000)
	if qf1 != 0 || qr1 != 0 || ipdv1 != 0 || reb1 {
		t.Fatalf("first sample unexpected: %v %v %v %v", qf1, qr1, ipdv1, reb1)
	}
	qf2, _, ipdv2, reb2 := tr.Observe(15_000_000, 8_000_000, 7_000_000)
	if qf2 != 3*time.Millisecond || ipdv2 != 5*time.Millisecond || reb2 {
		t.Fatalf("second sample unexpected: qf=%v ipdv=%v reb=%v", qf2, ipdv2, reb2)
	}
	// Sudden +200ms step in both directions triggers rebase.
	_, _, _, reb3 := tr.Observe(410_000_000, 205_000_000, 205_000_000)
	if !reb3 {
		t.Fatal("expected rebase on 200ms step")
	}
}

func TestProbe2InMemoryHMACReflectRoundTrip(t *testing.T) {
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
		{KeyId: 1, SenderAgentId: 1, PeerAgentId: 2, Protocol: listeners.ProtoUDP, PairKey: reqKey[:], ReplyPairKey: repKey[:], Primary: true},
	})
	proc := listeners.NewUDPProcessor(&v1.ListenerSpec{
		Name: "udp_main",
		Auth: v1.AuthMode_AUTH_MODE_HMAC,
	}, 2, kr, nil)

	_, reqSigner, repSigner, ok := kr.PrimaryFor(listeners.ProtoUDP, 1, 2)
	if !ok {
		t.Fatal("missing primary signer")
	}
	var salt [32]byte
	instID := wire.DeriveInstanceID(salt, 1, "ts/udp/edge-2")
	pkt := make([]byte, wire.Probe2MinSizeAuthHMAC)
	n, err := wire.EncodeProbe2(pkt, wire.Probe2Frame{
		Version:       wire.Probe2VersionV1,
		InstanceID:    instID,
		Seq:           42,
		TimestampNS:   123456,
		SenderAgentID: 1,
		TargetAgentID: 2,
	}, len(pkt), reqSigner)
	if err != nil {
		t.Fatal(err)
	}

	replyLen, ok := proc.ProcessPacket(context.Background(), pkt[:n], netip.MustParseAddr("192.0.2.1"))
	if !ok || replyLen != n {
		t.Fatalf("expected valid HMAC reflection, ok=%v len=%d", ok, replyLen)
	}
	rep, err := wire.DecodeProbe2(pkt[:replyLen], true)
	if err != nil || rep.SenderAgentID != 2 || !repSigner.Verify16(wire.Probe2MACInput(pkt[:replyLen]), rep.HMACTag) {
		t.Fatalf("reply verify failed: rep=%+v err=%v", rep, err)
	}
	// Request key must NOT verify reply (directional separation prevents reflection forgery).
	if reqSigner.Verify16(wire.Probe2MACInput(pkt[:replyLen]), rep.HMACTag) {
		t.Fatal("request-direction key must not verify reply MAC")
	}
	// Replay of identical packet (re-encoded with seq=42) must be dropped.
	_, _ = wire.EncodeProbe2(pkt, wire.Probe2Frame{
		Version:       wire.Probe2VersionV1,
		InstanceID:    instID,
		Seq:           42,
		TimestampNS:   123456,
		SenderAgentID: 1,
		TargetAgentID: 2,
	}, len(pkt), reqSigner)
	if _, ok := proc.ProcessPacket(context.Background(), pkt[:n], netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("replayed seq=42 must be dropped")
	}
}
