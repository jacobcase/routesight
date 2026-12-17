//go:build !race

package listeners_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/listeners"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/wire"
)

// TestListenerHotPathZeroAllocs satisfies the docs/release-qualification.md
// "Agent hot-path zero-allocation benchmark gate" for Probe 2 listener receive,
// HMAC verification, 64-shard replay check, in-place rewrite, and HMAC re-sign.
func TestListenerHotPathZeroAllocs(t *testing.T) {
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
		Name: "udp_hot",
		Auth: v1.AuthMode_AUTH_MODE_HMAC,
	}, 2, kr, nil)

	_, signer, _, ok := kr.PrimaryFor(listeners.ProtoUDP, 1, 2)
	if !ok {
		t.Fatal("missing primary signer")
	}
	var salt [32]byte
	instID := wire.DeriveInstanceID(salt, 1, "ts/udp/edge-2")
	srcIP := netip.MustParseAddr("192.0.2.50")
	ctx := context.Background()
	pkt := make([]byte, wire.Probe2MinSizeAuthHMAC)
	var seq uint64 = 1

	// Warm up replay slab entry & HMAC pool.
	for i := 0; i < 4; i++ {
		_, _ = wire.EncodeProbe2(pkt, wire.Probe2Frame{
			Version:       wire.Probe2VersionV1,
			InstanceID:    instID,
			Seq:           seq,
			TimestampNS:   1000,
			SenderAgentID: 1,
			TargetAgentID: 2,
		}, len(pkt), signer)
		if _, ok := proc.ProcessPacket(ctx, pkt, srcIP); !ok {
			t.Fatal("warmup packet rejected")
		}
		seq++
	}

	allocs := testing.AllocsPerRun(500, func() {
		_, _ = wire.EncodeProbe2(pkt, wire.Probe2Frame{
			Version:       wire.Probe2VersionV1,
			InstanceID:    instID,
			Seq:           seq,
			TimestampNS:   1000,
			SenderAgentID: 1,
			TargetAgentID: 2,
		}, len(pkt), signer)
		_, _ = proc.ProcessPacket(ctx, pkt, srcIP)
		seq++
	})
	if allocs != 0 {
		t.Fatalf("Probe 2 encode + listener ProcessPacket hot path allocated %.2f allocs/op (must be 0)", allocs)
	}
}
