package probes_test

import (
	"context"
	"encoding/binary"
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

// TestICMPEchoIDMaskIPv4AndIPv6 satisfies the release-qualification gate
// (docs/release-qualification.md): verifies the 16-bit ICMP header Identifier
// (Echo.ID) is masked to uint16(instance_id_lo & 0xffff) on send and recovered
// and matched on receive across both IPv4 and IPv6, rejecting upper-16-bit or
// Echo.ID collisions.
func TestICMPEchoIDMaskIPv4AndIPv6(t *testing.T) {
	cases := []struct {
		name     string
		instID   wire.InstanceID
		wantEcho uint16
	}{
		{name: "high_and_low_bits", instID: wire.InstanceID{0x11, 0x22, 0x33, 0x44, 0xde, 0xad, 0xbe, 0xef}, wantEcho: 0xbeef},
		{name: "upper_16_nonzero_lower_zero", instID: wire.InstanceID{0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x01, 0x00, 0x00}, wantEcho: 0x0000},
		{name: "all_ones_upper", instID: wire.InstanceID{0x01, 0x02, 0x03, 0x04, 0xff, 0xff, 0x00, 0x42}, wantEcho: 0x0042},
	}

	for _, tc := range cases {
		for _, ipv6 := range []bool{false, true} {
			fam := "ipv4"
			if ipv6 {
				fam = "ipv6"
			}
			t.Run(tc.name+"_"+fam, func(t *testing.T) {
				if got := tc.instID.EchoID(); got != tc.wantEcho {
					t.Fatalf("EchoID() = 0x%04x, want 0x%04x", got, tc.wantEcho)
				}
				buf := make([]byte, 8+wire.ICMPBodyMinSize)
				seq := uint32(0x00030007) // upper 16 bits non-zero to verify full 32-bit body match
				n, err := probes.EncodeICMPEchoPacket(buf, ipv6, tc.instID, seq, 987654321, wire.ICMPBodyMinSize)
				if err != nil {
					t.Fatalf("EncodeICMPEchoPacket: %v", err)
				}
				if gotID := binary.BigEndian.Uint16(buf[4:6]); gotID != tc.wantEcho {
					t.Fatalf("wire Echo.ID = 0x%04x, want 0x%04x", gotID, tc.wantEcho)
				}
				if gotSeq := binary.BigEndian.Uint16(buf[6:8]); gotSeq != uint16(seq) {
					t.Fatalf("wire Echo.Seq = 0x%04x, want 0x%04x", gotSeq, uint16(seq))
				}
				if ipv6 {
					if buf[0] != 128 {
						t.Fatalf("ICMPv6 type = %d, want 128", buf[0])
					}
					if binary.BigEndian.Uint16(buf[2:4]) != 0 {
						t.Fatalf("ICMPv6 checksum must be 0 for kernel pseudo-header computation")
					}
				} else {
					if buf[0] != 8 {
						t.Fatalf("ICMPv4 type = %d, want 8", buf[0])
					}
					// Verify RFC 1071 checksum folds to 0xffff (complement == 0) over the full ICMPv4 message.
					var sum uint32
					for i := 0; i+1 < n; i += 2 {
						sum += uint32(buf[i])<<8 | uint32(buf[i+1])
					}
					if n%2 == 1 {
						sum += uint32(buf[n-1]) << 8
					}
					for sum>>16 != 0 {
						sum = (sum & 0xffff) + (sum >> 16)
					}
					if ^uint16(sum) != 0 {
						t.Fatalf("invalid RFC 1071 ICMPv4 checksum: residual 0x%04x", ^uint16(sum))
					}
				}

				// Construct reply: test bare ICMPv4/v6, standard 20B IPv4 header, and 24B IPv4 header with options (IHL=6).
				bareReply := append([]byte(nil), buf[:n]...)
				if ipv6 {
					bareReply[0] = 129
				} else {
					bareReply[0] = 0
				}
				if body, ok := probes.MatchICMPEchoReply(bareReply, ipv6, tc.instID, seq); !ok || body.InstanceIDLo != tc.instID.Lo32() || body.Seq != seq {
					t.Fatalf("MatchICMPEchoReply rejected valid bare %s reply", fam)
				}

				reply := bareReply
				if !ipv6 {
					// 24-byte IPv4 header (IHL=6 with 4 bytes of IP options).
					ipOptHdr := make([]byte, 24)
					ipOptHdr[0] = 0x46
					replyWithOpts := append(ipOptHdr, bareReply...)
					if _, ok := probes.MatchICMPEchoReply(replyWithOpts, false, tc.instID, seq); !ok {
						t.Fatalf("MatchICMPEchoReply rejected IPv4 reply with IP options (IHL=6)")
					}
					ipHdr := make([]byte, 20)
					ipHdr[0] = 0x45 // IPv4, IHL=5 (20 bytes)
					reply = append(ipHdr, bareReply...)
				}

				body, ok := probes.MatchICMPEchoReply(reply, ipv6, tc.instID, seq)
				if !ok {
					t.Fatalf("MatchICMPEchoReply rejected valid %s reply", fam)
				}
				if body.InstanceIDLo != tc.instID.Lo32() || body.Seq != seq {
					t.Fatalf("decoded body mismatch: %+v", body)
				}

				// Collision with same masked 16-bit Echo.Seq but different upper 16 bits of 32-bit Seq MUST be rejected.
				if _, ok := probes.MatchICMPEchoReply(reply, ipv6, tc.instID, seq^0x00010000); ok {
					t.Fatalf("MatchICMPEchoReply accepted colliding upper-16-bit Seq")
				}

				// Collision with same masked 16-bit Echo.ID but different upper 16 bits of InstanceIDLo MUST be rejected.
				collidingInst := tc.instID
				collidingInst[5] ^= 0x01
				if collidingInst.EchoID() != tc.instID.EchoID() {
					t.Fatalf("test bug: expected identical EchoID")
				}
				if _, ok := probes.MatchICMPEchoReply(reply, ipv6, collidingInst, seq); ok {
					t.Fatalf("MatchICMPEchoReply accepted colliding upper-16-bit InstanceIDLo")
				}

				// Wrong Echo.ID in header MUST be rejected.
				badEcho := append([]byte(nil), reply...)
				hdrOff := 0
				if !ipv6 {
					hdrOff = 20
				}
				binary.BigEndian.PutUint16(badEcho[hdrOff+4:hdrOff+6], tc.wantEcho^0x0001)
				if _, ok := probes.MatchICMPEchoReply(badEcho, ipv6, tc.instID, seq); ok {
					t.Fatalf("MatchICMPEchoReply accepted corrupted Echo.ID")
				}
			})
		}
	}
}
