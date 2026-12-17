package wire_test

import (
	"encoding/binary"
	"testing"

	"github.com/jacobcase/routesight/go/internal/wire"
)

// TestICMPEchoIDMaskIPv4AndIPv6 satisfies the docs/release-qualification.md
// "ICMP Echo.ID mask" test commitment: verifies Echo.ID == uint16(instance_id_lo & 0xffff)
// on send and recovery/matching on receive across both IPv4 (Type 8/0) and IPv6 (Type 128/129).
func TestICMPEchoIDMaskIPv4AndIPv6(t *testing.T) {
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	id := wire.DeriveInstanceID(salt, 42, "mesh/p1_icmp/target-1")
	wantEchoID := uint16(id.Lo32() & 0xffff)
	if id.EchoID() != wantEchoID {
		t.Fatalf("EchoID()=0x%04x, want 0x%04x (uint16(Lo32 & 0xffff))", id.EchoID(), wantEchoID)
	}

	for _, tc := range []struct {
		name      string
		reqType   byte
		replyType byte
	}{
		{"IPv4", 8, 0},
		{"IPv6", 128, 129},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := make([]byte, 8+wire.ICMPBodyMinSize)
			pkt[0] = tc.reqType
			binary.BigEndian.PutUint16(pkt[4:6], id.EchoID())
			binary.BigEndian.PutUint16(pkt[6:8], 99)
			n, err := wire.EncodeICMPBody(pkt[8:], wire.ICMPBody{
				InstanceIDLo: id.Lo32(),
				Seq:          99,
				TimestampNS:  123456789,
			}, wire.ICMPBodyMinSize)
			if err != nil || n != wire.ICMPBodyMinSize {
				t.Fatalf("EncodeICMPBody: n=%d err=%v", n, err)
			}

			// Simulate reply echo preserving Identifier & payload.
			pkt[0] = tc.replyType
			gotEchoID := binary.BigEndian.Uint16(pkt[4:6])
			body, err := wire.DecodeICMPBody(pkt[8:])
			if err != nil {
				t.Fatalf("DecodeICMPBody: %v", err)
			}
			if gotEchoID != uint16(body.InstanceIDLo&0xffff) {
				t.Fatalf("header Echo.ID 0x%04x != masked body InstanceIDLo 0x%04x", gotEchoID, uint16(body.InstanceIDLo&0xffff))
			}
			if body.Seq != 99 || body.TimestampNS != 123456789 {
				t.Fatalf("decoded body mismatch: %+v", body)
			}
		})
	}
}
