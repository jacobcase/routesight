package icmperr_test

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/jacobcase/routesight/go/internal/icmperr"
)

func TestDemuxerRedirectDropAndFragNeededMTU(t *testing.T) {
	d := icmperr.NewDemuxer(nil, nil, 8)
	dst := netip.MustParseAddr("198.51.100.10")
	hop := netip.MustParseAddr("198.51.100.1")

	ch, unsub := d.Subscribe(icmperr.MatchKey{Proto: 1, EchoID: 0x1234, TargetAddr: dst})
	defer unsub()

	// 1. ICMP Redirect (Type 5) must be dropped and counted.
	redir := make([]byte, 36)
	redir[0] = 5
	d.HandleICMPv4(context.Background(), hop, redir)
	if d.RedirectsDropped.Load() != 1 {
		t.Fatalf("expected 1 redirect dropped, got %d", d.RedirectsDropped.Load())
	}

	// 2. ICMPv4 Dest Unreachable / Frag Needed (Type 3, Code 4, MTU=1420) with 28B quote.
	pkt := make([]byte, 8+20+8)
	pkt[0] = 3
	pkt[1] = 4
	binary.BigEndian.PutUint16(pkt[6:8], 1420)
	// Quoted IPv4 header: ver=4, ihl=5, proto=1 (ICMP), dst=198.51.100.10
	pkt[8] = 0x45
	pkt[8+9] = 1
	copy(pkt[8+16:8+20], dst.AsSlice())
	// Quoted ICMP Echo: type=8, code=0, id=0x1234, seq=7
	pkt[8+20] = 8
	binary.BigEndian.PutUint16(pkt[8+24:8+26], 0x1234)
	binary.BigEndian.PutUint16(pkt[8+26:8+28], 7)

	d.HandleICMPv4(context.Background(), hop, pkt)
	select {
	case ev := <-ch:
		if ev.NextHopMTU != 1420 || ev.EchoID != 0x1234 || ev.Seq != 7 || ev.Responder != hop {
			t.Fatalf("unexpected demuxed event: %+v", ev)
		}
	default:
		t.Fatal("expected demuxed Frag Needed event")
	}
}
