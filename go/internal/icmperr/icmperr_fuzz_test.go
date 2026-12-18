package icmperr

import (
	"context"
	"net/netip"
	"testing"
)

func FuzzHandleICMPv4(f *testing.F) {
	// Seed 1: ICMPv4 Redirect (Type 5)
	f.Add([]byte{5, 0, 0, 0, 10, 0, 0, 1})
	// Seed 2: ICMPv4 Echo Reply (Type 0, Code 0)
	f.Add([]byte{0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, 'R', 'S', 'G', 'T', 1, 0, 0, 0, 0, 0, 0, 7})
	// Seed 3: ICMPv4 Frag Needed (Type 3, Code 4) with IPv4 header + UDP/Probe2 quote
	v4Quote := make([]byte, 8+20+29)
	v4Quote[0] = 3
	v4Quote[1] = 4
	v4Quote[6] = 0x05
	v4Quote[7] = 0xdc // MTU 1500
	v4Quote[8] = 0x45 // IPv4, IHL=20
	v4Quote[17] = 17  // UDP
	v4Quote[24], v4Quote[25], v4Quote[26], v4Quote[27] = 192, 0, 2, 10
	// Inner UDP header + RouteSight magic
	v4Quote[28], v4Quote[29] = 0x10, 0x00
	v4Quote[30], v4Quote[31] = 0x20, 0x00
	v4Quote[36], v4Quote[37], v4Quote[38], v4Quote[39] = 'R', 'S', 'G', 'T'
	f.Add(v4Quote)
	// Seed 4: ICMPv4 Time Exceeded (Type 11) with quoted TCP SYN
	v4TCP := make([]byte, 8+20+20)
	v4TCP[0] = 11
	v4TCP[8] = 0x45
	v4TCP[17] = 6
	v4TCP[24], v4TCP[25], v4TCP[26], v4TCP[27] = 198, 51, 100, 2
	f.Add(v4TCP)
	// Seed 5: Truncated / malformed
	f.Add([]byte{3, 3, 0})

	d := NewDemuxer(nil, nil, 8)
	ch, unsub := d.Subscribe(MatchKey{Proto: 17, SrcPort: 0x1000, DstPort: 0x2000})
	defer unsub()
	responder := netip.MustParseAddr("192.0.2.1")
	ctx := context.Background()

	f.Fuzz(func(t *testing.T, pkt []byte) {
		d.HandleICMPv4(ctx, responder, pkt)
		// Drain channel so fuzz iterations exercise steady-state and overflow paths cleanly.
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	})
}

func FuzzHandleICMPv6(f *testing.F) {
	// Seed 1: ICMPv6 Redirect (Type 137)
	f.Add([]byte{137, 0, 0, 0, 0, 0, 0, 0})
	// Seed 2: ICMPv6 Echo Reply (Type 129)
	f.Add([]byte{129, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02})
	// Seed 3: ICMPv6 Packet Too Big (Type 2) with IPv6 header + UDP quote
	v6Quote := make([]byte, 8+40+29)
	v6Quote[0] = 2
	v6Quote[6] = 0x05
	v6Quote[7] = 0x00 // MTU 1280
	v6Quote[8] = 0x60 // IPv6
	v6Quote[14] = 17  // Next Header = UDP
	v6Quote[47] = 1   // dst ::1
	v6Quote[48], v6Quote[49] = 0x11, 0x11
	v6Quote[50], v6Quote[51] = 0x22, 0x22
	f.Add(v6Quote)
	// Seed 4: ICMPv6 Time Exceeded (Type 3) with quoted ICMPv6 Echo
	v6ICMP := make([]byte, 8+40+20)
	v6ICMP[0] = 3
	v6ICMP[8] = 0x60
	v6ICMP[14] = 58
	f.Add(v6ICMP)
	// Seed 5: Short packet
	f.Add([]byte{1, 0})

	d := NewDemuxer(nil, nil, 8)
	ch, unsub := d.Subscribe(MatchKey{Proto: 58, EchoID: 0xabcd})
	defer unsub()
	responder := netip.MustParseAddr("2001:db8::1")
	ctx := context.Background()

	f.Fuzz(func(t *testing.T, pkt []byte) {
		d.HandleICMPv6(ctx, responder, pkt)
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	})
}
