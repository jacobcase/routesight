// Package icmperr implements the shared ICMPv4/v6 error demuxer, quote
// validation, Redirect drop/counting, and per-instance bounded subscription
// queues (docs/design.md §ICMP error demuxer).
// Import boundary: ONLY internal/{events,metrics,platform,wire}.
package icmperr

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	DefaultQueueDepth = 64
	minIPv4QuoteBytes = 28 // 20B IPv4 header + 8B transport/ICMP quote
	minIPv6QuoteBytes = 48 // 40B IPv6 header + 8B transport/ICMP quote
)

// MatchKey identifies an in-flight probe stream subscribed to ICMP error or Echo replies.
type MatchKey struct {
	Proto      uint8 // 1=ICMPv4, 6=TCP, 17=UDP, 58=ICMPv6
	EchoID     uint16
	SrcPort    uint16
	DstPort    uint16
	TargetAddr netip.Addr
}

// Event is a validated, demuxed ICMP error or Echo Reply notification.
type Event struct {
	Responder   netip.Addr
	OriginalDst netip.Addr
	ICMPType    uint8
	ICMPCode    uint8
	NextHopMTU  uint16
	Proto       uint8
	EchoID      uint16
	Seq         uint32
	SrcPort     uint16
	DstPort     uint16
	BootTimeNs  int64
	IsEchoReply bool
}

// Demuxer routes incoming ICMP error/reply packets to subscribed probe instances
// using bounded per-instance queues while counting and dropping Redirects.
type Demuxer struct {
	emitter    *events.Emitter
	queueDepth int

	mu   sync.RWMutex
	subs map[MatchKey][]chan Event

	RedirectsDropped atomic.Uint64
	QueueDrops       atomic.Uint64
	MalformedDrops   atomic.Uint64

	redirectsCounter prometheus.Counter
	queueDropCounter prometheus.Counter
}

// NewDemuxer creates a Demuxer with bounded per-instance subscription queues.
func NewDemuxer(emitter *events.Emitter, reg prometheus.Registerer, queueDepth int) *Demuxer {
	if queueDepth <= 0 {
		queueDepth = DefaultQueueDepth
	}
	d := &Demuxer{
		emitter:    emitter,
		queueDepth: queueDepth,
		subs:       make(map[MatchKey][]chan Event),
	}
	if reg != nil {
		d.redirectsCounter = prometheus.NewCounter(prometheus.CounterOpts{
			Name: "routesight_icmperr_redirects_dropped_total",
			Help: "ICMP Redirect packets dropped by the demuxer.",
		})
		d.queueDropCounter = prometheus.NewCounter(prometheus.CounterOpts{
			Name: "routesight_icmperr_queue_drops_total",
			Help: "ICMP error events dropped because subscriber queue was full.",
		})
		reg.MustRegister(d.redirectsCounter, d.queueDropCounter)
	}
	return d
}

// Subscribe registers a bounded channel for events matching key (supporting fan-out).
func (d *Demuxer) Subscribe(key MatchKey) (<-chan Event, func()) {
	ch := make(chan Event, d.queueDepth)
	d.mu.Lock()
	d.subs[key] = append(d.subs[key], ch)
	d.mu.Unlock()
	return ch, func() {
		d.mu.Lock()
		list := d.subs[key]
		for i, c := range list {
			if c == ch {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(d.subs, key)
		} else {
			d.subs[key] = list
		}
		d.mu.Unlock()
	}
}

// HandleICMPv4 parses one raw ICMPv4 message from responder and dispatches it
// to matching subscribers. Redirects (Type 5) are always dropped and counted.
func (d *Demuxer) HandleICMPv4(ctx context.Context, responder netip.Addr, pkt []byte) {
	if len(pkt) < 8 {
		d.MalformedDrops.Add(1)
		return
	}
	icmpType := pkt[0]
	icmpCode := pkt[1]
	nowNs := platform.BootTimeNow().Nanoseconds()

	// Drop and count ICMP Redirects unconditionally.
	if icmpType == 5 {
		d.RedirectsDropped.Add(1)
		if d.redirectsCounter != nil {
			d.redirectsCounter.Inc()
		}
		if d.emitter != nil {
			d.emitter.Emit(ctx, events.ICMPErrAnomaly, map[string]any{
				"path":      "raw_icmpv4",
				"responder": responder.String(),
				"icmp_type": icmpType,
				"icmp_code": icmpCode,
				"reason":    "icmp_redirect_dropped",
			})
		}
		return
	}

	// Direct Echo Reply (Type 0, Code 0).
	if icmpType == 0 {
		if icmpCode != 0 {
			d.MalformedDrops.Add(1)
			return
		}
		echoID := binary.BigEndian.Uint16(pkt[4:6])
		seq := uint32(binary.BigEndian.Uint16(pkt[6:8]))
		if len(pkt) >= 8+wire.ICMPBodyMinSize {
			if body, err := wire.DecodeICMPBody(pkt[8:]); err == nil {
				seq = body.Seq
			}
		}
		ev := Event{
			Responder:   responder.Unmap(),
			OriginalDst: responder.Unmap(),
			ICMPType:    icmpType,
			ICMPCode:    icmpCode,
			Proto:       1,
			EchoID:      echoID,
			Seq:         seq,
			BootTimeNs:  nowNs,
			IsEchoReply: true,
		}
		d.dispatch(MatchKey{Proto: 1, EchoID: echoID, TargetAddr: responder.Unmap()}, ev)
		return
	}

	// Error types: Dest Unreachable (3), Time Exceeded (11), Param Problem (12).
	if icmpType != 3 && icmpType != 11 && icmpType != 12 {
		return
	}
	quote := pkt[8:]
	if len(quote) < minIPv4QuoteBytes || (quote[0]>>4) != 4 {
		d.MalformedDrops.Add(1)
		return
	}
	ihl := int(quote[0]&0x0f) * 4
	if ihl < 20 || len(quote) < ihl+8 {
		d.MalformedDrops.Add(1)
		return
	}
	origProto := quote[9]
	origDst := netip.AddrFrom4([4]byte{quote[16], quote[17], quote[18], quote[19]})
	inner := quote[ihl:]

	var nextHopMTU uint16
	if icmpType == 3 && icmpCode == 4 {
		nextHopMTU = binary.BigEndian.Uint16(pkt[6:8])
	}

	ev := Event{
		Responder:   responder.Unmap(),
		OriginalDst: origDst,
		ICMPType:    icmpType,
		ICMPCode:    icmpCode,
		NextHopMTU:  nextHopMTU,
		Proto:       origProto,
		BootTimeNs:  nowNs,
	}

	switch origProto {
	case 1: // Quoted ICMPv4 Echo (8-byte ICMP header: type,code,csum,id,seq)
		if len(inner) >= 8 {
			ev.EchoID = binary.BigEndian.Uint16(inner[4:6])
			ev.Seq = uint32(binary.BigEndian.Uint16(inner[6:8]))
			d.dispatch(MatchKey{Proto: 1, EchoID: ev.EchoID, TargetAddr: origDst}, ev)
		}
	case 17: // Quoted UDP (Probe 2 / Probe 6 Paris UDP)
		if q, err := wire.DecodeUDPParisQuote(inner); err == nil {
			ev.SrcPort = q.SrcPort
			ev.DstPort = q.DstPort
			d.dispatch(MatchKey{Proto: 17, SrcPort: q.SrcPort, DstPort: q.DstPort, TargetAddr: origDst}, ev)
		}
	case 6: // Quoted TCP (Probe 3 / Probe 6 TCP SYN)
		if q, err := wire.DecodeTCPSYNQuote(inner); err == nil {
			ev.SrcPort = q.SrcPort
			ev.DstPort = q.DstPort
			ev.Seq = q.Seq
			d.dispatch(MatchKey{Proto: 6, SrcPort: q.SrcPort, DstPort: q.DstPort, TargetAddr: origDst}, ev)
		}
	}
}

// HandleICMPv6 parses one raw ICMPv6 message from responder and dispatches it.
// Redirects (Type 137) are always dropped and counted.
func (d *Demuxer) HandleICMPv6(ctx context.Context, responder netip.Addr, pkt []byte) {
	if len(pkt) < 8 {
		d.MalformedDrops.Add(1)
		return
	}
	icmpType := pkt[0]
	icmpCode := pkt[1]
	nowNs := platform.BootTimeNow().Nanoseconds()

	if icmpType == 137 {
		d.RedirectsDropped.Add(1)
		if d.redirectsCounter != nil {
			d.redirectsCounter.Inc()
		}
		if d.emitter != nil {
			d.emitter.Emit(ctx, events.ICMPErrAnomaly, map[string]any{
				"path":      "raw_icmpv6",
				"responder": responder.String(),
				"icmp_type": icmpType,
				"icmp_code": icmpCode,
				"reason":    "icmpv6_redirect_dropped",
			})
		}
		return
	}

	if icmpType == 129 { // Echo Reply (Code 0)
		if icmpCode != 0 {
			d.MalformedDrops.Add(1)
			return
		}
		echoID := binary.BigEndian.Uint16(pkt[4:6])
		seq := uint32(binary.BigEndian.Uint16(pkt[6:8]))
		if len(pkt) >= 8+wire.ICMPBodyMinSize {
			if body, err := wire.DecodeICMPBody(pkt[8:]); err == nil {
				seq = body.Seq
			}
		}
		ev := Event{
			Responder:   responder,
			OriginalDst: responder,
			ICMPType:    icmpType,
			ICMPCode:    icmpCode,
			Proto:       58,
			EchoID:      echoID,
			Seq:         seq,
			BootTimeNs:  nowNs,
			IsEchoReply: true,
		}
		d.dispatch(MatchKey{Proto: 58, EchoID: echoID, TargetAddr: responder}, ev)
		return
	}

	// Dest Unreachable (1), Packet Too Big (2), Time Exceeded (3), Param Problem (4).
	if icmpType < 1 || icmpType > 4 {
		return
	}
	quote := pkt[8:]
	if len(quote) < minIPv6QuoteBytes || (quote[0]>>4) != 6 {
		d.MalformedDrops.Add(1)
		return
	}
	origProto := quote[6]
	var dst16 [16]byte
	copy(dst16[:], quote[24:40])
	origDst := netip.AddrFrom16(dst16)
	inner := quote[40:]

	var nextHopMTU uint16
	if icmpType == 2 {
		mtu32 := binary.BigEndian.Uint32(pkt[4:8])
		if mtu32 > 65535 {
			mtu32 = 65535
		}
		nextHopMTU = uint16(mtu32)
	}

	ev := Event{
		Responder:   responder,
		OriginalDst: origDst,
		ICMPType:    icmpType,
		ICMPCode:    icmpCode,
		NextHopMTU:  nextHopMTU,
		Proto:       origProto,
		BootTimeNs:  nowNs,
	}

	switch origProto {
	case 58:
		if len(inner) >= 8 {
			ev.EchoID = binary.BigEndian.Uint16(inner[4:6])
			ev.Seq = uint32(binary.BigEndian.Uint16(inner[6:8]))
			d.dispatch(MatchKey{Proto: 58, EchoID: ev.EchoID, TargetAddr: origDst}, ev)
		}
	case 17:
		if q, err := wire.DecodeUDPParisQuote(inner); err == nil {
			ev.SrcPort = q.SrcPort
			ev.DstPort = q.DstPort
			d.dispatch(MatchKey{Proto: 17, SrcPort: q.SrcPort, DstPort: q.DstPort, TargetAddr: origDst}, ev)
		}
	case 6:
		if q, err := wire.DecodeTCPSYNQuote(inner); err == nil {
			ev.SrcPort = q.SrcPort
			ev.DstPort = q.DstPort
			ev.Seq = q.Seq
			d.dispatch(MatchKey{Proto: 6, SrcPort: q.SrcPort, DstPort: q.DstPort, TargetAddr: origDst}, ev)
		}
	}
}

func (d *Demuxer) dispatch(key MatchKey, ev Event) {
	d.mu.RLock()
	var targets []chan Event
	if exact := d.subs[key]; len(exact) > 0 {
		targets = append(targets, exact...)
	}
	if key.TargetAddr.IsValid() {
		wc := key
		wc.TargetAddr = netip.Addr{}
		if wlist := d.subs[wc]; len(wlist) > 0 {
			targets = append(targets, wlist...)
		}
	}
	d.mu.RUnlock()
	for _, ch := range targets {
		select {
		case ch <- ev:
		default:
			d.QueueDrops.Add(1)
			if d.queueDropCounter != nil {
				d.queueDropCounter.Inc()
			}
		}
	}
}

// StartReaders opens best-effort raw ICMPv4 and ICMPv6 sockets, installs
// kernel ICMP_FILTER/ICMP6_FILTER via platform.SetICMPFilter, and pumps
// incoming ICMP errors/replies into HandleICMPv4/HandleICMPv6 until ctx cancels.
// Returns a cleanup function that closes any opened sockets.
func (d *Demuxer) StartReaders(ctx context.Context) func() {
	var conns []*net.IPConn
	var stopFns []func() bool
	var wg sync.WaitGroup

	startOne := func(network, laddr string, ipv6 bool) {
		c, err := net.ListenIP(network, &net.IPAddr{IP: net.ParseIP(laddr)})
		if err != nil {
			return // best-effort when running unprivileged without CAP_NET_RAW
		}
		if raw, err := c.SyscallConn(); err == nil {
			_ = platform.SetICMPFilter(raw, ipv6)
		}
		stopFns = append(stopFns, context.AfterFunc(ctx, func() { _ = c.Close() }))
		conns = append(conns, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 65535)
			for {
				n, raddr, err := c.ReadFromIP(buf)
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				src, ok := netip.AddrFromSlice(raddr.IP)
				if !ok {
					continue
				}
				msg := buf[:n]
				if ipv6 {
					d.HandleICMPv6(ctx, src, msg)
				} else {
					// On raw ip4:icmp ListenIP, strip IPv4 header if kernel includes it.
					if len(msg) >= 20 && (msg[0]>>4) == 4 {
						ihl := int(msg[0]&0x0f) * 4
						if ihl >= 20 && len(msg) >= ihl+8 {
							msg = msg[ihl:]
						}
					}
					d.HandleICMPv4(ctx, src.Unmap(), msg)
				}
			}
		}()
	}

	startOne("ip4:icmp", "0.0.0.0", false)
	startOne("ip6:ipv6-icmp", "::", true)

	return func() {
		for _, sf := range stopFns {
			sf()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		wg.Wait()
	}
}
