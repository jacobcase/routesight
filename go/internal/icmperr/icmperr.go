// Package icmperr implements the shared ICMPv4/v6 error demuxer, quote
// validation, Redirect drop/counting, and per-instance bounded subscription
// queues (docs/design.md §ICMP error demuxer).
// Import boundary: ONLY internal/{events,metrics,platform,wire}.
package icmperr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/jacobcase/routesight/go/internal/events"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/wire"
	"github.com/jacobcase/routesight/go/internal/wire/cursor"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	DefaultQueueDepth     = 2048
	minIPv4QuoteBytes     = 28 // 20B IPv4 header + 8B transport/ICMP quote
	minIPv6QuoteBytes     = 48 // 40B IPv6 header + 8B transport/ICMP quote
	icmpSocketBuffer4MiB  = 4 * 1024 * 1024
	probe2QuoteMinPayload = 29 // 8B UDP header + 21B Probe 2 header prefix (magic + version + flags + instance_id_lo)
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
	QuotedTOS   uint8
	InstanceLo  [4]byte
	HasProbe2ID bool
	BootTimeNs  int64
	IsEchoReply bool
}

// Demuxer routes incoming ICMP error/reply packets to subscribed probe instances
// using bounded 2,048-deep per-instance queues (drop-oldest on overflow) while
// counting and dropping Redirects.
type Demuxer struct {
	emitter          *events.Emitter
	queueDepth       int
	logAnomalyEvents atomic.Bool

	mu   sync.RWMutex
	subs map[MatchKey][]chan Event

	RedirectsDropped atomic.Uint64
	QueueDrops       atomic.Uint64
	MalformedDrops   atomic.Uint64
	TruncatedDrops   atomic.Uint64

	redirectsCounter prometheus.Counter
	queueDropCounter prometheus.Counter
}

// NewDemuxer creates a Demuxer with bounded per-instance subscription queues (default 2,048).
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

// SetLogAnomalyEvents controls whether icmperr:anomaly events (such as dropped
// ICMP Redirects) are emitted to the event log (log_icmp_anomaly_events).
func (d *Demuxer) SetLogAnomalyEvents(enabled bool) {
	d.logAnomalyEvents.Store(enabled)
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
		if d.emitter != nil && d.logAnomalyEvents.Load() {
			d.emitter.Emit(ctx, events.ICMPErrAnomaly, map[string]any{
				"path":      "raw_icmpv4",
				"family":    "ipv4",
				"source_ip": responder.String(),
				"icmp_type": icmpType,
				"icmp_code": icmpCode,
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
		r := cursor.NewReader(pkt[4:8])
		echoID, _ := r.ReadUint16()
		seq16, _ := r.ReadUint16()
		seq := uint32(seq16)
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
	quotedTOS := quote[1]
	origProto := quote[9]
	origDst := netip.AddrFrom4([4]byte{quote[16], quote[17], quote[18], quote[19]})
	inner := quote[ihl:]

	var nextHopMTU uint16
	if icmpType == 3 && icmpCode == 4 {
		r := cursor.NewReader(pkt[6:8])
		nextHopMTU, _ = r.ReadUint16()
	}

	ev := Event{
		Responder:   responder.Unmap(),
		OriginalDst: origDst,
		ICMPType:    icmpType,
		ICMPCode:    icmpCode,
		NextHopMTU:  nextHopMTU,
		Proto:       origProto,
		QuotedTOS:   quotedTOS,
		BootTimeNs:  nowNs,
	}

	d.parseAndDispatchInner(origProto, origDst, inner, ev)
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
		if d.emitter != nil && d.logAnomalyEvents.Load() {
			d.emitter.Emit(ctx, events.ICMPErrAnomaly, map[string]any{
				"path":      "raw_icmpv6",
				"family":    "ipv6",
				"source_ip": responder.String(),
				"icmp_type": icmpType,
				"icmp_code": icmpCode,
			})
		}
		return
	}

	if icmpType == 129 { // Echo Reply (Code 0)
		if icmpCode != 0 {
			d.MalformedDrops.Add(1)
			return
		}
		r := cursor.NewReader(pkt[4:8])
		echoID, _ := r.ReadUint16()
		seq16, _ := r.ReadUint16()
		seq := uint32(seq16)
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
	// IPv6 Traffic Class is bits 4..11 of the first 2 bytes.
	quotedTOS := (quote[0]&0x0f)<<4 | (quote[1] >> 4)
	origProto := quote[6]
	var dst16 [16]byte
	copy(dst16[:], quote[24:40])
	origDst := netip.AddrFrom16(dst16)
	inner := quote[40:]

	var nextHopMTU uint16
	if icmpType == 2 {
		r := cursor.NewReader(pkt[4:8])
		mtu32, _ := r.ReadUint32()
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
		QuotedTOS:   quotedTOS,
		BootTimeNs:  nowNs,
	}

	d.parseAndDispatchInner(origProto, origDst, inner, ev)
}

func (d *Demuxer) parseAndDispatchInner(origProto uint8, origDst netip.Addr, inner []byte, ev Event) {
	switch origProto {
	case 1, 58: // Quoted ICMPv4/v6 Echo (8-byte ICMP header + optional 12B RouteSight body)
		if len(inner) >= 8 {
			r := cursor.NewReader(inner[4:8])
			ev.EchoID, _ = r.ReadUint16()
			seq16, _ := r.ReadUint16()
			ev.Seq = uint32(seq16)
			// When a full 20-byte ICMP quote is present, validate RouteSight magic/body if present.
			if len(inner) >= 8+wire.ICMPBodyMinSize {
				if body, err := wire.DecodeICMPBody(inner[8:]); err == nil {
					ev.Seq = body.Seq
				}
			}
			d.dispatch(MatchKey{Proto: origProto, EchoID: ev.EchoID, TargetAddr: origDst}, ev)
		}
	case 17: // Quoted UDP (Probe 2 / Probe 6 Paris UDP)
		if q, err := wire.DecodeUDPParisQuote(inner); err == nil {
			ev.SrcPort = q.SrcPort
			ev.DstPort = q.DstPort
			// If Probe 2 payload quote (>= 29B total) carries RouteSight magic, extract instance_id_lo.
			if len(inner) >= probe2QuoteMinPayload {
				mr := cursor.NewReader(inner[8:12])
				if magic, merr := mr.ReadUint32(); merr == nil && magic == wire.Magic {
					copy(ev.InstanceLo[:], inner[14:18])
					ev.HasProbe2ID = true
				}
			}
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

// dispatch delivers ev to all matching subscribers, dropping the oldest queued
// event on overflow so live errors are never starved behind stale backlog.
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
			// Drop oldest queued event, then attempt to enqueue newest.
			select {
			case <-ch:
			default:
			}
			d.QueueDrops.Add(1)
			if d.queueDropCounter != nil {
				d.queueDropCounter.Inc()
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// StartReaders opens best-effort raw ICMPv4 and ICMPv6 sockets with 4 MiB buffers,
// MSG_TRUNC handling, and kernel ICMP_FILTER/ICMP6_FILTER via platform.SetICMPFilter,
// pumping incoming ICMP errors/replies until ctx cancels.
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
			_, _ = platform.ApplySocketOpts(raw, platform.SocketOpts{
				IPv6:        ipv6,
				BufferBytes: icmpSocketBuffer4MiB,
			})
			_ = platform.SetICMPFilter(raw, ipv6)
		}
		stopFns = append(stopFns, context.AfterFunc(ctx, func() { _ = c.Close() }))
		conns = append(conns, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 65535)
			oob := make([]byte, 128)
			for {
				n, _, flags, raddr, err := c.ReadMsgIP(buf, oob)
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				if flags&syscall.MSG_TRUNC != 0 {
					d.TruncatedDrops.Add(1)
					continue
				}
				if raddr == nil {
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
