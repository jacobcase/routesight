//go:build linux

package platform

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxCNAMEDepth   = 8
	maxRRsetAddrs   = 32
	maxTCPRespBytes = 65535
	ednsUDPSize     = 1232
)

// NewDNSResolver returns the pure-Go Linux TTL-aware stub resolver
// (docs/design.md §DNS resolution).
func NewDNSResolver() DNSResolver {
	return &linuxDNSResolver{
		resolvPath: "/etc/resolv.conf",
		hostsPath:  "/etc/hosts",
	}
}

type resolvConf struct {
	nameservers []netip.Addr
	search      []string
	ndots       int
	timeout     time.Duration
	attempts    int
	rotate      bool
	mtime       time.Time
}

type hostsTable struct {
	v4    map[string][]netip.Addr
	v6    map[string][]netip.Addr
	mtime time.Time
}

type linuxDNSResolver struct {
	resolvPath string
	hostsPath  string
	mu         sync.RWMutex
	rc         resolvConf
	hosts      hostsTable
	rotIdx     atomic.Uint64
}

// ParseResolvConf parses /etc/resolv.conf bytes cleanly (fuzz-tested).
func ParseResolvConf(r io.Reader) resolvConf {
	rc := resolvConf{
		ndots:    1,
		timeout:  5 * time.Second,
		attempts: 2,
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if len(fields) >= 2 {
				if addr, err := netip.ParseAddr(fields[1]); err == nil && addr.Zone() == "" {
					rc.nameservers = append(rc.nameservers, addr)
				}
			}
		case "search", "domain":
			rc.search = append([]string(nil), fields[1:]...)
		case "options":
			for _, opt := range fields[1:] {
				switch {
				case opt == "rotate":
					rc.rotate = true
				case strings.HasPrefix(opt, "ndots:"):
					if n, err := strconv.Atoi(strings.TrimPrefix(opt, "ndots:")); err == nil && n >= 0 {
						if n > 15 {
							n = 15
						}
						rc.ndots = n
					}
				case strings.HasPrefix(opt, "timeout:"):
					if n, err := strconv.Atoi(strings.TrimPrefix(opt, "timeout:")); err == nil && n > 0 {
						if n > 30 {
							n = 30
						}
						rc.timeout = time.Duration(n) * time.Second
					}
				case strings.HasPrefix(opt, "attempts:"):
					if n, err := strconv.Atoi(strings.TrimPrefix(opt, "attempts:")); err == nil && n > 0 {
						if n > 5 {
							n = 5
						}
						rc.attempts = n
					}
				}
			}
		}
	}
	if len(rc.nameservers) == 0 {
		rc.nameservers = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	return rc
}

// ParseHostsFile parses /etc/hosts rejecting IPv6 zone IDs (fuzz-tested).
func ParseHostsFile(r io.Reader) hostsTable {
	ht := hostsTable{
		v4: make(map[string][]netip.Addr),
		v6: make(map[string][]netip.Addr),
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.ContainsRune(fields[0], '%') {
			continue // reject zoned IPv6
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		addr = addr.Unmap().WithZone("")
		for _, host := range fields[1:] {
			k := strings.ToLower(strings.TrimSuffix(host, "."))
			if addr.Is4() {
				ht.v4[k] = append(ht.v4[k], addr)
			} else {
				ht.v6[k] = append(ht.v6[k], addr)
			}
		}
	}
	return ht
}

func (l *linuxDNSResolver) loadConfig() (resolvConf, hostsTable) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, err := os.Stat(l.resolvPath); err == nil && !st.ModTime().Equal(l.rc.mtime) {
		if f, err := os.Open(l.resolvPath); err == nil {
			rc := ParseResolvConf(f)
			_ = f.Close()
			rc.mtime = st.ModTime()
			l.rc = rc
		}
	}
	if len(l.rc.nameservers) == 0 {
		l.rc.nameservers = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		l.rc.ndots = 1
		l.rc.timeout = 5 * time.Second
		l.rc.attempts = 2
	}
	if st, err := os.Stat(l.hostsPath); err == nil && !st.ModTime().Equal(l.hosts.mtime) {
		if f, err := os.Open(l.hostsPath); err == nil {
			ht := ParseHostsFile(f)
			_ = f.Close()
			ht.mtime = st.ModTime()
			l.hosts = ht
		}
	}
	return l.rc, l.hosts
}

func (l *linuxDNSResolver) Query(ctx context.Context, name string, ipv6 bool, opts DNSQueryOpts) (DNSResult, error) {
	rc, hosts := l.loadConfig()
	key := strings.ToLower(strings.TrimSuffix(name, "."))
	if ipv6 {
		if addrs := hosts.v6[key]; len(addrs) > 0 {
			return DNSResult{Addrs: append([]netip.Addr(nil), addrs...), TTL: 30 * time.Second}, nil
		}
	} else {
		if addrs := hosts.v4[key]; len(addrs) > 0 {
			return DNSResult{Addrs: append([]netip.Addr(nil), addrs...), TTL: 30 * time.Second}, nil
		}
	}

	candidates := buildSearchList(name, rc, opts)
	qtype := dnsmessage.TypeA
	if ipv6 {
		qtype = dnsmessage.TypeAAAA
	}
	var lastNeg *DNSResult
	var lastErr error
	for _, cand := range candidates {
		res, err := l.queryOne(ctx, rc, cand, qtype)
		if err != nil {
			lastErr = err
			continue
		}
		if !res.Negative && len(res.Addrs) > 0 {
			return res, nil
		}
		rCopy := res
		lastNeg = &rCopy
	}
	if lastNeg != nil {
		return *lastNeg, nil
	}
	if lastErr != nil {
		return DNSResult{}, lastErr
	}
	return DNSResult{Negative: true, NegTTL: 30 * time.Second}, nil
}

func buildSearchList(name string, rc resolvConf, opts DNSQueryOpts) []string {
	if strings.HasSuffix(name, ".") || opts.DisableSearch || len(rc.search) == 0 {
		if !strings.HasSuffix(name, ".") {
			return []string{name + "."}
		}
		return []string{name}
	}
	dots := strings.Count(name, ".")
	rooted := name + "."
	var out []string
	if dots >= rc.ndots {
		out = append(out, rooted)
	}
	for _, s := range rc.search {
		s = strings.TrimSuffix(s, ".")
		if s != "" {
			out = append(out, name+"."+s+".")
		}
	}
	if dots < rc.ndots {
		out = append(out, rooted)
	}
	return out
}

func (l *linuxDNSResolver) queryOne(ctx context.Context, rc resolvConf, qname string, qtype dnsmessage.Type) (DNSResult, error) {
	dn, err := dnsmessage.NewName(qname)
	if err != nil {
		return DNSResult{}, err
	}
	var lastErr error
	startIdx := 0
	if rc.rotate && len(rc.nameservers) > 1 {
		startIdx = int(l.rotIdx.Add(1) % uint64(len(rc.nameservers)))
	}
	for attempt := 0; attempt < rc.attempts; attempt++ {
		for i := 0; i < len(rc.nameservers); i++ {
			ns := rc.nameservers[(startIdx+i)%len(rc.nameservers)]
			res, err := exchangeDNS(ctx, ns, dn, qtype, rc.timeout)
			if err == nil {
				return res, nil
			}
			lastErr = err
		}
	}
	return DNSResult{}, lastErr
}

func randomTXID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func exchangeDNS(ctx context.Context, ns netip.Addr, qname dnsmessage.Name, qtype dnsmessage.Type, timeout time.Duration) (DNSResult, error) {
	txid := randomTXID()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: txid, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(ednsUDPSize),
			},
			Body: &dnsmessage.OPTResource{},
		}},
	}
	wireReq, err := msg.Pack()
	if err != nil {
		return DNSResult{}, err
	}

	rawResp, truncated, err := exchangeUDP(ctx, ns, wireReq, timeout)
	if err != nil {
		return DNSResult{}, err
	}
	if truncated {
		rawResp, err = exchangeTCP(ctx, ns, wireReq, min(timeout, 5*time.Second))
		if err != nil {
			return DNSResult{}, err
		}
	}
	return ParseDNSResponse(rawResp, txid, qname, qtype)
}

func exchangeUDP(ctx context.Context, ns netip.Addr, req []byte, timeout time.Duration) ([]byte, bool, error) {
	raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ns, 53))
	network := "udp4"
	if ns.Is6() {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, raddr)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = conn.Close() }()
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(req); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 4096)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, false, err
	}
	if from.Addr().Unmap() != ns.Unmap() || from.Port() != 53 {
		return nil, false, errors.New("dns response source mismatch")
	}
	resp := buf[:n]
	if len(resp) < 12 {
		return nil, false, errors.New("dns response too short")
	}
	tc := resp[2]&0x02 != 0
	return resp, tc, nil
}

func exchangeTCP(ctx context.Context, ns netip.Addr, req []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ns.String(), "53")
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	frame := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
	copy(frame[2:], req)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(hdr[:]))
	if respLen > maxTCPRespBytes || respLen < 12 {
		return nil, fmt.Errorf("invalid tcp dns response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// ParseDNSResponse validates RFC 5452 TXID/QNAME, CNAME chains (max depth 8, cycle detection),
// A/AAAA records (capped at 32), and RFC 2308 SOA negative TTLs (fuzz-tested).
func ParseDNSResponse(raw []byte, expectedTXID uint16, expectedQName dnsmessage.Name, expectedType dnsmessage.Type) (DNSResult, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return DNSResult{}, err
	}
	if !hdr.Response || hdr.OpCode != 0 || hdr.ID != expectedTXID {
		return DNSResult{}, errors.New("dns header mismatch")
	}
	q, err := p.Question()
	if err != nil {
		return DNSResult{}, err
	}
	if !strings.EqualFold(q.Name.String(), expectedQName.String()) || q.Type != expectedType || q.Class != dnsmessage.ClassINET {
		return DNSResult{}, errors.New("dns question mismatch")
	}
	// Require QDCOUNT == 1.
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return DNSResult{}, errors.New("dns response has unexpected extra questions")
	}

	switch hdr.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		return DNSResult{}, fmt.Errorf("transient dns rcode %v", hdr.RCode)
	}

	type cnameEntry struct {
		target string
		ttl    uint32
	}
	cnames := make(map[string]cnameEntry)
	type addrRec struct {
		addr netip.Addr
		ttl  uint32
	}
	byName := make(map[string][]addrRec)

	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return DNSResult{}, err
		}
		if rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return DNSResult{}, err
			}
			continue
		}
		owner := strings.ToLower(rh.Name.String())
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return DNSResult{}, err
			}
			cnames[owner] = cnameEntry{target: strings.ToLower(r.CNAME.String()), ttl: rh.TTL}
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return DNSResult{}, err
			}
			if expectedType == dnsmessage.TypeA {
				byName[owner] = append(byName[owner], addrRec{addr: netip.AddrFrom4(r.A), ttl: rh.TTL})
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return DNSResult{}, err
			}
			if expectedType == dnsmessage.TypeAAAA {
				byName[owner] = append(byName[owner], addrRec{addr: netip.AddrFrom16(r.AAAA), ttl: rh.TTL})
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return DNSResult{}, err
			}
		}
	}

	// Only return positive answers on RCodeSuccess; NXDOMAIN always falls through to negative SOA parsing.
	if hdr.RCode == dnsmessage.RCodeSuccess {
		cur := strings.ToLower(expectedQName.String())
		visited := map[string]bool{cur: true}
		var minTTL uint32 = 0xffffffff
		for depth := 0; depth <= maxCNAMEDepth; depth++ {
			if recs := byName[cur]; len(recs) > 0 {
				out := make([]netip.Addr, 0, min(len(recs), maxRRsetAddrs))
				for _, rec := range recs {
					if len(out) >= maxRRsetAddrs {
						break
					}
					a := rec.addr.Unmap().WithZone("")
					if (expectedType == dnsmessage.TypeA && !a.Is4()) || (expectedType == dnsmessage.TypeAAAA && !a.Is6()) {
						continue
					}
					if rec.ttl < minTTL {
						minTTL = rec.ttl
					}
					out = append(out, a)
				}
				if len(out) > 0 {
					return DNSResult{Addrs: out, TTL: time.Duration(minTTL) * time.Second}, nil
				}
			}
			cn, ok := cnames[cur]
			if !ok {
				break
			}
			if depth == maxCNAMEDepth {
				return DNSResult{}, errors.New("dns cname chain exceeds max depth")
			}
			if visited[cn.target] {
				return DNSResult{}, errors.New("dns cname cycle detected")
			}
			visited[cn.target] = true
			if cn.ttl < minTTL {
				minTTL = cn.ttl
			}
			cur = cn.target
		}
	}

	// Negative response (NXDOMAIN or NODATA): inspect Authority section for SOA.
	negTTL := 30 * time.Second
	for {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			break
		}
		if rh.Type == dnsmessage.TypeSOA {
			soa, err := p.SOAResource()
			if err == nil {
				t := min(rh.TTL, soa.MinTTL)
				negTTL = time.Duration(t) * time.Second
				break
			}
		} else {
			_ = p.SkipAuthority()
		}
	}
	return DNSResult{Negative: true, NegTTL: negTTL}, nil
}
