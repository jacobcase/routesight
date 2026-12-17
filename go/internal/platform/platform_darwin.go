//go:build darwin

package platform

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var macOSRootWarnOnce sync.Once

func defaultRuntimeDir(role Role) string {
	return "/var/run/routesight-" + string(role)
}

// BootTimeNow returns a suspend-aware monotonic timestamp (CLOCK_UPTIME_RAW / continuous).
func BootTimeNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts); err != nil {
		return time.Duration(time.Now().UnixNano())
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

// MacOSRootAdvisory logs the one-shot macOS root deployment warning.
func MacOSRootAdvisory(logger *slog.Logger) {
	macOSRootWarnOnce.Do(func() {
		if logger != nil {
			logger.Warn("macOS deployment runs as root without Linux service-user or capability isolation; deploy on trusted network segments only (see docs/user-guide.md)")
		}
	})
}

// CheckLinuxAgentPrivilegeDrop is a no-op on macOS.
func CheckLinuxAgentPrivilegeDrop() error { return nil }

// CheckAcceptRedirects is skipped on macOS.
func CheckAcceptRedirects() ([]string, error) { return nil, nil }

// GetUnixPeerCreds extracts peer credentials via LOCAL_PEERCRED and LOCAL_PEERPID on macOS.
func GetUnixPeerCreds(conn *net.UnixConn) (PeerCreds, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCreds{}, err
	}
	var creds PeerCreds
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			ctrlErr = err
			return
		}
		creds.UID = xucred.Uid
		if xucred.Ngroups > 0 {
			creds.GID = xucred.Groups[0]
		}
		pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err == nil {
			creds.PID = int32(pid)
		}
	}); err != nil {
		return PeerCreds{}, err
	}
	return creds, ctrlErr
}

// ApplySocketOpts configures DF, DSCP, buffers, and control-message options on macOS.
func ApplySocketOpts(raw syscall.RawConn, opts SocketOpts) (clampedBuf bool, err error) {
	bufSize := opts.BufferBytes
	if bufSize <= 0 {
		bufSize = 4 << 20
	}
	var ctrlErr error
	err = raw.Control(func(fd uintptr) {
		f := int(fd)
		_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF, bufSize)
		_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF, bufSize)
		if actual, e := unix.GetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil && actual < (1<<20) {
			clampedBuf = true
		}
		if opts.ReusePort {
			_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
		if opts.IPv6 {
			df := 0
			if opts.DontFragment {
				df = 1
			}
			if err := unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, df); err != nil && opts.DontFragment {
				ctrlErr = err
			}
			_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_TCLASS, int(opts.DSCP)<<2)
			if opts.RecvPktInfo {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			}
			if opts.TTL > 0 {
				if err := unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, opts.TTL); err != nil {
					ctrlErr = err
				}
			}
			if opts.RecvTTL {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
			}
			if opts.RecvTOS {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
			}
		} else {
			df := 0
			if opts.DontFragment {
				df = 1
			}
			_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_DONTFRAG, df)
			_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_TOS, int(opts.DSCP)<<2)
			if opts.RecvPktInfo {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
			}
			if opts.TTL > 0 {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_TTL, opts.TTL)
			}
			if opts.RecvTTL {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
			}
			if opts.RecvTOS {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
			}
		}
	})
	if err != nil {
		return clampedBuf, err
	}
	return clampedBuf, ctrlErr
}

// SetICMPFilter installs ICMP6_FILTER on macOS IPv6 raw sockets (RFC 3542 polarity: 1=pass, 0=block).
func SetICMPFilter(raw syscall.RawConn, ipv6 bool) error {
	if !ipv6 {
		return nil
	}
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		var f unix.ICMPv6Filter
		// Zero-initialized blocks all; set bits to pass Types 1, 2, 3, 4, 129, 137.
		for _, typ := range []uint8{1, 2, 3, 4, 129, 137} {
			f.Filt[typ>>5] |= 1 << (typ & 31)
		}
		ctrlErr = unix.SetsockoptICMPv6Filter(int(fd), unix.IPPROTO_ICMPV6, unix.ICMP6_FILTER, &f)
	}); err != nil {
		return err
	}
	return ctrlErr
}

// SetTCPUserTimeout is a no-op on macOS (returns false to signal warning).
func SetTCPUserTimeout(_ syscall.RawConn, _ time.Duration) (bool, error) {
	return false, nil
}

// GetTCPRetransmits reads the cumulative TCP retransmit count via TCP_CONNECTION_INFO on macOS.
func GetTCPRetransmits(conn *net.TCPConn) (uint64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var retrans uint64
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err != nil {
			ctrlErr = err
			return
		}
		retrans = uint64(info.Txretransmitpackets)
	}); err != nil {
		return 0, err
	}
	return retrans, ctrlErr
}

// NotifySystemd is a no-op on macOS.
func NotifySystemd(_ string) error { return nil }

// Unused unsafe reference safeguard for platform builds.
var _ = unsafe.Sizeof(0)

// NewDNSResolver returns the macOS resolver (uses net.DefaultResolver with 30 s TTL fallback
// when built without Darwin cgo, stripping IPv6 zone IDs).
func NewDNSResolver() DNSResolver {
	return &darwinFallbackResolver{r: &net.Resolver{}}
}

type darwinFallbackResolver struct {
	r *net.Resolver
}

func (d *darwinFallbackResolver) Query(ctx context.Context, name string, ipv6 bool, opts DNSQueryOpts) (DNSResult, error) {
	network := "ip4"
	if ipv6 {
		network = "ip6"
	}
	qname := name
	if opts.DisableSearch && !strings.HasSuffix(qname, ".") {
		qname += "."
	}
	ips, err := d.r.LookupIP(ctx, network, qname)
	if err != nil {
		var dnsErr *net.DNSError
		if ok := errorAs(err, &dnsErr); ok && dnsErr.IsNotFound {
			return DNSResult{Negative: true, NegTTL: 30 * time.Second}, nil
		}
		return DNSResult{}, fmt.Errorf("darwin dns lookup %s: %w", name, err)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			a = a.Unmap().WithZone("")
			if (ipv6 && a.Is6()) || (!ipv6 && a.Is4()) {
				out = append(out, a)
			}
		}
	}
	if len(out) == 0 {
		return DNSResult{Negative: true, NegTTL: 30 * time.Second}, nil
	}
	return DNSResult{Addrs: out, TTL: 30 * time.Second}, nil
}

func errorAs[T any](err error, target *T) bool {
	if err == nil {
		return false
	}
	if v, ok := err.(T); ok {
		*target = v
		return true
	}
	type unwrapper interface{ Unwrap() error }
	if u, ok := err.(unwrapper); ok {
		return errorAs(u.Unwrap(), target)
	}
	return false
}
