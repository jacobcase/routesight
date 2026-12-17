//go:build linux

package platform

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func defaultRuntimeDir(role Role) string {
	return "/run/routesight-" + string(role)
}

// BootTimeNow returns a suspend-aware monotonic timestamp via CLOCK_BOOTTIME.
func BootTimeNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return time.Duration(time.Now().UnixNano())
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

// MacOSRootAdvisory is a no-op on Linux.
func MacOSRootAdvisory(_ *slog.Logger) {}

// CheckLinuxAgentPrivilegeDrop enforces docs/security-spec.md §Startup and runtime invariants:
// euid != 0, CapEff/CapPrm/CapBnd ⊆ {CAP_NET_RAW (bit 13), CAP_NET_BIND_SERVICE (bit 10)},
// and NoNewPrivs == 1.
func CheckLinuxAgentPrivilegeDrop() error {
	if os.Geteuid() == 0 {
		return errors.New("linux agent must not run as euid 0")
	}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return fmt.Errorf("open /proc/self/status: %w", err)
	}
	defer f.Close()

	const allowedMask uint64 = (1 << 10) | (1 << 13) // CAP_NET_BIND_SERVICE | CAP_NET_RAW
	var noNewPrivs int
	var seenNNP, seenCapEff, seenCapPrm, seenCapBnd bool
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.SplitN(line, ":", 2)
		if len(fields) != 2 {
			continue
		}
		k := strings.TrimSpace(fields[0])
		v := strings.TrimSpace(fields[1])
		switch k {
		case "CapEff", "CapPrm", "CapBnd":
			mask, err := strconv.ParseUint(v, 16, 64)
			if err != nil {
				return fmt.Errorf("parse %s: %w", k, err)
			}
			if mask&^allowedMask != 0 {
				return fmt.Errorf("%s holds disallowed capabilities: 0x%x (allowed subset 0x%x)", k, mask, allowedMask)
			}
			switch k {
			case "CapEff":
				seenCapEff = true
			case "CapPrm":
				seenCapPrm = true
			case "CapBnd":
				seenCapBnd = true
			}
		case "NoNewPrivs":
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("parse NoNewPrivs: %w", err)
			}
			noNewPrivs = n
			seenNNP = true
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("scan /proc/self/status: %w", err)
	}
	if !seenCapEff || !seenCapPrm || !seenCapBnd {
		return errors.New("incomplete capability fields in /proc/self/status")
	}
	if !seenNNP || noNewPrivs != 1 {
		return errors.New("linux agent requires NoNewPrivs == 1")
	}
	return nil
}

// CheckAcceptRedirects inspects net.ipv4.conf and net.ipv6.conf accept_redirects
// for `all` and every up interface, returning any with accept_redirects != 0.
func CheckAcceptRedirects() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := []string{"all"}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp != 0 {
			names = append(names, ifc.Name)
		}
	}
	var enabled []string
	for _, fam := range []string{"ipv4", "ipv6"} {
		for _, name := range names {
			p := filepath.Join("/proc/sys/net", fam, "conf", name, "accept_redirects")
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if strings.TrimSpace(string(b)) != "0" {
				enabled = append(enabled, fam+"/"+name)
			}
		}
	}
	return enabled, nil
}

// GetUnixPeerCreds reads SO_PEERCRED from a Linux Unix domain socket.
func GetUnixPeerCreds(conn *net.UnixConn) (PeerCreds, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCreds{}, err
	}
	var creds PeerCreds
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			ctrlErr = err
			return
		}
		creds = PeerCreds{UID: ucred.Uid, GID: ucred.Gid, PID: ucred.Pid}
	}); err != nil {
		return PeerCreds{}, err
	}
	return creds, ctrlErr
}

// ApplySocketOpts configures Linux DF (PMTUDISC_DONT / PMTUDISC_PROBE), DSCP,
// SO_REUSEPORT, SO_RXQ_OVFL, IP_PKTINFO/IPV6_RECVPKTINFO, IP_RECVERR, and 4 MiB buffers.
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
		if opts.RxQOvfl {
			_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1)
		}
		if opts.IPv6 {
			if opts.DontFragment {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
			} else {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 0)
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DONT)
			}
			_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_TCLASS, int(opts.DSCP)<<2)
			if opts.TTL > 0 {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, opts.TTL)
			}
			if opts.RecvPktInfo {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			}
			if opts.RecvTTL {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
			}
			if opts.RecvTOS {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
			}
			if opts.RecvErr {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
			}
		} else {
			if opts.DontFragment {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
			} else {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
			}
			_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_TOS, int(opts.DSCP)<<2)
			if opts.TTL > 0 {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_TTL, opts.TTL)
			}
			if opts.RecvPktInfo {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
			}
			if opts.RecvTTL {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
			}
			if opts.RecvTOS {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
			}
			if opts.RecvErr {
				_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
			}
		}
	})
	if err != nil {
		return clampedBuf, err
	}
	return clampedBuf, ctrlErr
}

// SetICMPFilter installs ICMP_FILTER (IPv4 Types 0,3,5,11,12) or ICMP6_FILTER (Types 1,2,3,4,129,137).
func SetICMPFilter(raw syscall.RawConn, ipv6 bool) error {
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		if ipv6 {
			var f unix.ICMPv6Filter
			for i := range f.Data {
				f.Data[i] = 0xffffffff
			}
			for _, typ := range []uint8{1, 2, 3, 4, 129, 137} {
				f.Data[typ>>5] &^= 1 << (typ & 31)
			}
			ctrlErr = unix.SetsockoptICMPv6Filter(int(fd), unix.IPPROTO_ICMPV6, unix.ICMPV6_FILTER, &f)
			return
		}
		var mask uint32 = ^uint32((1 << 0) | (1 << 3) | (1 << 5) | (1 << 11) | (1 << 12))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_SETSOCKOPT,
			fd,
			unix.SOL_RAW,
			unix.ICMP_FILTER,
			uintptr(unsafe.Pointer(&mask)),
			unsafe.Sizeof(mask),
			0,
		)
		if errno != 0 {
			ctrlErr = errno
		}
	}); err != nil {
		return err
	}
	return ctrlErr
}

// SetTCPUserTimeout sets Linux TCP_USER_TIMEOUT on a TCP connection.
func SetTCPUserTimeout(raw syscall.RawConn, d time.Duration) (bool, error) {
	ms := int(d / time.Millisecond)
	if ms <= 0 {
		return true, nil
	}
	var ctrlErr error
	err := raw.Control(func(fd uintptr) {
		ctrlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, ms)
	})
	if err != nil {
		return true, err
	}
	return true, ctrlErr
}

// GetTCPRetransmits reads tcpi_total_retrans from Linux TCP_INFO.
func GetTCPRetransmits(conn *net.TCPConn) (uint64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var retrans uint64
	var ctrlErr error
	if err := raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			ctrlErr = err
			return
		}
		retrans = uint64(info.Total_retrans)
	}); err != nil {
		return 0, err
	}
	return retrans, ctrlErr
}

// NotifySystemd sends a sd_notify message over NOTIFY_SOCKET if present.
func NotifySystemd(state string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}
