package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/raft"
)

const clusterTLSHandshakeTimeout = 10 * time.Second

// stringAddr preserves DNS-named cluster advertise addresses (e.g.
// cp-1.routesight-cp.svc:9444) in Raft membership so peers dynamically
// re-resolve addresses on every Dial across pod/host restarts.
type stringAddr string

func (stringAddr) Network() string  { return "tcp" }
func (a stringAddr) String() string { return string(a) }

// MTLSStreamLayer implements raft.StreamLayer using a TLS 1.3 Cluster config
// constructed by internal/tlsutil.Cluster (SessionTicketsDisabled + VerifyConnection).
type MTLSStreamLayer struct {
	advertise net.Addr
	listener  net.Listener
	tlsCfg    *tls.Config
}

// NewMTLSStreamLayer listens on bindAddr with TLS 1.3 mutual authentication.
func NewMTLSStreamLayer(bindAddr, advertiseAddr string, tlsCfg *tls.Config) (*MTLSStreamLayer, error) {
	if tlsCfg == nil {
		return nil, errors.New("cluster stream layer requires TLS config")
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	adv := ln.Addr()
	if advertiseAddr != "" {
		host, portStr, err := net.SplitHostPort(advertiseAddr)
		if err != nil || host == "" {
			_ = ln.Close()
			return nil, fmt.Errorf("invalid cluster advertise address %q: %w", advertiseAddr, err)
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port <= 0 || port > 65535 {
			_ = ln.Close()
			return nil, fmt.Errorf("invalid cluster advertise port in %q", advertiseAddr)
		}
		adv = stringAddr(advertiseAddr)
	}
	return &MTLSStreamLayer{
		advertise: adv,
		listener:  ln,
		tlsCfg:    tlsCfg,
	}, nil
}

func (s *MTLSStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = clusterTLSHandshakeTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	raw, err := dialer.DialContext(ctx, "tcp", string(address))
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, s.tlsCfg.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

func (s *MTLSStreamLayer) Accept() (net.Conn, error) {
	raw, err := s.listener.Accept()
	if err != nil {
		return nil, err
	}
	return &handshakeTimeoutConn{
		Conn:    tls.Server(raw, s.tlsCfg.Clone()),
		timeout: clusterTLSHandshakeTimeout,
	}, nil
}

func (s *MTLSStreamLayer) Close() error   { return s.listener.Close() }
func (s *MTLSStreamLayer) Addr() net.Addr { return s.advertise }

type handshakeTimeoutConn struct {
	*tls.Conn
	timeout time.Duration
	once    sync.Once
	hsErr   error
}

func (c *handshakeTimeoutConn) ensureHandshake() error {
	c.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
		defer cancel()
		c.hsErr = c.HandshakeContext(ctx)
		if c.hsErr != nil {
			_ = c.Close()
		}
	})
	return c.hsErr
}

func (c *handshakeTimeoutConn) Read(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *handshakeTimeoutConn) Write(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
