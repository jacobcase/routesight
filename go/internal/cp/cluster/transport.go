package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/raft"
)

const clusterTLSHandshakeTimeout = 10 * time.Second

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
		tcpAdv, err := net.ResolveTCPAddr("tcp", advertiseAddr)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		adv = tcpAdv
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
