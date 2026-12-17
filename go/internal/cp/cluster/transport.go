package cluster

import (
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/hashicorp/raft"
)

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
		listener:  tls.NewListener(ln, tlsCfg),
		tlsCfg:    tlsCfg,
	}, nil
}

func (s *MTLSStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return tls.DialWithDialer(dialer, "tcp", string(address), s.tlsCfg)
}

func (s *MTLSStreamLayer) Accept() (net.Conn, error) { return s.listener.Accept() }
func (s *MTLSStreamLayer) Close() error              { return s.listener.Close() }
func (s *MTLSStreamLayer) Addr() net.Addr            { return s.advertise }
