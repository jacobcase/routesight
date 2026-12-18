package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"

	"github.com/jacobcase/routesight/go/internal/platform"
	"google.golang.org/grpc/credentials"
)

// UnixPeerAuthInfo carries OS-verified Unix domain socket peer credentials
// attached to gRPC peer.Peer.AuthInfo.
type UnixPeerAuthInfo struct {
	Creds platform.PeerCreds
}

// AuthType identifies local Unix UID transport authentication.
func (UnixPeerAuthInfo) AuthType() string { return "local_uid" }

// UnixPeerCreds implements grpc/credentials.TransportCredentials for Unix
// domain sockets, extracting SO_PEERCRED / LOCAL_PEERCRED and enforcing the
// fixed UID gate (0 or daemon euid) inside ServerHandshake before any HTTP/2
// frame is read (docs/security-spec.md §API listeners and local admin sockets).
type UnixPeerCreds struct {
	OnDeny func(uid *uint32, reason string)
}

// NewUnixPeerCreds returns TransportCredentials that authenticates Unix peers via kernel UID.
func NewUnixPeerCreds() credentials.TransportCredentials {
	return UnixPeerCreds{}
}

// NewUnixPeerCredsWithAudit returns TransportCredentials that enforces {0, euid}
// in ServerHandshake and invokes onDeny on refused handshakes for audit logging.
func NewUnixPeerCredsWithAudit(onDeny func(uid *uint32, reason string)) credentials.TransportCredentials {
	return UnixPeerCreds{OnDeny: onDeny}
}

func (UnixPeerCreds) ClientHandshake(_ context.Context, _ string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return rawConn, UnixPeerAuthInfo{}, nil
}

func (u UnixPeerCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := rawConn.(*net.UnixConn)
	if !ok {
		return nil, nil, fmt.Errorf("local_uid transport requires Unix domain socket, got %T", rawConn)
	}
	creds, err := platform.GetUnixPeerCreds(uc)
	if err != nil {
		if u.OnDeny != nil {
			u.OnDeny(nil, "peer_credentials_unreadable")
		}
		return nil, nil, fmt.Errorf("extract unix peer credentials: %w", err)
	}
	euid := uint32(os.Geteuid())
	if creds.UID != 0 && creds.UID != euid {
		uid := creds.UID
		if u.OnDeny != nil {
			u.OnDeny(&uid, "uid_not_admitted")
		}
		return nil, nil, fmt.Errorf("local uid %d is not admitted (require 0 or %d)", creds.UID, euid)
	}
	return rawConn, UnixPeerAuthInfo{Creds: creds}, nil
}

func (UnixPeerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: "local_uid",
	}
}

func (u UnixPeerCreds) Clone() credentials.TransportCredentials { return u }
func (UnixPeerCreds) OverrideServerName(string) error           { return nil }

// ClosableTLSAuthInfo wraps credentials.TLSInfo with a close handle to the underlying
// connection so the interceptor can immediately sever HTTP/2 connections on auth failure
// (docs/security-spec.md §Actions and RPC mapping).
type ClosableTLSAuthInfo struct {
	credentials.TLSInfo
	closeFn func() error
}

// Close terminates the underlying TCP/TLS connection.
func (c ClosableTLSAuthInfo) Close() error {
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}

// ClosableTLSCreds wraps grpc credentials.NewTLS to attach a connection close hook
// to AuthInfo on ServerHandshake.
type ClosableTLSCreds struct {
	inner credentials.TransportCredentials
}

// NewClosableTLSCreds wraps tlsCfg so authentication failures can immediately close the HTTP/2 connection.
func NewClosableTLSCreds(tlsCfg *tls.Config) credentials.TransportCredentials {
	return &ClosableTLSCreds{inner: credentials.NewTLS(tlsCfg)}
}

func (c *ClosableTLSCreds) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return c.inner.ClientHandshake(ctx, authority, rawConn)
}

func (c *ClosableTLSCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.inner.ServerHandshake(rawConn)
	if err != nil {
		return nil, nil, err
	}
	if tlsInfo, ok := info.(credentials.TLSInfo); ok {
		return conn, ClosableTLSAuthInfo{TLSInfo: tlsInfo, closeFn: conn.Close}, nil
	}
	return conn, info, nil
}

func (c *ClosableTLSCreds) Info() credentials.ProtocolInfo { return c.inner.Info() }
func (c *ClosableTLSCreds) Clone() credentials.TransportCredentials {
	return &ClosableTLSCreds{inner: c.inner.Clone()}
}

func (c *ClosableTLSCreds) OverrideServerName(s string) error {
	//lint:ignore SA1019 required to implement grpc credentials.TransportCredentials
	return c.inner.OverrideServerName(s) //nolint:staticcheck // required by credentials.TransportCredentials interface
}
