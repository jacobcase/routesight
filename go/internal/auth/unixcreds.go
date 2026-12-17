package auth

import (
	"context"
	"fmt"
	"net"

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
// domain sockets, extracting SO_PEERCRED / LOCAL_PEERCRED at ServerHandshake.
type UnixPeerCreds struct{}

// NewUnixPeerCreds returns TransportCredentials that authenticates Unix peers via kernel UID.
func NewUnixPeerCreds() credentials.TransportCredentials {
	return UnixPeerCreds{}
}

func (UnixPeerCreds) ClientHandshake(_ context.Context, _ string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return rawConn, UnixPeerAuthInfo{}, nil
}

func (UnixPeerCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := rawConn.(*net.UnixConn)
	if !ok {
		return nil, nil, fmt.Errorf("local_uid transport requires Unix domain socket, got %T", rawConn)
	}
	creds, err := platform.GetUnixPeerCreds(uc)
	if err != nil {
		return nil, nil, fmt.Errorf("extract unix peer credentials: %w", err)
	}
	return rawConn, UnixPeerAuthInfo{Creds: creds}, nil
}

func (UnixPeerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: "local_uid",
		SecurityVersion:  "1.0",
	}
}

func (u UnixPeerCreds) Clone() credentials.TransportCredentials { return u }
func (UnixPeerCreds) OverrideServerName(string) error           { return nil }
