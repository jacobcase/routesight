// Package client handles CLI gRPC dialing across TCP mTLS cp_endpoints and
// local Unix domain sockets (HostAdmin / AgentAdmin), profile resolution,
// and leader failover (docs/design.md §CLI client).
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// DialOptions controls how CLI commands connect to CP TCP, CP HostAdmin Unix, or AgentAdmin Unix.
type DialOptions struct {
	ConfigPath      string
	ProfileName     string
	Endpoint        string
	HostAdminSocket string
	AgentSocket     string
	CertPath        string
	KeyPath         string
	TrustBundlePath string
	ServerName      string
}

// ResolveProfile merges CLI config file + profile + env + explicit flag overrides.
func ResolveProfile(opts DialOptions) (config.CLIProfile, error) {
	var prof config.CLIProfile
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cand := filepath.Join(home, ".config", "routesight", "cli.yaml")
			if _, serr := os.Stat(cand); serr == nil {
				cfgPath = cand
			}
		}
	}
	if cfgPath == "" && opts.ProfileName != "" {
		return prof, fmt.Errorf("cli profile %q requested, but no CLI config file was found", opts.ProfileName)
	}
	if cfgPath != "" {
		raw, _, err := platform.ReadRegularFileLimited(cfgPath, 1024*1024, false)
		if err != nil {
			return prof, fmt.Errorf("read cli config %s: %w", cfgPath, err)
		}
		cliCfg, err := config.ParseCLIConfig(raw)
		if err != nil {
			return prof, err
		}
		pName := opts.ProfileName
		if pName == "" {
			pName = cliCfg.DefaultProfile
		}
		if pName != "" {
			p, ok := cliCfg.Profiles[pName]
			if !ok {
				return prof, fmt.Errorf("cli profile %q not found in %s", pName, cfgPath)
			}
			prof = p
		}
	}
	if envCP := strings.TrimSpace(os.Getenv("ROUTESIGHT_CP")); envCP != "" && opts.Endpoint == "" && len(prof.CPEndpoints) == 0 {
		for _, ep := range strings.Split(envCP, ",") {
			if t := strings.TrimSpace(ep); t != "" {
				prof.CPEndpoints = append(prof.CPEndpoints, t)
			}
		}
	}
	if opts.Endpoint != "" {
		prof.CPEndpoints = nil
		for _, ep := range strings.Split(opts.Endpoint, ",") {
			if t := strings.TrimSpace(ep); t != "" {
				prof.CPEndpoints = append(prof.CPEndpoints, t)
			}
		}
	}
	if opts.HostAdminSocket != "" {
		prof.HostAdminSocket = opts.HostAdminSocket
	}
	if opts.AgentSocket != "" {
		prof.AgentSocket = opts.AgentSocket
	}
	if opts.CertPath != "" {
		prof.CertPath = opts.CertPath
	}
	if opts.KeyPath != "" {
		prof.KeyPath = opts.KeyPath
	}
	if opts.TrustBundlePath != "" {
		prof.TrustBundlePath = opts.TrustBundlePath
	}
	if opts.ServerName != "" {
		prof.ServerName = opts.ServerName
	}
	return prof, nil
}

func parseUnixTarget(target string) (string, bool) {
	if strings.HasPrefix(target, "unix://") {
		return strings.TrimPrefix(target, "unix://"), true
	}
	if strings.HasPrefix(target, "unix:") {
		return strings.TrimPrefix(target, "unix:"), true
	}
	return "", false
}

// pickReachableEndpoint selects the first reachable endpoint from candidates
// (supporting multi-endpoint CP failover), falling back to candidates[0].
func pickReachableEndpoint(endpoints []string) string {
	if len(endpoints) <= 1 {
		return endpoints[0]
	}
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	for _, ep := range endpoints {
		var c net.Conn
		var err error
		if sock, isUnix := parseUnixTarget(ep); isUnix {
			c, err = d.Dial("unix", sock)
		} else {
			c, err = d.Dial("tcp", ep)
		}
		if err == nil {
			_ = c.Close()
			return ep
		}
	}
	return endpoints[0]
}

// DialControlPlane opens a gRPC connection to the CP (preferring explicit endpoint,
// then profile cp_endpoints with failover, then host_admin_socket, then default admin.sock).
func DialControlPlane(opts DialOptions) (*grpc.ClientConn, error) {
	prof, err := ResolveProfile(opts)
	if err != nil {
		return nil, err
	}
	if len(prof.CPEndpoints) > 0 {
		target := pickReachableEndpoint(prof.CPEndpoints)
		if sock, isUnix := parseUnixTarget(target); isUnix {
			return dialUnix(sock)
		}
		return dialMTLS(target, prof)
	}
	if prof.HostAdminSocket != "" {
		return dialUnix(prof.HostAdminSocket)
	}
	_, _, runDir := platform.DefaultDirs(platform.RoleCP)
	return dialUnix(filepath.Join(runDir, "admin.sock"))
}

// DialHostAdmin opens a gRPC connection to HostAdmin, honoring explicit CLI flags
// (--host-admin-socket, --endpoint) before profile settings and default admin.sock.
func DialHostAdmin(opts DialOptions) (*grpc.ClientConn, error) {
	prof, err := ResolveProfile(opts)
	if err != nil {
		return nil, err
	}
	if opts.HostAdminSocket != "" {
		return dialUnix(opts.HostAdminSocket)
	}
	if opts.Endpoint != "" {
		target := pickReachableEndpoint(prof.CPEndpoints)
		if sock, isUnix := parseUnixTarget(target); isUnix {
			return dialUnix(sock)
		}
		return dialMTLS(target, prof)
	}
	if prof.HostAdminSocket != "" {
		return dialUnix(prof.HostAdminSocket)
	}
	_, _, runDir := platform.DefaultDirs(platform.RoleCP)
	return dialUnix(filepath.Join(runDir, "admin.sock"))
}

// DialAgentAdmin opens a gRPC connection to the local AgentAdmin read-only Unix socket.
func DialAgentAdmin(opts DialOptions) (*grpc.ClientConn, error) {
	prof, err := ResolveProfile(opts)
	if err != nil {
		return nil, err
	}
	sock := prof.AgentSocket
	if sock == "" {
		_, _, runDir := platform.DefaultDirs(platform.RoleAgent)
		sock = filepath.Join(runDir, "admin.sock")
	}
	return dialUnix(sock)
}

func dialUnix(sockPath string) (*grpc.ClientConn, error) {
	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath)
	}
	return grpc.NewClient("passthrough:///unix",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(auth.NewUnixPeerCreds()),
	)
}

func dialMTLS(target string, prof config.CLIProfile) (*grpc.ClientConn, error) {
	if prof.CertPath == "" || prof.KeyPath == "" || prof.TrustBundlePath == "" {
		return nil, errors.New("TCP CP connection requires --cert, --key, and --trust-bundle (or a CLI profile)")
	}
	rc, err := tlsutil.NewReloadingCert(prof.CertPath, prof.KeyPath, "", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}
	tb, err := tlsutil.NewReloadingTrustBundle(prof.TrustBundlePath, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("load trust bundle: %w", err)
	}
	tlsCfg, err := tlsutil.Outbound(tb.Pool(), rc, prof.ServerName)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
}

// NewControlPlaneClient returns a typed ControlPlane client and cleanup func.
func NewControlPlaneClient(opts DialOptions) (v1.ControlPlaneClient, func(), error) {
	conn, err := DialControlPlane(opts)
	if err != nil {
		return nil, nil, err
	}
	return v1.NewControlPlaneClient(conn), func() { _ = conn.Close() }, nil
}

// NewPSKClient returns a typed PSKService client and cleanup func.
func NewPSKClient(opts DialOptions) (v1.PSKServiceClient, func(), error) {
	conn, err := DialControlPlane(opts)
	if err != nil {
		return nil, nil, err
	}
	return v1.NewPSKServiceClient(conn), func() { _ = conn.Close() }, nil
}

// NewHostAdminClient returns a typed HostAdmin client and cleanup func.
func NewHostAdminClient(opts DialOptions) (v1.HostAdminClient, func(), error) {
	conn, err := DialHostAdmin(opts)
	if err != nil {
		return nil, nil, err
	}
	return v1.NewHostAdminClient(conn), func() { _ = conn.Close() }, nil
}

// NewAgentAdminClient returns a typed AgentAdmin client and cleanup func.
func NewAgentAdminClient(opts DialOptions) (v1.AgentAdminClient, func(), error) {
	conn, err := DialAgentAdmin(opts)
	if err != nil {
		return nil, nil, err
	}
	return v1.NewAgentAdminClient(conn), func() { _ = conn.Close() }, nil
}

// DefaultRPCTimeout is the standard unary CLI timeout.
const DefaultRPCTimeout = 15 * time.Second
