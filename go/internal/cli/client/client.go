// Package client handles CLI gRPC dialing across TCP mTLS cp_endpoints and
// local Unix domain sockets (HostAdmin / AgentAdmin), profile resolution,
// cert_command credential helpers, and leader failover (docs/design.md §CLI client).
package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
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

const (
	DefaultCertRefreshMargin  = 10 * time.Minute
	DefaultCertCommandTimeout = 120 * time.Second
)

// DialOptions controls how CLI commands (and routesight-ui) connect to CP TCP,
// CP HostAdmin Unix, or AgentAdmin Unix.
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

	// ReloadContext, when non-nil (for long-lived clients such as routesight-ui),
	// starts 30 s background cert & trust-bundle hot-reloading until canceled.
	ReloadContext context.Context

	// HelperOutput receives cert_command stdout/stderr (typically out.Err so CLI
	// --json stdout is never corrupted). Defaults to io.Discard when nil.
	HelperOutput io.Writer
}

// ResolvedProfileMeta carries the merged CLIProfile along with provenance needed
// for safe cert_command execution.
type ResolvedProfileMeta struct {
	Profile     config.CLIProfile
	ProfileName string
	ConfigPath  string
}

// ResolveProfileMeta merges CLI config file + profile + env + explicit flag overrides
// and returns provenance metadata.
func ResolveProfileMeta(opts DialOptions) (ResolvedProfileMeta, error) {
	var meta ResolvedProfileMeta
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
		return meta, fmt.Errorf("cli profile %q requested, but no CLI config file was found", opts.ProfileName)
	}
	meta.ConfigPath = cfgPath
	var prof config.CLIProfile
	if cfgPath != "" {
		raw, _, err := platform.ReadRegularFileLimited(cfgPath, 1024*1024, false)
		if err != nil {
			return meta, fmt.Errorf("read cli config %s: %w", cfgPath, err)
		}
		cliCfg, err := config.ParseCLIConfig(raw)
		if err != nil {
			return meta, err
		}
		pName := opts.ProfileName
		if pName == "" {
			pName = cliCfg.DefaultProfile
		}
		meta.ProfileName = pName
		if pName != "" {
			p, ok := cliCfg.Profiles[pName]
			if !ok {
				return meta, fmt.Errorf("cli profile %q not found in %s", pName, cfgPath)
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
	meta.Profile = prof
	return meta, nil
}

// ResolveProfile merges CLI config file + profile + env + explicit flag overrides.
func ResolveProfile(opts DialOptions) (config.CLIProfile, error) {
	meta, err := ResolveProfileMeta(opts)
	return meta.Profile, err
}

// checkCLIConfigSafeForExec enforces docs/security-spec.md §CLI credential helper:
// cli.yaml MUST be a regular file not writable by group or others before running cert_command.
func checkCLIConfigSafeForExec(cfgPath string) error {
	if cfgPath == "" {
		return errors.New("cert_command requires a local cli.yaml file")
	}
	fi, err := os.Lstat(cfgPath)
	if err != nil {
		return fmt.Errorf("stat cli config %s: %w", cfgPath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing cert_command: %s is not a regular file", cfgPath)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing cert_command: %s has unsafe writable mode %#o (must not be group/world writable)", cfgPath, fi.Mode().Perm())
	}
	return nil
}

// CertStatus reports the result of checking or refreshing a client mTLS certificate.
type CertStatus struct {
	Refreshed bool
	Leaf      *x509.Certificate
}

// EnsureClientCert verifies the profile's mTLS client cert/key and invokes prof.CertCommand
// directly (no shell, stdout -> helperOut) when missing, invalid, expiring within cert_refresh_margin,
// or when force is true.
func EnsureClientCert(ctx context.Context, meta ResolvedProfileMeta, helperOut io.Writer, force bool) (CertStatus, error) {
	prof := meta.Profile
	margin := prof.CertRefreshMargin.Duration
	if margin <= 0 {
		margin = DefaultCertRefreshMargin
	}

	if !force && prof.CertPath != "" && prof.KeyPath != "" {
		if rc, err := tlsutil.NewReloadingCert(prof.CertPath, prof.KeyPath, "", nil, nil); err == nil {
			if leaf := rc.Leaf(); leaf != nil {
				now := time.Now()
				if !now.Before(leaf.NotBefore) && leaf.NotAfter.Sub(now) > margin {
					return CertStatus{Refreshed: false, Leaf: leaf}, nil
				}
			}
		}
	}

	if len(prof.CertCommand) == 0 {
		if force {
			return CertStatus{}, errors.New("no cert_command configured in CLI profile")
		}
		return CertStatus{}, nil
	}

	if err := checkCLIConfigSafeForExec(meta.ConfigPath); err != nil {
		return CertStatus{}, err
	}
	if strings.TrimSpace(prof.CertCommand[0]) == "" {
		return CertStatus{}, errors.New("cert_command[0] must be a non-empty executable path or name")
	}

	timeout := prof.CertCommandTimeout.Duration
	if timeout <= 0 {
		timeout = DefaultCertCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Direct argv execution — NEVER invoke a shell (docs/security-spec.md §CLI credential helper).
	//nolint:gosec // G204: operator-configured local cli.yaml verified non-group/world-writable above; direct argv only.
	cmd := exec.CommandContext(cmdCtx, prof.CertCommand[0], prof.CertCommand[1:]...)
	if helperOut == nil {
		helperOut = io.Discard
	}
	cmd.Stdin = os.Stdin
	// Route helper stdout/stderr to helperOut (CLI out.Err) so --json stdout is never corrupted.
	cmd.Stdout = helperOut
	cmd.Stderr = helperOut
	cmd.Env = append(os.Environ(),
		"ROUTESIGHT_PROFILE="+meta.ProfileName,
		"ROUTESIGHT_CERT_PATH="+prof.CertPath,
		"ROUTESIGHT_KEY_PATH="+prof.KeyPath,
		"ROUTESIGHT_TRUST_BUNDLE_PATH="+prof.TrustBundlePath,
	)

	if err := cmd.Run(); err != nil {
		return CertStatus{}, fmt.Errorf("cert_command %q failed: %w", prof.CertCommand[0], err)
	}

	// Re-verify freshly written cert/key permissions, pairing, and validity window.
	if prof.CertPath == "" || prof.KeyPath == "" {
		return CertStatus{}, errors.New("cert_command succeeded, but cert_path and key_path must be configured")
	}
	rc, err := tlsutil.NewReloadingCert(prof.CertPath, prof.KeyPath, "", nil, nil)
	if err != nil {
		return CertStatus{}, fmt.Errorf("post-cert_command validation failed: %w", err)
	}
	return CertStatus{Refreshed: true, Leaf: rc.Leaf()}, nil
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
	meta, err := ResolveProfileMeta(opts)
	if err != nil {
		return nil, err
	}
	prof := meta.Profile
	if len(prof.CPEndpoints) > 0 {
		target := pickReachableEndpoint(prof.CPEndpoints)
		if sock, isUnix := parseUnixTarget(target); isUnix {
			return dialUnix(sock)
		}
		return dialMTLS(target, meta, opts.ReloadContext, opts.HelperOutput)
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
	meta, err := ResolveProfileMeta(opts)
	if err != nil {
		return nil, err
	}
	prof := meta.Profile
	if opts.HostAdminSocket != "" {
		return dialUnix(opts.HostAdminSocket)
	}
	if opts.Endpoint != "" {
		target := pickReachableEndpoint(prof.CPEndpoints)
		if sock, isUnix := parseUnixTarget(target); isUnix {
			return dialUnix(sock)
		}
		return dialMTLS(target, meta, opts.ReloadContext, opts.HelperOutput)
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

func dialMTLS(target string, meta ResolvedProfileMeta, reloadCtx context.Context, helperOut io.Writer) (*grpc.ClientConn, error) {
	prof := meta.Profile
	if len(prof.CertCommand) > 0 {
		if _, err := EnsureClientCert(context.Background(), meta, helperOut, false); err != nil {
			return nil, err
		}
	}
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
	if reloadCtx != nil {
		rc.StartPoll(reloadCtx)
		tb.StartPoll(reloadCtx)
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
