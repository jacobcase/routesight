// Package client handles CLI gRPC dialing across TCP mTLS cp_endpoints and
// local Unix domain sockets (HostAdmin / AgentAdmin), profile resolution,
// cert_command credential helper execution, and gRPC leader failover
// (docs/design.md §CLI client).
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	// DefaultRPCTimeout is the standard unary CLI timeout.
	DefaultRPCTimeout = 15 * time.Second
	maxCLIRecvBytes   = 64 * 1024 * 1024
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
		return prof, exitcode.Wrap(exitcode.Usage, "PROFILE_NOT_FOUND",
			fmt.Errorf("cli profile %q requested, but no CLI config file was found", opts.ProfileName))
	}
	if cfgPath != "" {
		raw, _, err := platform.ReadRegularFileLimited(cfgPath, 1024*1024, false)
		if err != nil {
			return prof, fmt.Errorf("read cli config %s: %w", cfgPath, err)
		}
		cliCfg, err := config.ParseCLIConfig(raw)
		if err != nil {
			return prof, exitcode.Wrap(exitcode.ValidationErr, "INVALID_CLI_CONFIG", err)
		}
		pName := opts.ProfileName
		if pName == "" {
			pName = cliCfg.DefaultProfile
		}
		if pName != "" {
			p, ok := cliCfg.Profiles[pName]
			if !ok {
				return prof, exitcode.Wrap(exitcode.Usage, "PROFILE_NOT_FOUND",
					fmt.Errorf("cli profile %q not found in %s", pName, cfgPath))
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

// CertHelperOutput is the JSON response schema emitted by profile.cert_command.
type CertHelperOutput struct {
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
}

// RunCertCommand executes profile.CertCommand (with a 30s timeout) and returns
// updated (certPath, keyPath) paths.
func RunCertCommand(ctx context.Context, prof config.CLIProfile) (CertHelperOutput, error) {
	if len(prof.CertCommand) == 0 {
		return CertHelperOutput{}, exitcode.Wrap(exitcode.Usage, "NO_CERT_COMMAND",
			errors.New("profile does not configure cert_command"))
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, prof.CertCommand[0], prof.CertCommand[1:]...) //nolint:gosec // G204: operator-configured cert_command credential helper
	out, err := cmd.Output()
	if err != nil {
		return CertHelperOutput{}, exitcode.Wrap(exitcode.AuthFailed, "CERT_COMMAND_FAILED",
			fmt.Errorf("cert_command %q failed: %w", prof.CertCommand[0], err))
	}
	var res CertHelperOutput
	if err := json.Unmarshal(out, &res); err != nil {
		return CertHelperOutput{}, exitcode.Wrap(exitcode.AuthFailed, "CERT_COMMAND_INVALID",
			fmt.Errorf("parse cert_command JSON output: %w", err))
	}
	if res.CertPath == "" || res.KeyPath == "" {
		return CertHelperOutput{}, exitcode.Wrap(exitcode.AuthFailed, "CERT_COMMAND_INVALID",
			errors.New("cert_command output must contain non-empty cert_path and key_path"))
	}
	return res, nil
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

// DialControlPlane opens a gRPC connection to the CP.
// Never falls back silently to local Unix admin.sock when no endpoint/profile
// is configured — returns exit code 2 (Usage) per docs/design.md §CLI client.
func DialControlPlane(opts DialOptions) (*grpc.ClientConn, error) {
	prof, err := ResolveProfile(opts)
	if err != nil {
		return nil, err
	}
	if len(prof.CPEndpoints) > 0 {
		return dialEndpointWithFailover(prof.CPEndpoints, prof)
	}
	if prof.HostAdminSocket != "" {
		return dialUnix(prof.HostAdminSocket)
	}
	return nil, exitcode.Wrap(exitcode.Usage, "NO_ENDPOINT",
		errors.New("no control plane endpoint configured; pass --endpoint, --host-admin-socket, ROUTESIGHT_CP, or configure a CLI profile"))
}

// dialEndpointWithFailover dials CP endpoints using mTLS (never raw non-TLS TCP probes).
// When multiple endpoints exist, it verifies connectivity with a fast GetVersion
// probe and fails over across endpoints on Unavailable / NOT_LEADER.
func dialEndpointWithFailover(endpoints []string, prof config.CLIProfile) (*grpc.ClientConn, error) {
	if len(endpoints) == 1 {
		return dialOneTarget(endpoints[0], prof)
	}
	var lastErr error
	for _, ep := range endpoints {
		conn, err := dialOneTarget(ep, prof)
		if err != nil {
			lastErr = err
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, verr := v1.NewControlPlaneClient(conn).GetVersion(ctx, &v1.GetVersionRequest{})
		cancel()
		if verr == nil {
			return conn, nil
		}
		st, ok := status.FromError(verr)
		if ok && st.Code() != codes.Unavailable && st.Code() != codes.DeadlineExceeded {
			// Endpoint answered at gRPC layer (e.g. auth error); let the real RPC surface it.
			return conn, nil
		}
		_ = conn.Close()
		lastErr = verr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return dialOneTarget(endpoints[0], prof)
}

func dialOneTarget(target string, prof config.CLIProfile) (*grpc.ClientConn, error) {
	if sock, isUnix := parseUnixTarget(target); isUnix {
		return dialUnix(sock)
	}
	return dialMTLS(target, prof)
}

// DialHostAdmin opens a gRPC connection to HostAdmin, honoring explicit CLI flags
// (--host-admin-socket, --endpoint) before profile settings and default local admin.sock.
func DialHostAdmin(opts DialOptions) (*grpc.ClientConn, error) {
	prof, err := ResolveProfile(opts)
	if err != nil {
		return nil, err
	}
	if opts.HostAdminSocket != "" {
		return dialUnix(opts.HostAdminSocket)
	}
	if opts.Endpoint != "" {
		return dialEndpointWithFailover(prof.CPEndpoints, prof)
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
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxCLIRecvBytes)),
	)
}

func dialMTLS(target string, prof config.CLIProfile) (*grpc.ClientConn, error) {
	// If cert/key are unset or missing and cert_command is configured, invoke helper transparently.
	if (prof.CertPath == "" || prof.KeyPath == "") && len(prof.CertCommand) > 0 {
		out, err := RunCertCommand(context.Background(), prof)
		if err != nil {
			return nil, err
		}
		prof.CertPath = out.CertPath
		prof.KeyPath = out.KeyPath
	}
	if prof.CertPath == "" || prof.KeyPath == "" || prof.TrustBundlePath == "" {
		return nil, exitcode.Wrap(exitcode.Usage, "MISSING_TLS_FLAGS",
			errors.New("TCP CP connection requires --cert, --key, and --trust-bundle (or a CLI profile)"))
	}
	rc, err := tlsutil.NewReloadingCert(prof.CertPath, prof.KeyPath, "", nil, nil)
	if err != nil {
		// Retry once via cert_command if configured and initial cert failed/expired.
		if len(prof.CertCommand) > 0 {
			if out, cerr := RunCertCommand(context.Background(), prof); cerr == nil {
				rc, err = tlsutil.NewReloadingCert(out.CertPath, out.KeyPath, "", nil, nil)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("load client cert: %w", err)
		}
	}
	tb, err := tlsutil.NewReloadingTrustBundle(prof.TrustBundlePath, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("load trust bundle: %w", err)
	}
	tlsCfg, err := tlsutil.Outbound(tb.Pool(), rc, prof.ServerName)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxCLIRecvBytes)),
	)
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
