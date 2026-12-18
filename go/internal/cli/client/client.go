// Package client handles CLI gRPC dialing across TCP mTLS cp_endpoints and
// local Unix domain sockets (HostAdmin / AgentAdmin), profile resolution,
// cert_command credential helper execution, and gRPC leader failover
// (docs/design.md §CLI client).
package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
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
		return meta, exitcode.Wrap(exitcode.Usage, "PROFILE_NOT_FOUND",
			fmt.Errorf("cli profile %q requested, but no CLI config file was found", opts.ProfileName))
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
			return meta, exitcode.Wrap(exitcode.ValidationErr, "INVALID_CLI_CONFIG", err)
		}
		pName := opts.ProfileName
		if pName == "" {
			pName = cliCfg.DefaultProfile
		}
		meta.ProfileName = pName
		if pName != "" {
			p, ok := cliCfg.Profiles[pName]
			if !ok {
				return meta, exitcode.Wrap(exitcode.Usage, "PROFILE_NOT_FOUND",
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
	meta, err := ResolveProfileMeta(opts)
	if err != nil {
		return nil, err
	}
	prof := meta.Profile
	if len(prof.CPEndpoints) > 0 {
		return dialEndpointWithFailover(prof.CPEndpoints, meta, opts.ReloadContext, opts.HelperOutput)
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
func dialEndpointWithFailover(endpoints []string, meta ResolvedProfileMeta, reloadCtx context.Context, helperOut io.Writer) (*grpc.ClientConn, error) {
	if len(endpoints) == 1 {
		return dialOneTarget(endpoints[0], meta, reloadCtx, helperOut)
	}
	var lastErr error
	for _, ep := range endpoints {
		conn, err := dialOneTarget(ep, meta, reloadCtx, helperOut)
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
	return dialOneTarget(endpoints[0], meta, reloadCtx, helperOut)
}

func dialOneTarget(target string, meta ResolvedProfileMeta, reloadCtx context.Context, helperOut io.Writer) (*grpc.ClientConn, error) {
	if sock, isUnix := parseUnixTarget(target); isUnix {
		return dialUnix(sock)
	}
	return dialMTLS(target, meta, reloadCtx, helperOut)
}

// DialHostAdmin opens a gRPC connection to HostAdmin, honoring explicit CLI flags
// (--host-admin-socket, --endpoint) before profile settings and default local admin.sock.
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
		return dialEndpointWithFailover(prof.CPEndpoints, meta, opts.ReloadContext, opts.HelperOutput)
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

func dialMTLS(target string, meta ResolvedProfileMeta, reloadCtx context.Context, helperOut io.Writer) (*grpc.ClientConn, error) {
	prof := meta.Profile
	if len(prof.CertCommand) > 0 {
		if prof.CertPath != "" && prof.KeyPath != "" {
			if _, err := EnsureClientCert(context.Background(), meta, helperOut, false); err != nil {
				return nil, err
			}
		} else {
			out, err := RunCertCommand(context.Background(), prof)
			if err != nil {
				return nil, err
			}
			prof.CertPath = out.CertPath
			prof.KeyPath = out.KeyPath
		}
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
	if reloadCtx != nil {
		rc.StartPoll(reloadCtx)
		tb.StartPoll(reloadCtx)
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
