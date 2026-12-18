// Package platform isolates all OS-conditional code behind platform-neutral APIs
// (docs/design.md §Package map).
package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Role identifies a routesight daemon role for default directory paths.
type Role string

const (
	RoleCP    Role = "cp"
	RoleAgent Role = "agent"
)

// DefaultDirs returns ConfigurationDirectory, StateDirectory, and RuntimeDirectory
// honoring systemd env vars and falling back to platform defaults.
func DefaultDirs(role Role) (configDir, stateDir, runtimeDir string) {
	configDir = os.Getenv("CONFIGURATION_DIRECTORY")
	if configDir == "" {
		configDir = "/etc/routesight-" + string(role)
	}
	stateDir = os.Getenv("STATE_DIRECTORY")
	if stateDir == "" {
		stateDir = "/var/lib/routesight-" + string(role)
	}
	runtimeDir = os.Getenv("RUNTIME_DIRECTORY")
	if runtimeDir == "" {
		runtimeDir = defaultRuntimeDir(role)
	}
	return configDir, stateDir, runtimeDir
}

// PeerCreds holds OS-verified Unix domain socket peer credentials.
type PeerCreds struct {
	UID uint32
	GID uint32
	PID int32
}

// ReadRegularFileLimited opens path with O_NONBLOCK, verifies Mode().IsRegular()
// via fstat on the open fd, optionally enforces secret key-file rules
// (owner in {euid, 0}, mode & 0o007 == 0), and reads at most maxBytes.
func ReadRegularFileLimited(path string, maxBytes int64, secret bool) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, st, fmt.Errorf("%s is not a regular file", path)
	}
	if secret {
		if st.Mode().Perm()&0o007 != 0 {
			return nil, st, fmt.Errorf("%s grants permissions to other users (%04o)", path, st.Mode().Perm())
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			euid := uint32(os.Geteuid())
			if sys.Uid != 0 && sys.Uid != euid {
				return nil, st, fmt.Errorf("%s owner uid %d is neither root nor daemon uid %d", path, sys.Uid, euid)
			}
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, st, err
	}
	if int64(len(data)) > maxBytes {
		return nil, st, fmt.Errorf("%s exceeds %d byte limit", path, maxBytes)
	}
	return data, st, nil
}

// BearerAuthHeaderFunc returns a dynamic Authorization header loader reading a
// hardened secret token file on each call (retaining the last valid header on
// transient reload errors and preserving existing Bearer/Basic prefixes).
func BearerAuthHeaderFunc(path string) func() string {
	if path == "" {
		return nil
	}
	var mu sync.Mutex
	var lastValid string
	return func() string {
		raw, _, err := ReadRegularFileLimited(path, 16*1024, true)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			return lastValid
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" || strings.ContainsAny(tok, "\r\n") {
			return lastValid
		}
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "bearer ") || strings.HasPrefix(lower, "basic ") {
			lastValid = tok
		} else {
			lastValid = "Bearer " + tok
		}
		return lastValid
	}
}

// CheckHostPolicyFile validates regular file + owner in {euid, 0} + mode & 0o022 == 0.
func CheckHostPolicyFile(path string, maxBytes int64) ([]byte, error) {
	data, st, err := ReadRegularFileLimited(path, maxBytes, false)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must not be group- or world-writable (%04o)", path, st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if sys.Uid != 0 && sys.Uid != euid {
			return nil, fmt.Errorf("%s owner uid %d is neither root nor daemon uid %d", path, sys.Uid, euid)
		}
	}
	return data, nil
}

// WriteFileAtomic writes data via CreateTemp(0600) + fsync + rename + parent dir fsync.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".routesight-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// HardenStateFile opens an existing state file with O_NOFOLLOW, verifies owner and
// mode, and self-heals daemon-UID/GID 0660 -> 0600 (returning healed=true).
// If the file does not exist, returns (false, nil).
func HardenStateFile(path string) (healed bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	perm := st.Mode().Perm()
	if perm&0o007 != 0 {
		return false, fmt.Errorf("%s grants permissions to other users (%04o)", path, perm)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		egid := uint32(os.Getegid())
		if sys.Uid != euid {
			return false, fmt.Errorf("%s owned by uid %d, expected daemon uid %d", path, sys.Uid, euid)
		}
		if perm&0o070 != 0 {
			if sys.Gid != egid {
				return false, fmt.Errorf("%s has group bits (%04o) with foreign gid %d", path, perm, sys.Gid)
			}
			if err := f.Chmod(0o600); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

// CheckStateDirNotWorldWritable refuses a symlink or world-writable StateDirectory.
func CheckStateDirNotWorldWritable(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state directory %s must not be a symlink", dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("state directory %s is world-writable (%04o)", dir, st.Mode().Perm())
	}
	return nil
}

// DNSResult is returned by OS-native TTL-aware DNS resolution.
type DNSResult struct {
	Addrs    []netip.Addr
	TTL      time.Duration
	Negative bool          // authoritative NXDOMAIN or NODATA
	NegTTL   time.Duration // SOA-derived negative TTL when Negative is true
}

// DNSQueryOpts configures OS-native DNS queries.
type DNSQueryOpts struct {
	DisableSearch bool // true for CP agent_allowlist (ndots=1, no search suffix expansion)
}

// DNSResolver abstracts platform-native TTL-aware DNS resolution.
type DNSResolver interface {
	Query(ctx context.Context, name string, ipv6 bool, opts DNSQueryOpts) (DNSResult, error)
}

// ConfigureSocketOpts applies DF, DSCP, and buffer sizes to a probe/listener socket.
type SocketOpts struct {
	IPv6         bool
	DontFragment bool
	DSCP         uint8
	TTL          int // when > 0 sets IP_TTL / IPV6_UNICAST_HOPS
	BufferBytes  int // default 4 MiB when <= 0
	ReusePort    bool
	RecvPktInfo  bool
	RecvTTL      bool
	RecvTOS      bool
	RecvErr      bool
	RxQOvfl      bool
}

// RoleSeparationError describes a failed CP/agent host role-separation check.
type RoleSeparationError struct {
	Code string // "cp_secrets_readable" | "cp_socket_reachable" | "agent_state_readable"
	Path string
}

func (e *RoleSeparationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Path)
}

// fixedRoleDirs returns canonical peer-role paths independent of the caller's own systemd env vars.
func fixedRoleDirs(role Role) (configDir, stateDir, runtimeDir string) {
	return "/etc/routesight-" + string(role),
		"/var/lib/routesight-" + string(role),
		defaultRuntimeDir(role)
}

// CheckAgentRoleSeparation verifies an agent process cannot read CP secrets/stores,
// list/write CP directories, or connect to the CP local admin socket.
func CheckAgentRoleSeparation() error {
	cpCfg, cpState, cpRun := fixedRoleDirs(RoleCP)
	for _, p := range []string{
		filepath.Join(cpCfg, "master.key"),
		filepath.Join(cpState, "master.key"),
		filepath.Join(cpState, "state.db"),
		filepath.Join(cpState, "raft.db"),
	} {
		if f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
			return &RoleSeparationError{Code: "cp_secrets_readable", Path: p}
		}
	}
	for _, d := range []string{cpCfg, cpState, cpRun} {
		if _, err := os.Stat(d); err != nil {
			continue
		}
		if unix.Access(d, unix.W_OK) == nil {
			return &RoleSeparationError{Code: "cp_secrets_readable", Path: d}
		}
		if _, err := os.ReadDir(d); err == nil {
			if d == cpState || d == cpRun {
				return &RoleSeparationError{Code: "cp_secrets_readable", Path: d}
			}
		}
	}
	for _, sockName := range []string{"admin.sock", "host-admin.sock"} {
		sock := filepath.Join(cpRun, sockName)
		if c, err := net.DialTimeout("unix", sock, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return &RoleSeparationError{Code: "cp_socket_reachable", Path: sock}
		}
	}
	return nil
}

// CheckCPRoleSeparation symmetrically verifies the CP cannot read/write agent state or connect to agent socket.
func CheckCPRoleSeparation() error {
	agCfg, agState, agRun := fixedRoleDirs(RoleAgent)
	p := filepath.Join(agState, "sender.state")
	if f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
		_ = f.Close()
		return &RoleSeparationError{Code: "agent_state_readable", Path: p}
	}
	for _, d := range []string{agCfg, agState, agRun} {
		if _, err := os.Stat(d); err != nil {
			continue
		}
		if unix.Access(d, unix.W_OK) == nil {
			return &RoleSeparationError{Code: "agent_state_readable", Path: d}
		}
		if d == agState || d == agRun {
			if _, err := os.ReadDir(d); err == nil {
				return &RoleSeparationError{Code: "agent_state_readable", Path: d}
			}
		}
	}
	for _, sockName := range []string{"admin.sock", "agent-admin.sock"} {
		sock := filepath.Join(agRun, sockName)
		if c, err := net.DialTimeout("unix", sock, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return &RoleSeparationError{Code: "agent_socket_reachable", Path: sock}
		}
	}
	return nil
}
