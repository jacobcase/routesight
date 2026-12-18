package admin

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestStartRejectsEmptyPath(t *testing.T) {
	if _, err := Start("", "v1.0.0", "deadbeef", func() StatusSnapshot { return StatusSnapshot{} }); err == nil {
		t.Fatal("expected error for empty socket path")
	}
}

func TestDirectRPCHandlers(t *testing.T) {
	snap := StatusSnapshot{
		AgentID:                 "edge-a",
		SenderAgentID:           42,
		KeyEpoch:                7,
		BundleVersionToken:      "tok-123",
		ConfigGeneration:        11,
		InventoryGen:            5,
		PSKGeneration:           3,
		ActiveProbes:            4,
		ActiveListeners:         2,
		CPConnected:             true,
		UsingCachedBundle:       false,
		LastCPError:             "",
		TotalProbesSent:         999,
		TotalTriggersFired:      6,
		PSKKeysInWindowSender:   2,
		PSKKeysInWindowReceiver: 2,
		Listeners: []*v1.AgentListenerStatus{
			{Name: "udp-main", Protocol: "udp_twoway", Bind: "127.0.0.1:9000", Bound: true},
		},
		DNSCache: []*v1.AgentDNSStatus{
			{Hostname: "target.example", ResolvedIps: []string{"192.0.2.9"}},
		},
		PSKWindows: []*v1.AgentPSKWindowStatus{
			{Generation: 3, KeyId: 1, ActiveSender: true, ActiveVerifier: true, ExpiresInSeconds: 3600},
		},
	}

	srv := &Server{
		statusFn: func() StatusSnapshot { return snap },
		version:  "v1.2.3",
		commit:   "abcdef1",
	}

	stResp, err := srv.GetStatus(context.Background(), &v1.AgentAdminGetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if stResp.GetAgentId() != "edge-a" ||
		stResp.GetSenderAgentId() != 42 ||
		stResp.GetKeyEpoch() != 7 ||
		stResp.GetBundleVersionToken() != "tok-123" ||
		stResp.GetConfigGeneration() != 11 ||
		stResp.GetInventoryGeneration() != 5 ||
		stResp.GetPskGeneration() != 3 ||
		stResp.GetActiveProbes() != 4 ||
		stResp.GetActiveListeners() != 2 ||
		!stResp.GetCpConnected() ||
		stResp.GetTotalProbesSent() != 999 ||
		stResp.GetTotalTriggersFired() != 6 {
		t.Fatalf("GetStatus mismatch: %+v", stResp)
	}
	if len(stResp.GetListeners()) != 1 || len(stResp.GetDnsCache()) != 1 || len(stResp.GetPskWindows()) != 1 {
		t.Fatalf("GetStatus diagnostic slices mismatch: listeners=%d dns=%d psk=%d",
			len(stResp.GetListeners()), len(stResp.GetDnsCache()), len(stResp.GetPskWindows()))
	}

	verResp, err := srv.GetVersion(context.Background(), &v1.AgentAdminGetVersionRequest{})
	if err != nil {
		t.Fatalf("GetVersion: %v", err)
	}
	bv := verResp.GetVersion()
	if bv.GetVersion() != "v1.2.3" || bv.GetGitCommit() != "abcdef1" || bv.GetGoVersion() != runtime.Version() || bv.GetApiSchemaVersion() != 1 {
		t.Fatalf("GetVersion mismatch: %+v", bv)
	}
}

func TestUnixSocketServeAndStop(t *testing.T) {
	// Use a short directory under /tmp because macOS limits sun_path to 104 bytes.
	dir, err := os.MkdirTemp("", "rs-admin-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sockPath := filepath.Join(dir, "admin.sock")

	srv, err := Start(sockPath, "v1.0.0-test", "cafebabe", func() StatusSnapshot {
		return StatusSnapshot{
			AgentID:          "sock-agent",
			ConfigGeneration: 9,
			CPConnected:      true,
		}
	})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("unix socket bind blocked by sandbox: %v", err)
		}
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", mode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(
		"passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := v1.NewAgentAdminClient(conn)
	resp, err := client.GetStatus(ctx, &v1.AgentAdminGetStatusRequest{})
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("unix socket dial blocked by sandbox: %v", err)
		}
		t.Fatalf("GetStatus over unix socket: %v", err)
	}
	if resp.GetAgentId() != "sock-agent" || resp.GetConfigGeneration() != 9 || !resp.GetCpConnected() {
		t.Fatalf("unexpected status over unix socket: %+v", resp)
	}

	ver, err := client.GetVersion(ctx, &v1.AgentAdminGetVersionRequest{})
	if err != nil {
		t.Fatalf("GetVersion over unix socket: %v", err)
	}
	if ver.GetVersion().GetVersion() != "v1.0.0-test" {
		t.Fatalf("unexpected version: %+v", ver.GetVersion())
	}

	srv.Stop()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket file to be removed on Stop, stat err=%v", err)
	}
}
