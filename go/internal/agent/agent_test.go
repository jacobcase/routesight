package agent_test

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/config"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc"
)

type fakeFetchClient struct {
	bundle *v1.AgentBundle
	calls  atomic.Int32
}

func (f *fakeFetchClient) FetchConfig(ctx context.Context, req *v1.FetchConfigRequest, _ ...grpc.CallOption) (*v1.FetchConfigResponse, error) {
	f.calls.Add(1)
	if req.GetKnownVersionToken() == f.bundle.GetVersionToken() {
		// Block until context canceled (long-poll behavior).
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &v1.FetchConfigResponse{
		Unchanged:    false,
		VersionToken: f.bundle.GetVersionToken(),
		Bundle:       f.bundle,
	}, nil
}

func TestAgentPollReconcileAndCachedBundlePersistence(t *testing.T) {
	stateDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "rsag-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })

	b := &v1.AgentBundle{
		AgentId:             "edge-1",
		SenderAgentId:       7,
		KeyEpoch:            1,
		ConfigGeneration:    3,
		InventoryGeneration: 2,
		PskGeneration:       1,
		VersionToken:        "tok-abc123",
		EgressPolicy: &v1.EgressPolicySnapshot{
			Allow: []string{"@all"},
		},
	}

	fc := &fakeFetchClient{bundle: b}
	rt, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:          config.KindAgentCfg,
			SchemaVersion: 1,
			AgentID:       "edge-1",
			StateDir:      stateDir,
			RuntimeDir:    runDir,
		},
		FetchClient:        fc,
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("agent.Start: %v", err)
	}

	// Wait until bundle is reconciled.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := rt.StatusSnapshot()
		if st.BundleVersionToken == "tok-abc123" && st.CPConnected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := rt.StatusSnapshot()
	if st.BundleVersionToken != "tok-abc123" || st.SenderAgentID != 7 || !st.CPConnected {
		t.Fatalf("unexpected agent status: %+v", st)
	}
	if err := rt.Stop(); err != nil {
		t.Fatalf("agent.Stop: %v", err)
	}

	// Verify last_reconciled.bundle was persisted on disk with mode 0600.
	info, err := os.Stat(filepath.Join(stateDir, "last_reconciled.bundle"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 cached bundle, got mode=%v err=%v", info.Mode().Perm(), err)
	}

	// Second boot without CP connectivity must load cached bundle seamlessly!
	rt2, err := agent.New(agent.Options{
		Config: &config.AgentConfig{
			Kind:          config.KindAgentCfg,
			SchemaVersion: 1,
			AgentID:       "edge-1",
			StateDir:      stateDir,
			RuntimeDir:    runDir,
		},
		SkipPrivilegeCheck: true,
	})
	if err != nil {
		t.Fatalf("agent.New (cached): %v", err)
	}
	if err := rt2.Start(ctx); err != nil {
		t.Fatalf("agent.Start (cached): %v", err)
	}
	defer rt2.Stop()
	st2 := rt2.StatusSnapshot()
	if st2.BundleVersionToken != "tok-abc123" || !st2.UsingCachedBundle {
		t.Fatalf("expected cached bundle fallback on offline boot, got %+v", st2)
	}
}
