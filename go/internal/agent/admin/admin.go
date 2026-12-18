// Package admin serves the agent's read-only AgentAdmin gRPC service over a
// local Unix domain socket (docs/design.md §Agent admin socket).
package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/grpc"
)

// StatusSnapshot is supplied by the agent runtime to serve AgentAdmin.GetStatus.
type StatusSnapshot struct {
	AgentID                 string
	SenderAgentID           uint32
	KeyEpoch                uint32
	BundleVersionToken      string
	ConfigGeneration        uint64
	InventoryGen            uint64
	PSKGeneration           uint64
	ActiveProbes            uint32
	ActiveListeners         uint32
	CPConnected             bool
	UsingCachedBundle       bool
	LastCPError             string
	TotalProbesSent         uint64
	TotalTriggersFired      uint64
	PSKKeysInWindowSender   uint32
	PSKKeysInWindowReceiver uint32
	Listeners               []*v1.AgentListenerStatus
	DNSCache                []*v1.AgentDNSStatus
	PSKWindows              []*v1.AgentPSKWindowStatus
}

// Server serves AgentAdmin over a mode-0600 local Unix socket.
type Server struct {
	v1.UnimplementedAgentAdminServer

	sockPath string
	statusFn func() StatusSnapshot
	version  string
	commit   string

	ln      net.Listener
	grpcSrv *grpc.Server
}

// Start binds sockPath and begins serving read-only AgentAdmin RPCs.
func Start(sockPath, version, commit string, statusFn func() StatusSnapshot) (*Server, error) {
	if sockPath == "" {
		return nil, errors.New("agent admin socket path is required")
	}
	_ = os.Remove(sockPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen agent admin unix %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)

	ic := auth.NewInterceptor(auth.InterceptorConfig{
		ListenerName:    "agent-admin-unix",
		AuthMode:        "local_uid",
		AllowedServices: []string{"routesight.v1.AgentAdmin"},
	})
	grpcSrv := grpc.NewServer(
		grpc.Creds(auth.NewUnixPeerCreds()),
		grpc.UnaryInterceptor(ic.Unary()),
		grpc.StreamInterceptor(ic.Stream()),
		grpc.UnknownServiceHandler(ic.UnknownServiceHandler()),
	)
	s := &Server{
		sockPath: sockPath,
		statusFn: statusFn,
		version:  version,
		commit:   commit,
		ln:       ln,
		grpcSrv:  grpcSrv,
	}
	v1.RegisterAgentAdminServer(grpcSrv, s)
	go func() { _ = grpcSrv.Serve(ln) }()
	return s, nil
}

// Stop gracefully shuts down the AgentAdmin server (bounded to 2 s) and removes the socket file.
func (s *Server) Stop() {
	if s.grpcSrv != nil {
		done := make(chan struct{})
		go func() {
			s.grpcSrv.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			s.grpcSrv.Stop()
		}
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	_ = os.Remove(s.sockPath)
}

func (s *Server) GetStatus(_ context.Context, _ *v1.AgentAdminGetStatusRequest) (*v1.AgentAdminGetStatusResponse, error) {
	st := s.statusFn()
	return &v1.AgentAdminGetStatusResponse{
		AgentId:             st.AgentID,
		SenderAgentId:       st.SenderAgentID,
		KeyEpoch:            st.KeyEpoch,
		BundleVersionToken:  st.BundleVersionToken,
		ConfigGeneration:    st.ConfigGeneration,
		InventoryGeneration: st.InventoryGen,
		PskGeneration:       st.PSKGeneration,
		ActiveProbes:        st.ActiveProbes,
		ActiveListeners:     st.ActiveListeners,
		CpConnected:         st.CPConnected,
		UsingCachedBundle:   st.UsingCachedBundle,
		LastCpError:         st.LastCPError,
		TotalProbesSent:     st.TotalProbesSent,
		TotalTriggersFired:  st.TotalTriggersFired,
		Listeners:           st.Listeners,
		DnsCache:            st.DNSCache,
		PskWindows:          st.PSKWindows,
	}, nil
}

func (s *Server) GetVersion(_ context.Context, _ *v1.AgentAdminGetVersionRequest) (*v1.AgentAdminGetVersionResponse, error) {
	return &v1.AgentAdminGetVersionResponse{
		Version: &v1.BuildVersion{
			Version:          s.version,
			GitCommit:        s.commit,
			GoVersion:        runtime.Version(),
			ApiSchemaVersion: 1,
			FeatureLevel:     1,
		},
	}, nil
}
