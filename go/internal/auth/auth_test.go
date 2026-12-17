package auth_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/platform"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type staticPolicy struct {
	hp      *config.HostPolicy
	matcher *auth.Matcher
	revErr  error
}

func (s *staticPolicy) HostPolicy() *config.HostPolicy { return s.hp }
func (s *staticPolicy) Matcher() *auth.Matcher         { return s.matcher }
func (s *staticPolicy) VerifyChainLive([]*x509.Certificate, time.Time) error {
	return s.revErr
}

func TestMatcherOverlapAndNormalization(t *testing.T) {
	// Overlapping wildcard across roles must be rejected.
	badHP := &config.HostPolicy{
		Principals: config.PrincipalBindings{
			Operators: []string{"dns:*.corp.example"},
			Admins:    []string{"dns:alice.corp.example"},
		},
	}
	if _, err := auth.NewMatcher(badHP); err == nil {
		t.Fatal("expected overlapping principal templates across roles to fail")
	}

	hp := &config.HostPolicy{
		AgentAllowlist: []string{"edge-1"},
		Principals: config.PrincipalBindings{
			Admins:    []string{"email:admin@CORP.EXAMPLE"},
			Operators: []string{"uri:spiffe://Corp.Example/ns/ops/*"},
			Agents:    []string{"dns:*.agents.example."},
		},
	}
	m, err := auth.NewMatcher(hp)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	u, _ := url.Parse("SPIFFE://CORP.EXAMPLE/ns/ops/alice")
	role, id, _, err := m.ResolveCert(&x509.Certificate{URIs: []*url.URL{u}})
	if err != nil || role != auth.RoleOperator || id != "alice" {
		t.Fatalf("got (%s, %s, %v), want (operator, alice, nil)", role, id, err)
	}

	// Agent in allowlist passes; agent outside allowlist fails.
	role, id, _, err = m.ResolveCert(&x509.Certificate{DNSNames: []string{"edge-1.agents.example"}})
	if err != nil || role != auth.RoleAgent || id != "edge-1" {
		t.Fatalf("allowed agent failed: (%s, %s, %v)", role, id, err)
	}
	if _, _, _, err := m.ResolveCert(&x509.Certificate{DNSNames: []string{"edge-2.agents.example"}}); err == nil {
		t.Fatal("expected agent outside allowlist to be denied")
	}
}

func TestInterceptorEnforcesListenerServiceLifetimeAndRevocation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	hp := &config.HostPolicy{
		WriterCertMaxLifetime: config.Duration{Duration: 24 * time.Hour},
		Principals: config.PrincipalBindings{
			Admins:    []string{"dns:admin.example"},
			Operators: []string{"dns:ops.example"},
		},
		HostAdminUIDs: []uint32{0, 1000},
	}
	m, err := auth.NewMatcher(hp)
	if err != nil {
		t.Fatal(err)
	}
	pol := &staticPolicy{hp: hp, matcher: m}

	ic := auth.NewInterceptor(auth.InterceptorConfig{
		ListenerName:    "public-tcp",
		AuthMode:        "mtls",
		AllowedServices: []string{"routesight.v1.ControlPlane"},
		Policy:          pol,
		Now:             func() time.Time { return now },
	})
	unary := ic.Unary()

	shortAdminCert := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		DNSNames:     []string{"admin.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(12 * time.Hour),
	}
	longAdminCert := &x509.Certificate{
		SerialNumber: big.NewInt(43),
		DNSNames:     []string{"admin.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
	}
	opsCert := &x509.Certificate{
		SerialNumber: big.NewInt(44),
		DNSNames:     []string{"ops.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(12 * time.Hour),
	}

	ctxWithCert := func(c *x509.Certificate) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{
			AuthInfo: credentials.TLSInfo{
				State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c}}},
			},
		})
	}

	noop := func(ctx context.Context, _ any) (any, error) {
		p, ok := auth.PrincipalFromContext(ctx)
		if !ok {
			t.Error("missing principal in context")
		}
		return p, nil
	}

	// 1. Short-lived admin cert allowed on ApplyMeshConfig; read-only operator denied write, allowed read.
	if _, err := unary(ctxWithCert(shortAdminCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/ApplyMeshConfig"}, noop); err != nil {
		t.Fatalf("short admin cert ApplyMeshConfig should pass: %v", err)
	}
	if _, err := unary(ctxWithCert(opsCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/ApplyMeshConfig"}, noop); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator write should fail PermissionDenied, got %v", err)
	}
	if _, err := unary(ctxWithCert(opsCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/GetMeshConfig"}, noop); err != nil {
		t.Fatalf("operator read should pass: %v", err)
	}

	// 2. Long-lived writer cert rejected Unauthenticated on BOTH writes and reads.
	if _, err := unary(ctxWithCert(longAdminCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/ApplyMeshConfig"}, noop); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("long writer cert write should fail Unauthenticated, got %v", err)
	}
	if _, err := unary(ctxWithCert(longAdminCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/GetMeshConfig"}, noop); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("long writer cert read should fail Unauthenticated, got %v", err)
	}

	// 3. Disallowed service on this listener rejected.
	if _, err := unary(ctxWithCert(shortAdminCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.PSKService/ListPSKs"}, noop); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("service not in allowed_services should fail PermissionDenied, got %v", err)
	}

	// 4. Live revocation immediately denies request.
	pol.revErr = errors.New("cert revoked by CRL")
	if _, err := unary(ctxWithCert(shortAdminCert), nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.ControlPlane/GetMeshConfig"}, noop); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked cert should fail Unauthenticated, got %v", err)
	}

	// 5. Local Unix socket UID auth works for HostAdmin.
	pol.revErr = nil
	unixIC := auth.NewInterceptor(auth.InterceptorConfig{
		ListenerName:    "host-admin",
		AuthMode:        "local_uid",
		AllowedServices: []string{"routesight.v1.HostAdmin"},
		Policy:          pol,
	})
	uCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: auth.UnixPeerAuthInfo{Creds: platform.PeerCreds{UID: 1000}},
	})
	if _, err := unixIC.Unary()(uCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.HostAdmin/GetHostPolicy"}, noop); err != nil {
		t.Fatalf("authorized local_uid should pass: %v", err)
	}
	badUCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: auth.UnixPeerAuthInfo{Creds: platform.PeerCreds{UID: 9999}},
	})
	if _, err := unixIC.Unary()(badUCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/routesight.v1.HostAdmin/GetHostPolicy"}, noop); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unauthorized local_uid should fail PermissionDenied, got %v", err)
	}
}
