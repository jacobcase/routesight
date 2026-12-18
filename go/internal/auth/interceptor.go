package auth

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/jacobcase/routesight/go/internal/config"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// Principal describes the authenticated caller stored in request context.
type Principal struct {
	Role            Role
	Identity        string
	SAN             string
	AuthType        string // "tls" | "local_uid" | "local_file" | "daemon"
	CertSerial      string
	CertFingerprint string
	CertNotAfter    time.Time
	PeerUID         uint32
	PeerPID         int32
	SourceIP        string
	ViaNode         string
	Listener        string
}

type principalCtxKey struct{}

// PrincipalFromContext retrieves the verified Principal injected by the interceptor.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// WithPrincipal attaches a Principal to ctx (primarily for unit tests and Cluster.Forward).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PolicyProvider supplies the live HostPolicy, compiled Matcher, and live
// revocation/anchor/quarantine check callbacks on every single RPC.
type PolicyProvider interface {
	HostPolicy() *config.HostPolicy
	Matcher() *Matcher
	VerifyChainLive(chain []*x509.Certificate, now time.Time) error
	CheckPeerCertsRevoked(certs []*x509.Certificate) error
	IsAgentQuarantined(agentName string) bool
}

// DefaultWriterCertMaxLifetime is the mandatory default 24h lifetime cap for
// writer roles (admin, inventory, host_admin) when HostPolicy omits it.
const DefaultWriterCertMaxLifetime = 24 * time.Hour

// DecisionHook is invoked for every authorization outcome (used by CP audit).
type DecisionHook func(ctx context.Context, method string, p Principal, allowed bool, reason string)

// InterceptorConfig configures one gRPC listener's authorization interceptor.
type InterceptorConfig struct {
	ListenerName        string
	AuthMode            string   // "mtls" | "local_uid"
	AllowedServices     []string // e.g. ["routesight.v1.ControlPlane", "routesight.v1.PSKService"]
	Policy              PolicyProvider
	HostAdminMatcher    *Matcher // non-nil only on an opt-in remote HostAdmin TCP listener
	IsAgentRegistered   func(agentID string) bool
	CheckAgentAllowlist func(ctx context.Context, agentID string, remoteIP netip.Addr) (allowed bool, unresolved []string)
	OnDecision          DecisionHook
	Now                 func() time.Time
}

// Interceptor enforces per-listener service allowlists, live mTLS / Unix UID
// authentication, writer_cert_max_lifetime, agent_allowlist, and RBAC on every
// unary and stream RPC.
type Interceptor struct {
	cfg InterceptorConfig
}

// NewInterceptor constructs an Interceptor for one gRPC server listener.
func NewInterceptor(cfg InterceptorConfig) *Interceptor {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Interceptor{cfg: cfg}
}

// Unary returns the grpc.UnaryServerInterceptor.
func (i *Interceptor) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		p, err := i.authorize(ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(WithPrincipal(ctx, p), req)
	}
}

// Stream returns the grpc.StreamServerInterceptor.
func (i *Interceptor) Stream() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		p, err := i.authorize(ss.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &wrappedStream{ServerStream: ss, ctx: WithPrincipal(ss.Context(), p)})
	}
}

// UnknownServiceHandler denies any unregistered service/method with PermissionDenied.
func (i *Interceptor) UnknownServiceHandler() grpc.StreamHandler {
	return func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		action, known := RPCActionMap[method]
		reason := "unknown_rpc"
		if known && action.IsHostAdminOnly() {
			reason = "local_only"
		}
		if i.cfg.OnDecision != nil {
			i.cfg.OnDecision(stream.Context(), method, Principal{Listener: i.cfg.ListenerName}, false, reason)
		}
		return NewStatusError(codes.PermissionDenied, reason, "unknown or unauthorized RPC method", nil)
	}
}

func extractTLSInfo(authInfo credentials.AuthInfo) (credentials.TLSInfo, func() error, bool) {
	if c, ok := authInfo.(ClosableTLSAuthInfo); ok {
		return c.TLSInfo, c.Close, true
	}
	if t, ok := authInfo.(credentials.TLSInfo); ok {
		return t, nil, true
	}
	return credentials.TLSInfo{}, nil, false
}

func extractRemoteIP(pr *peer.Peer) (netip.Addr, string) {
	if pr == nil || pr.Addr == nil {
		return netip.Addr{}, ""
	}
	host, _, err := net.SplitHostPort(pr.Addr.String())
	if err != nil {
		host = pr.Addr.String()
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		return addr, addr.String()
	}
	return netip.Addr{}, host
}

func (i *Interceptor) authorize(ctx context.Context, fullMethod string) (Principal, error) {
	base := Principal{Listener: i.cfg.ListenerName}
	canonicalMethod := fullMethod
	action, knownMethod := RPCActionMap[fullMethod]
	if !knownMethod {
		canonicalMethod = "<unknown>"
	}

	var closeConn func() error
	deny := func(code codes.Code, reason, msg string, p Principal) (Principal, error) {
		if i.cfg.OnDecision != nil {
			i.cfg.OnDecision(ctx, canonicalMethod, p, false, reason)
		}
		if code == codes.Unauthenticated && closeConn != nil {
			_ = closeConn()
		}
		return Principal{}, NewStatusError(code, reason, msg, map[string]string{"method": canonicalMethod})
	}

	// 1. Fail closed if listener has no allowed_services configured.
	if len(i.cfg.AllowedServices) == 0 {
		return deny(codes.PermissionDenied, "SERVICE_NOT_ALLOWED_ON_LISTENER",
			fmt.Sprintf("listener %s has no allowed_services configured", i.cfg.ListenerName), base)
	}

	// 2. Authenticate peer BEFORE action/service authorization so audit logs capture caller identity.
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil || pr.AuthInfo == nil {
		return deny(codes.Unauthenticated, "UNAUTHENTICATED", "missing peer authentication info", base)
	}
	remoteAddr, remoteIPStr := extractRemoteIP(pr)
	base.SourceIP = remoteIPStr

	var principal Principal
	switch i.cfg.AuthMode {
	case "local_uid":
		uInfo, ok := pr.AuthInfo.(UnixPeerAuthInfo)
		if !ok {
			return deny(codes.Unauthenticated, "INVALID_TRANSPORT", "expected local_uid credentials", base)
		}
		principal = Principal{
			AuthType: "local_uid",
			PeerUID:  uInfo.Creds.UID,
			PeerPID:  uInfo.Creds.PID,
			Identity: fmt.Sprintf("uid:%d", uInfo.Creds.UID),
			Listener: i.cfg.ListenerName,
		}
		// Fixed in code: only root (0) or the daemon's own effective UID (security-spec.md §447).
		euid := uint32(os.Geteuid())
		if uInfo.Creds.UID != 0 && uInfo.Creds.UID != euid {
			return deny(codes.PermissionDenied, "uid_not_admitted",
				fmt.Sprintf("local uid %d is not authorized on listener %s", uInfo.Creds.UID, i.cfg.ListenerName), principal)
		}
		principal.Role = RoleHostAdmin

	case "mtls":
		tlsInfo, closer, ok := extractTLSInfo(pr.AuthInfo)
		closeConn = closer
		if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
			return deny(codes.Unauthenticated, "MTLS_REQUIRED", "verified mTLS client certificate chain required", base)
		}
		leaf := tlsInfo.State.VerifiedChains[0][0]
		now := i.cfg.Now()
		fpSum := sha256.Sum256(leaf.Raw)
		fpHex := "sha256:" + hex.EncodeToString(fpSum[:])
		certBase := Principal{
			AuthType:        "tls",
			CertSerial:      leaf.SerialNumber.Text(16),
			CertFingerprint: fpHex,
			CertNotAfter:    leaf.NotAfter,
			SourceIP:        remoteIPStr,
			Listener:        i.cfg.ListenerName,
		}

		// Live per-request expiry, CRL, deny-list, and trust-anchor validation.
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return deny(codes.Unauthenticated, "expired", "client certificate is outside its validity window", certBase)
		}
		if i.cfg.Policy == nil {
			return deny(codes.PermissionDenied, "NO_POLICY", "host policy provider unavailable", certBase)
		}
		// Check ALL PeerCertificates (even unverified intermediates) against deny-list/revocations.
		if len(tlsInfo.State.PeerCertificates) > 0 {
			if err := i.cfg.Policy.CheckPeerCertsRevoked(tlsInfo.State.PeerCertificates); err != nil {
				return deny(codes.Unauthenticated, "revoked", err.Error(), certBase)
			}
		}
		var verifyErr error
		chainOK := false
		for _, ch := range tlsInfo.State.VerifiedChains {
			if len(ch) == 0 {
				continue
			}
			if err := i.cfg.Policy.VerifyChainLive(ch, now); err == nil {
				chainOK = true
				break
			} else {
				verifyErr = err
			}
		}
		if !chainOK {
			if verifyErr == nil {
				verifyErr = fmt.Errorf("no valid verified chain")
			}
			return deny(codes.Unauthenticated, "revoked", verifyErr.Error(), certBase)
		}

		var matcher *Matcher
		if i.cfg.HostAdminMatcher != nil {
			matcher = i.cfg.HostAdminMatcher
		} else {
			matcher = i.cfg.Policy.Matcher()
		}
		if matcher == nil {
			return deny(codes.PermissionDenied, "NO_POLICY", "host policy matcher unavailable", certBase)
		}
		role, identity, san, err := matcher.ResolveCert(leaf)
		if err != nil {
			reason := "no_principal"
			if errors.Is(err, ErrAmbiguousPrincipal) {
				reason = "ambiguous_principal"
			}
			return deny(codes.Unauthenticated, reason, err.Error(), certBase)
		}

		principal = Principal{
			Role:            role,
			Identity:        identity,
			SAN:             san,
			AuthType:        "tls",
			CertSerial:      leaf.SerialNumber.Text(16),
			CertFingerprint: fpHex,
			CertNotAfter:    leaf.NotAfter,
			SourceIP:        remoteIPStr,
			Listener:        i.cfg.ListenerName,
		}

		// Enforce writer_cert_max_lifetime (default 24h) on ALL RPCs for writer roles.
		if role == RoleAdmin || role == RoleInventory || role == RoleHostAdmin {
			maxLife := DefaultWriterCertMaxLifetime
			if hp := i.cfg.Policy.HostPolicy(); hp != nil && hp.WriterCertMaxLifetime.Duration > 0 {
				maxLife = hp.WriterCertMaxLifetime.Duration
			}
			lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
			if lifetime > maxLife {
				return deny(codes.Unauthenticated, "lifetime_exceeded",
					fmt.Sprintf("certificate lifetime %s exceeds writer_cert_max_lifetime %s", lifetime, maxLife), principal)
			}
		}

		// Agent quarantine, registry membership, and per-agent source IP allowlist checks.
		if role == RoleAgent {
			if i.cfg.Policy.IsAgentQuarantined(identity) {
				return deny(codes.Unauthenticated, "revoked", fmt.Sprintf("agent %q is quarantined in host policy", identity), principal)
			}
			if i.cfg.IsAgentRegistered != nil && !i.cfg.IsAgentRegistered(identity) {
				return deny(codes.PermissionDenied, "unregistered", fmt.Sprintf("agent %q is not in agent registry", identity), principal)
			}
			if i.cfg.CheckAgentAllowlist != nil && remoteAddr.IsValid() {
				if allowed, _ := i.cfg.CheckAgentAllowlist(ctx, identity, remoteAddr); !allowed {
					return deny(codes.PermissionDenied, "not_in_agent_allowlist",
						fmt.Sprintf("agent %q source IP %s not permitted by agent_allowlist", identity, remoteAddr), principal)
				}
			}
		}

	default:
		return deny(codes.Internal, "INVALID_AUTH_MODE", "unsupported listener auth_mode", base)
	}

	// 3. Check closed RPC action map.
	if !knownMethod {
		return deny(codes.PermissionDenied, "unknown_rpc", "unrecognized RPC method", principal)
	}

	// 4. Enforce per-listener allowed_services.
	svc := ServiceNameFromMethod(fullMethod)
	if !slices.Contains(i.cfg.AllowedServices, svc) {
		reason := "SERVICE_NOT_ALLOWED_ON_LISTENER"
		if action.IsHostAdminOnly() {
			reason = "local_only"
		}
		return deny(codes.PermissionDenied, reason,
			fmt.Sprintf("service %s is not enabled on listener %s", svc, i.cfg.ListenerName), principal)
	}

	// 5. Enforce host-admin-only restriction before general RBAC.
	if action.IsHostAdminOnly() && principal.Role != RoleHostAdmin {
		return deny(codes.PermissionDenied, "local_only",
			fmt.Sprintf("action %s requires host_admin or local_uid", action), principal)
	}

	// 6. Enforce RBAC role -> action.
	if !RoleAllows(principal.Role, action) {
		return deny(codes.PermissionDenied, "ACTION_FORBIDDEN",
			fmt.Sprintf("role %s is not permitted to perform %s", principal.Role, action), principal)
	}

	if i.cfg.OnDecision != nil {
		i.cfg.OnDecision(ctx, fullMethod, principal, true, "ALLOW")
	}
	return principal, nil
}

type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context { return w.ctx }
