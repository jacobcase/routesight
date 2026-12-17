package auth

import (
	"context"
	"crypto/x509"
	"fmt"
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
	Role       Role
	Identity   string
	SAN        string
	AuthType   string // "tls" | "local_uid"
	CertSerial string
	PeerUID    uint32
	Listener   string
}

type principalCtxKey struct{}

// PrincipalFromContext retrieves the verified Principal injected by the interceptor.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// WithPrincipal attaches a Principal to ctx (primarily for unit tests).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PolicyProvider supplies the live HostPolicy, compiled Matcher, and live
// revocation/anchor check callback on every single RPC (no stale connection caching).
type PolicyProvider interface {
	HostPolicy() *config.HostPolicy
	Matcher() *Matcher
	VerifyChainLive(chain []*x509.Certificate, now time.Time) error
}

// DefaultWriterCertMaxLifetime is the mandatory default 24h lifetime cap for
// writer roles (admin, inventory, host_admin) when HostPolicy omits it.
const DefaultWriterCertMaxLifetime = 24 * time.Hour

// DecisionHook is invoked for every authorization outcome (used by CP audit).
type DecisionHook func(ctx context.Context, method string, p Principal, allowed bool, reason string)

// InterceptorConfig configures one gRPC listener's authorization interceptor.
type InterceptorConfig struct {
	ListenerName    string
	AuthMode        string   // "mtls" | "local_uid"
	AllowedServices []string // e.g. ["routesight.v1.ControlPlane", "routesight.v1.PSKService"]
	Policy          PolicyProvider
	OnDecision      DecisionHook
	Now             func() time.Time
}

// Interceptor enforces per-listener service allowlists, live mTLS / Unix UID
// authentication, writer_cert_max_lifetime, and RBAC on every unary and stream RPC.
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
		if i.cfg.OnDecision != nil {
			i.cfg.OnDecision(stream.Context(), method, Principal{Listener: i.cfg.ListenerName}, false, "UNKNOWN_METHOD")
		}
		return NewStatusError(codes.PermissionDenied, "PERMISSION_DENIED", "unknown or unauthorized RPC method", nil)
	}
}

func (i *Interceptor) authorize(ctx context.Context, fullMethod string) (Principal, error) {
	base := Principal{Listener: i.cfg.ListenerName}
	canonicalMethod := fullMethod
	action, knownMethod := RPCActionMap[fullMethod]
	if !knownMethod {
		canonicalMethod = "<unknown>"
	}
	deny := func(code codes.Code, reason, msg string, p Principal) (Principal, error) {
		if i.cfg.OnDecision != nil {
			i.cfg.OnDecision(ctx, canonicalMethod, p, false, reason)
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
			Identity: fmt.Sprintf("uid:%d", uInfo.Creds.UID),
			Listener: i.cfg.ListenerName,
		}
		euid := uint32(os.Geteuid())
		allowedUID := uInfo.Creds.UID == 0 || uInfo.Creds.UID == euid
		if i.cfg.Policy != nil {
			if hp := i.cfg.Policy.HostPolicy(); hp != nil && len(hp.HostAdminUIDs) > 0 {
				allowedUID = slices.Contains(hp.HostAdminUIDs, uInfo.Creds.UID)
			}
		}
		if !allowedUID {
			return deny(codes.PermissionDenied, "UID_NOT_AUTHORIZED",
				fmt.Sprintf("local uid %d is not authorized on listener %s", uInfo.Creds.UID, i.cfg.ListenerName), principal)
		}
		principal.Role = RoleHostAdmin

	case "mtls":
		tlsInfo, ok := pr.AuthInfo.(credentials.TLSInfo)
		if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
			return deny(codes.Unauthenticated, "MTLS_REQUIRED", "verified mTLS client certificate chain required", base)
		}
		leaf := tlsInfo.State.VerifiedChains[0][0]
		now := i.cfg.Now()
		certBase := Principal{
			AuthType:   "tls",
			CertSerial: leaf.SerialNumber.Text(16),
			Listener:   i.cfg.ListenerName,
		}

		// Live per-request expiry, CRL, and trust-anchor validation across all verified chains.
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return deny(codes.Unauthenticated, "CERT_EXPIRED", "client certificate is outside its validity window", certBase)
		}
		if i.cfg.Policy == nil {
			return deny(codes.PermissionDenied, "NO_POLICY", "host policy provider unavailable", certBase)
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
			return deny(codes.Unauthenticated, "CERT_REVOKED_OR_UNTRUSTED", verifyErr.Error(), certBase)
		}

		matcher := i.cfg.Policy.Matcher()
		if matcher == nil {
			return deny(codes.PermissionDenied, "NO_POLICY", "host policy matcher unavailable", certBase)
		}
		role, identity, san, err := matcher.ResolveCert(leaf)
		if err != nil {
			return deny(codes.PermissionDenied, "PRINCIPAL_DENIED", err.Error(), certBase)
		}

		principal = Principal{
			Role:       role,
			Identity:   identity,
			SAN:        san,
			AuthType:   "tls",
			CertSerial: leaf.SerialNumber.Text(16),
			Listener:   i.cfg.ListenerName,
		}

		// Enforce writer_cert_max_lifetime (default 24h) on ALL RPCs for writer roles.
		if role == RoleAdmin || role == RoleInventory || role == RoleHostAdmin {
			maxLife := DefaultWriterCertMaxLifetime
			if hp := i.cfg.Policy.HostPolicy(); hp != nil && hp.WriterCertMaxLifetime.Duration > 0 {
				maxLife = hp.WriterCertMaxLifetime.Duration
			}
			lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
			if lifetime > maxLife {
				return deny(codes.Unauthenticated, "WRITER_CERT_LIFETIME_EXCEEDED",
					fmt.Sprintf("certificate lifetime %s exceeds writer_cert_max_lifetime %s", lifetime, maxLife), principal)
			}
		}

	default:
		return deny(codes.Internal, "INVALID_AUTH_MODE", "unsupported listener auth_mode", base)
	}

	// 3. Check closed RPC action map.
	if !knownMethod {
		return deny(codes.PermissionDenied, "UNKNOWN_METHOD", "unrecognized RPC method", principal)
	}

	// 4. Enforce per-listener allowed_services.
	svc := ServiceNameFromMethod(fullMethod)
	if !slices.Contains(i.cfg.AllowedServices, svc) {
		return deny(codes.PermissionDenied, "SERVICE_NOT_ALLOWED_ON_LISTENER",
			fmt.Sprintf("service %s is not enabled on listener %s", svc, i.cfg.ListenerName), principal)
	}

	// 5. Enforce RBAC role -> action.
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
