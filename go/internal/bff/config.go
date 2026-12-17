// Package bff implements the RouteSight Web UI Backend-for-Frontend HTTP server.
// It bridges browser HTTPS/JSON/SSE clients to the RouteSight Control Plane's
// mTLS/Unix gRPC APIs, optional HostAdmin, and optional VictoriaMetrics/VictoriaLogs.
package bff

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
)

// AuthMode configures how browser requests authenticate to the BFF.
type AuthMode string

const (
	AuthLoopback    AuthMode = "loopback"     // Dev-only: strictly 127.0.0.1 / ::1
	AuthToken       AuthMode = "token"        // Admin/viewer login token -> encrypted HttpOnly session cookie
	AuthForwardAuth AuthMode = "forward_auth" // Trusted reverse proxy headers or JWKS-signed proxy JWT
	AuthOIDC        AuthMode = "oidc"         // Standard OIDC Authorization Code + PKCE S256
)

// Config configures the BFF HTTP(S) server and upstream connections.
type Config struct {
	ListenAddr            string
	AllowInsecureLoopback bool
	ReadOnly              bool
	DemoMode              bool

	// Optional native TLS 1.3 serving (hot-reloading cert every 30s)
	TLSCertPath string
	TLSKeyPath  string

	// Auth settings
	AuthMode        AuthMode
	AdminToken      string
	ViewerToken     string
	CookieSecretHex string

	// ForwardAuth settings (proxy CIDR trust + optional JWKS JWT signature verification)
	TrustedProxyCIDRs      []string
	UserHeader             string
	GroupsHeader           string
	ForwardAuthJWTHeader   string // e.g. Cf-Access-Jwt-Assertion, X-Pomerium-Jwt-Assertion
	ForwardAuthJWKSURL     string
	ForwardAuthJWTIssuer   string
	ForwardAuthJWTAudience string
	ForwardAuthGroupsClaim string // default: "groups"
	ForwardAuthUserClaim   string // default: "email"
	ForwardAuthCABundle    string // optional CA bundle PEM for private JWKS endpoint

	// OIDC settings (Authorization Code + PKCE S256)
	OIDC OIDCConfig

	// Role mapping (applies to oidc and forward_auth; default-deny when lists are configured)
	AdminGroup                string // legacy single-group alias merged into AdminGroups
	AdminGroups               []string
	ViewerGroups              []string
	AdminEmails               []string
	ViewerEmails              []string
	AllowAuthenticatedViewers bool // explicit opt-in to grant viewer role when no viewer allowlist is set

	// Structured JSONL BFF audit output (defaults to stderr if AuditLogPath is empty)
	AuditLogPath string
	AuditWriter  io.Writer

	// Optional custom HTTP client for OIDC/JWKS (used in unit tests)
	AuthHTTPClient *http.Client

	// Upstream CP connection (reuses CLI dial options)
	Dial client.DialOptions

	// Optional observability backends (read-only queries)
	VMEndpoint      string
	VLEndpoint      string
	ObservabilityCA string

	// Static SPA filesystem (embedded ui/dist or nil for API-only / Vite dev proxy)
	StaticFS fs.FS
}

func (c *Config) normalize() error {
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8080"
	}
	if c.AuthMode == "" {
		c.AuthMode = AuthLoopback
	}
	if c.UserHeader == "" {
		c.UserHeader = "X-Forwarded-User"
	}
	if c.GroupsHeader == "" {
		c.GroupsHeader = "X-Forwarded-Groups"
	}
	if c.ForwardAuthGroupsClaim == "" {
		c.ForwardAuthGroupsClaim = "groups"
	}
	if c.ForwardAuthUserClaim == "" {
		c.ForwardAuthUserClaim = "email"
	}
	if c.AdminGroup != "" {
		found := false
		for _, g := range c.AdminGroups {
			if g == c.AdminGroup {
				found = true
				break
			}
		}
		if !found {
			c.AdminGroups = append(c.AdminGroups, c.AdminGroup)
		}
	}
	if (c.TLSCertPath == "") != (c.TLSKeyPath == "") {
		return errors.New("both --tls-cert and --tls-key must be set together")
	}

	host, _, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", c.ListenAddr, err)
	}
	isLoopback := isLoopbackHost(host)

	switch c.AuthMode {
	case AuthLoopback:
		if !isLoopback {
			return fmt.Errorf("auth mode %q requires a loopback listen address (127.0.0.1 or ::1); got %q", c.AuthMode, c.ListenAddr)
		}
		if !c.AllowInsecureLoopback && !c.DemoMode {
			return errors.New("loopback auth mode requires --allow-insecure-loopback (or --demo)")
		}
	case AuthToken:
		if c.AdminToken == "" && c.ViewerToken == "" {
			return errors.New("token auth mode requires --admin-token and/or --viewer-token")
		}
	case AuthForwardAuth:
		if len(c.TrustedProxyCIDRs) == 0 {
			return errors.New("forward_auth mode requires at least one --trusted-proxy-cidr")
		}
		for _, cidr := range c.TrustedProxyCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("invalid trusted_proxy_cidr %q: %w", cidr, err)
			}
		}
		if c.ForwardAuthJWKSURL != "" && c.ForwardAuthJWTHeader == "" {
			return errors.New("forward_auth with --forward-auth-jwks-url requires --forward-auth-jwt-header")
		}
		if len(c.AdminGroups) == 0 && len(c.ViewerGroups) == 0 && len(c.AdminEmails) == 0 && len(c.ViewerEmails) == 0 {
			c.AdminGroups = []string{"routesight-admins"}
		}
	case AuthOIDC:
		if strings.TrimSpace(c.OIDC.IssuerURL) == "" || strings.TrimSpace(c.OIDC.ClientID) == "" || strings.TrimSpace(c.OIDC.RedirectURL) == "" {
			return errors.New("oidc auth mode requires --oidc-issuer-url, --oidc-client-id, and --oidc-redirect-url")
		}
		if len(c.AdminGroups) == 0 && len(c.ViewerGroups) == 0 && len(c.AdminEmails) == 0 && len(c.ViewerEmails) == 0 && !c.AllowAuthenticatedViewers {
			return errors.New("oidc auth mode requires at least one role mapping (--admin-groups, --viewer-groups, --admin-emails, --viewer-emails) or explicit --allow-authenticated-viewers")
		}
	default:
		return fmt.Errorf("unsupported auth mode %q", c.AuthMode)
	}

	if c.CookieSecretHex == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return fmt.Errorf("generate cookie secret: %w", err)
		}
		c.CookieSecretHex = hex.EncodeToString(buf)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// ListenAndServe starts the HTTP (or native TLS 1.3 HTTPS) server and blocks until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	var tlsCfg *tls.Config
	if s.cfg.TLSCertPath != "" {
		rc, err := tlsutil.NewReloadingCert(s.cfg.TLSCertPath, s.cfg.TLSKeyPath, "", nil, nil)
		if err != nil {
			return fmt.Errorf("load BFF server TLS cert: %w", err)
		}
		rc.StartPoll(ctx)
		tlsCfg, err = tlsutil.InboundHTTPS(rc)
		if err != nil {
			return err
		}
	}

	httpSrv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // SSE stream requires no global write timeout
		IdleTimeout:       120 * time.Second,
	}
	go s.runPoller(ctx)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if tlsCfg != nil {
			err = httpSrv.ListenAndServeTLS("", "")
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
