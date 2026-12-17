// Command routesight-ui runs the RouteSight Web UI Backend-for-Frontend (BFF)
// and serves the embedded React SPA over HTTP(S).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jacobcase/routesight/go/internal/bff"
	"github.com/jacobcase/routesight/go/internal/bff/static"
	"github.com/jacobcase/routesight/go/internal/cli/client"
)

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func main() {
	var (
		listenAddr            string
		allowInsecureLoopback bool
		readOnly              bool
		demoMode              bool
		demoStateDir          string
		tlsCertPath           string
		tlsKeyPath            string
		auditLogPath          string

		authMode                  string
		adminToken                string
		viewerToken               string
		cookieSecret              string
		trustedProxyCIDRs         string
		userHeader                string
		groupsHeader              string
		forwardAuthJWTHeader      string
		forwardAuthJWKSURL        string
		forwardAuthJWTIssuer      string
		forwardAuthJWTAudience    string
		forwardAuthGroupsClaim    string
		forwardAuthUserClaim      string
		forwardAuthCABundle       string
		oidcIssuerURL             string
		oidcClientID              string
		oidcClientSecret          string
		oidcRedirectURL           string
		oidcScopes                string
		oidcGroupsClaim           string
		oidcUsernameClaim         string
		oidcCABundle              string
		adminGroups               string
		viewerGroups              string
		adminEmails               string
		viewerEmails              string
		allowAuthenticatedViewers bool

		endpoint        string
		hostAdminSocket string
		cliConfig       string
		profileName     string
		certPath        string
		keyPath         string
		trustBundle     string
		serverName      string

		vmEndpoint      string
		vlEndpoint      string
		observabilityCA string
	)

	flag.StringVar(&listenAddr, "listen", "127.0.0.1:8080", "HTTP(S) listen address")
	flag.BoolVar(&allowInsecureLoopback, "allow-insecure-loopback", false, "Allow unauthenticated loopback access on 127.0.0.1/::1 (local dev only)")
	flag.BoolVar(&readOnly, "read-only", false, "Disable all write/mutation endpoints in the Web UI")
	flag.BoolVar(&demoMode, "demo", false, "Boot an embedded single-node Control Plane with realistic seed data for local UI testing")
	flag.StringVar(&demoStateDir, "demo-state-dir", "", "Optional persistent directory for --demo state (default: temp dir)")
	flag.StringVar(&tlsCertPath, "tls-cert", "", "Optional server TLS certificate PEM path to serve native TLS 1.3 HTTPS")
	flag.StringVar(&tlsKeyPath, "tls-key", "", "Optional server TLS private key PEM path to serve native TLS 1.3 HTTPS")
	flag.StringVar(&auditLogPath, "audit-log", os.Getenv("ROUTESIGHT_UI_AUDIT_LOG"), "Optional path for structured JSONL BFF audit logs (default: stderr)")

	flag.StringVar(&authMode, "auth-mode", "loopback", "Browser auth mode: loopback | token | forward_auth | oidc")
	flag.StringVar(&adminToken, "admin-token", os.Getenv("ROUTESIGHT_UI_ADMIN_TOKEN"), "Admin token for --auth-mode=token")
	flag.StringVar(&viewerToken, "viewer-token", os.Getenv("ROUTESIGHT_UI_VIEWER_TOKEN"), "Viewer token for --auth-mode=token")
	flag.StringVar(&cookieSecret, "cookie-secret", os.Getenv("ROUTESIGHT_UI_COOKIE_SECRET"), "64-hex-char (32-byte) AES-256-GCM session cookie key")

	flag.StringVar(&trustedProxyCIDRs, "trusted-proxy-cidrs", "", "Comma-separated CIDRs allowed to supply ForwardAuth headers")
	flag.StringVar(&userHeader, "user-header", "X-Forwarded-User", "ForwardAuth username header (unsigned mode)")
	flag.StringVar(&groupsHeader, "groups-header", "X-Forwarded-Groups", "ForwardAuth groups header (unsigned mode)")
	flag.StringVar(&forwardAuthJWTHeader, "forward-auth-jwt-header", "", "ForwardAuth signed JWT header (e.g. Cf-Access-Jwt-Assertion, X-Pomerium-Jwt-Assertion)")
	flag.StringVar(&forwardAuthJWKSURL, "forward-auth-jwks-url", "", "JWKS URL to cryptographically verify ForwardAuth proxy JWTs")
	flag.StringVar(&forwardAuthJWTIssuer, "forward-auth-jwt-issuer", "", "Expected iss claim on ForwardAuth proxy JWTs")
	flag.StringVar(&forwardAuthJWTAudience, "forward-auth-jwt-audience", "", "Expected aud claim on ForwardAuth proxy JWTs")
	flag.StringVar(&forwardAuthGroupsClaim, "forward-auth-groups-claim", "groups", "JWT claim containing group memberships in ForwardAuth JWT mode")
	flag.StringVar(&forwardAuthUserClaim, "forward-auth-user-claim", "email", "JWT claim containing username in ForwardAuth JWT mode")
	flag.StringVar(&forwardAuthCABundle, "forward-auth-ca", "", "Optional CA bundle PEM for private ForwardAuth JWKS endpoints")

	flag.StringVar(&oidcIssuerURL, "oidc-issuer-url", os.Getenv("ROUTESIGHT_UI_OIDC_ISSUER"), "OIDC issuer URL (e.g. https://corp.okta.com/oauth2/default)")
	flag.StringVar(&oidcClientID, "oidc-client-id", os.Getenv("ROUTESIGHT_UI_OIDC_CLIENT_ID"), "OIDC client ID")
	flag.StringVar(&oidcClientSecret, "oidc-client-secret", os.Getenv("ROUTESIGHT_UI_OIDC_CLIENT_SECRET"), "OIDC client secret (optional for public PKCE clients)")
	flag.StringVar(&oidcRedirectURL, "oidc-redirect-url", os.Getenv("ROUTESIGHT_UI_OIDC_REDIRECT_URL"), "OIDC callback URL (e.g. https://routesight.corp/api/v1/session/oidc/callback)")
	flag.StringVar(&oidcScopes, "oidc-scopes", "openid,profile,email,groups", "Comma-separated OIDC scopes")
	flag.StringVar(&oidcGroupsClaim, "oidc-groups-claim", "groups", "OIDC ID token / UserInfo claim containing groups")
	flag.StringVar(&oidcUsernameClaim, "oidc-username-claim", "email", "OIDC ID token claim used as username")
	flag.StringVar(&oidcCABundle, "oidc-ca", "", "Optional CA bundle PEM for private OIDC IdPs (Dex/Keycloak/Authentik)")

	flag.StringVar(&adminGroups, "admin-groups", "routesight-admins", "Comma-separated IdP/proxy group names granting admin write access")
	flag.StringVar(&viewerGroups, "viewer-groups", "", "Comma-separated IdP/proxy group names granting read-only viewer access")
	flag.StringVar(&adminEmails, "admin-emails", "", "Comma-separated email addresses granting admin write access")
	flag.StringVar(&viewerEmails, "viewer-emails", "", "Comma-separated email addresses granting read-only viewer access")
	flag.BoolVar(&allowAuthenticatedViewers, "allow-authenticated-viewers", false, "Allow authenticated OIDC/ForwardAuth users matching no group/email rule as read-only viewers (default: deny 403)")

	flag.StringVar(&endpoint, "endpoint", os.Getenv("ROUTESIGHT_CP"), "Control Plane endpoint(s), comma-separated (unix:///path/admin.sock or host:port)")
	flag.StringVar(&hostAdminSocket, "host-admin-socket", "", "Optional HostAdmin Unix socket path for full bbolt/host-policy/audit inspection")
	flag.StringVar(&cliConfig, "cli-config", "", "Optional path to routesight cli.yaml")
	flag.StringVar(&profileName, "profile", "", "CLI config profile name")
	flag.StringVar(&certPath, "cert", "", "mTLS client certificate path (for TCP CP endpoint)")
	flag.StringVar(&keyPath, "key", "", "mTLS client private key path (for TCP CP endpoint)")
	flag.StringVar(&trustBundle, "trust-bundle", "", "mTLS CP CA trust bundle path (for TCP CP endpoint)")
	flag.StringVar(&serverName, "server-name", "", "Expected CP TLS server name override")

	flag.StringVar(&vmEndpoint, "vm-endpoint", os.Getenv("ROUTESIGHT_VM_ENDPOINT"), "Optional VictoriaMetrics base URL (e.g. http://127.0.0.1:8428)")
	flag.StringVar(&vlEndpoint, "vl-endpoint", os.Getenv("ROUTESIGHT_VL_ENDPOINT"), "Optional VictoriaLogs base URL (e.g. http://127.0.0.1:9428)")
	flag.StringVar(&observabilityCA, "observability-ca", os.Getenv("ROUTESIGHT_OBSERVABILITY_CA"), "Optional CA bundle PEM for HTTPS VictoriaMetrics/VictoriaLogs endpoints")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if demoMode {
		logger.Info("starting embedded demo Control Plane (real bbolt + Raft + PSK + audit)...")
		demo, err := bff.StartDemoCluster(ctx, demoStateDir)
		if err != nil {
			logger.Error("failed to start demo cluster", "err", err)
			os.Exit(1)
		}
		defer demo.Cleanup()
		endpoint = "unix://" + demo.AdminSock
		hostAdminSocket = demo.AdminSock
		allowInsecureLoopback = true
		logger.Info("demo Control Plane ready", "admin_sock", demo.AdminSock, "state_dir", demo.StateDir)
	}

	cfg := bff.Config{
		ListenAddr:                listenAddr,
		AllowInsecureLoopback:     allowInsecureLoopback,
		ReadOnly:                  readOnly,
		DemoMode:                  demoMode,
		TLSCertPath:               tlsCertPath,
		TLSKeyPath:                tlsKeyPath,
		AuditLogPath:              auditLogPath,
		AuthMode:                  bff.AuthMode(authMode),
		AdminToken:                adminToken,
		ViewerToken:               viewerToken,
		CookieSecretHex:           cookieSecret,
		TrustedProxyCIDRs:         splitCSV(trustedProxyCIDRs),
		UserHeader:                userHeader,
		GroupsHeader:              groupsHeader,
		ForwardAuthJWTHeader:      forwardAuthJWTHeader,
		ForwardAuthJWKSURL:        forwardAuthJWKSURL,
		ForwardAuthJWTIssuer:      forwardAuthJWTIssuer,
		ForwardAuthJWTAudience:    forwardAuthJWTAudience,
		ForwardAuthGroupsClaim:    forwardAuthGroupsClaim,
		ForwardAuthUserClaim:      forwardAuthUserClaim,
		ForwardAuthCABundle:       forwardAuthCABundle,
		AdminGroups:               splitCSV(adminGroups),
		ViewerGroups:              splitCSV(viewerGroups),
		AdminEmails:               splitCSV(adminEmails),
		ViewerEmails:              splitCSV(viewerEmails),
		AllowAuthenticatedViewers: allowAuthenticatedViewers,
		OIDC: bff.OIDCConfig{
			IssuerURL:     oidcIssuerURL,
			ClientID:      oidcClientID,
			ClientSecret:  oidcClientSecret,
			RedirectURL:   oidcRedirectURL,
			Scopes:        splitCSV(oidcScopes),
			GroupsClaim:   oidcGroupsClaim,
			UsernameClaim: oidcUsernameClaim,
			CABundlePath:  oidcCABundle,
		},
		Dial: client.DialOptions{
			ConfigPath:      cliConfig,
			ProfileName:     profileName,
			Endpoint:        endpoint,
			HostAdminSocket: hostAdminSocket,
			CertPath:        certPath,
			KeyPath:         keyPath,
			TrustBundlePath: trustBundle,
			ServerName:      serverName,
		},
		VMEndpoint:      vmEndpoint,
		VLEndpoint:      vlEndpoint,
		ObservabilityCA: observabilityCA,
		StaticFS:        static.DistFS(),
	}

	if cfg.AuthMode == bff.AuthLoopback {
		logger.Warn("running in loopback dev auth mode (no login required on loopback); do not expose externally")
	}

	srv, err := bff.New(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize routesight-ui BFF", "err", err)
		os.Exit(1)
	}
	defer func() { _ = srv.Close() }()

	scheme := "http"
	if cfg.TLSCertPath != "" {
		scheme = "https"
	}
	uiStatus := "embedded SPA"
	if cfg.StaticFS == nil {
		uiStatus = "API-only (run Vite dev server in ui/)"
	}
	fmt.Fprintf(os.Stderr, "\n  RouteSight Web UI ready at %s://%s  [%s, auth=%s]\n\n", scheme, cfg.ListenAddr, uiStatus, cfg.AuthMode)

	if err := srv.ListenAndServe(ctx); err != nil {
		logger.Error("server error", "err", err)
		os.Exit(1)
	}
}
