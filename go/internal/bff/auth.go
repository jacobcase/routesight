package bff

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
)

const sessionCookieName = "routesight_ui_session"

// SessionUser describes the authenticated browser user.
type SessionUser struct {
	Username  string    `json:"username"`
	Email     string    `json:"email,omitempty"`
	Role      string    `json:"role"` // "admin" | "viewer"
	AuthMode  AuthMode  `json:"auth_mode"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type sessionCtxKey struct{}

func userFromContext(ctx context.Context) (SessionUser, bool) {
	u, ok := ctx.Value(sessionCtxKey{}).(SessionUser)
	return u, ok
}

type authManager struct {
	cfg            Config
	cookieKey      crypto.MasterKey
	trustedProxies []netip.Prefix
	faJWKS         *jwksVerifier
	oidc           *oidcClient
}

func newOutboundHTTPClient(caPath string, disableRedirects bool) (*http.Client, error) {
	var pool *x509.CertPool
	if caPath != "" {
		raw, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read CA bundle %s: %w", caPath, err)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("parse CA bundle %s: no valid certificates", caPath)
		}
	}
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsutil.OutboundHTTPS(pool),
		},
	}
	if disableRedirects {
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return c, nil
}

func newAuthManager(cfg Config) (*authManager, error) {
	key, err := hex.DecodeString(cfg.CookieSecretHex)
	if err != nil || len(key) != 32 {
		return nil, errors.New("cookie secret must be 32-byte hex")
	}
	mk, err := crypto.NewMasterKey(key)
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, c := range cfg.TrustedProxyCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, p)
	}

	am := &authManager{
		cfg:            cfg,
		cookieKey:      mk,
		trustedProxies: prefixes,
	}

	if cfg.AuthMode == AuthForwardAuth && cfg.ForwardAuthJWKSURL != "" {
		hc := cfg.AuthHTTPClient
		if hc == nil {
			hc, err = newOutboundHTTPClient(cfg.ForwardAuthCABundle, false)
			if err != nil {
				return nil, err
			}
		}
		am.faJWKS = newJWKSVerifier(cfg.ForwardAuthJWKSURL, cfg.ForwardAuthJWTIssuer, cfg.ForwardAuthJWTAudience, hc)
	}

	if cfg.AuthMode == AuthOIDC {
		hc := cfg.AuthHTTPClient
		if hc == nil {
			hc, err = newOutboundHTTPClient(cfg.OIDC.CABundlePath, false)
			if err != nil {
				return nil, err
			}
		}
		oc, err := newOIDCClient(cfg.OIDC, hc)
		if err != nil {
			return nil, err
		}
		am.oidc = oc
	}

	return am, nil
}

func (a *authManager) sealJSON(v any, aad string) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sealed, err := crypto.EncryptAtRest(a.cookieKey, []byte("routesight-ui-cookie"), []byte(aad), raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (a *authManager) openJSON(tok, aad string, dst any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) == 0 {
		return false
	}
	pt, err := crypto.DecryptAtRest(a.cookieKey, []byte("routesight-ui-cookie"), []byte(aad), raw)
	if err != nil {
		return false
	}
	return json.Unmarshal([]byte(pt), dst) == nil
}

func (a *authManager) sealSession(u SessionUser) (string, error) {
	return a.sealJSON(u, "routesight-ui-session-v1")
}

func (a *authManager) openSession(tok string) (SessionUser, bool) {
	var u SessionUser
	if !a.openJSON(tok, "routesight-ui-session-v1", &u) {
		return SessionUser{}, false
	}
	if !u.ExpiresAt.IsZero() && time.Now().After(u.ExpiresAt) {
		return SessionUser{}, false
	}
	return u, true
}

func (a *authManager) sealOIDCTxn(txn oidcTransaction) (string, error) {
	return a.sealJSON(txn, "routesight-ui-oidc-txn-v1")
}

func (a *authManager) openOIDCTxn(tok string) (oidcTransaction, bool) {
	var txn oidcTransaction
	if !a.openJSON(tok, "routesight-ui-oidc-txn-v1", &txn) {
		return oidcTransaction{}, false
	}
	if time.Now().After(txn.ExpiresAt) {
		return oidcTransaction{}, false
	}
	return txn, true
}

// resolveRole applies default-deny RBAC mapping across admin/viewer groups and emails.
// Email allowlist matching is ONLY permitted when emailVerified is true (enforced via
// email_verified: true in OIDC and JWKS-verified ForwardAuth modes).
// Returns ("", false) when the authenticated user is not authorized for any role.
func (a *authManager) resolveRole(username, email string, emailVerified bool, groups []string) (string, bool) {
	normEmail := ""
	if emailVerified {
		normEmail = strings.ToLower(strings.TrimSpace(email))
		if normEmail == "" && strings.Contains(username, "@") {
			normEmail = strings.ToLower(strings.TrimSpace(username))
		}
	}

	isAdmin := false
	for _, g := range groups {
		if slices.Contains(a.cfg.AdminGroups, g) {
			isAdmin = true
			break
		}
	}
	if !isAdmin && normEmail != "" {
		for _, ae := range a.cfg.AdminEmails {
			if strings.EqualFold(strings.TrimSpace(ae), normEmail) {
				isAdmin = true
				break
			}
		}
	}
	if isAdmin {
		if a.cfg.ReadOnly {
			return "viewer", true
		}
		return "admin", true
	}

	for _, g := range groups {
		if slices.Contains(a.cfg.ViewerGroups, g) {
			return "viewer", true
		}
	}
	if normEmail != "" {
		for _, ve := range a.cfg.ViewerEmails {
			if strings.EqualFold(strings.TrimSpace(ve), normEmail) {
				return "viewer", true
			}
		}
	}

	// Only allow fallback viewer access if explicitly opted in (default-deny).
	if a.cfg.AllowAuthenticatedViewers {
		return "viewer", true
	}
	return "", false
}

type authResult struct {
	user       SessionUser
	ok         bool
	denyStatus int
	denyReason string
}

func (a *authManager) authenticate(r *http.Request) authResult {
	switch a.cfg.AuthMode {
	case AuthLoopback:
		role := "admin"
		if a.cfg.ReadOnly {
			role = "viewer"
		}
		return authResult{
			user: SessionUser{
				Username: "local-operator",
				Role:     role,
				AuthMode: AuthLoopback,
			},
			ok: true,
		}

	case AuthToken:
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			if u, ok := a.openSession(c.Value); ok && u.AuthMode == AuthToken {
				if a.cfg.ReadOnly {
					u.Role = "viewer"
				}
				return authResult{user: u, ok: true}
			}
		}
		if hdr := r.Header.Get("Authorization"); strings.HasPrefix(hdr, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
			if role, ok := a.matchToken(tok); ok {
				if a.cfg.ReadOnly {
					role = "viewer"
				}
				return authResult{
					user: SessionUser{
						Username: role + "-token",
						Role:     role,
						AuthMode: AuthToken,
					},
					ok: true,
				}
			}
		}
		return authResult{denyStatus: http.StatusUnauthorized, denyReason: "UNAUTHENTICATED"}

	case AuthOIDC:
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			if u, ok := a.openSession(c.Value); ok && u.AuthMode == AuthOIDC {
				if a.cfg.ReadOnly {
					u.Role = "viewer"
				}
				return authResult{user: u, ok: true}
			}
		}
		return authResult{denyStatus: http.StatusUnauthorized, denyReason: "OIDC_SESSION_REQUIRED"}

	case AuthForwardAuth:
		if !a.isTrustedProxy(r.RemoteAddr) {
			return authResult{denyStatus: http.StatusUnauthorized, denyReason: "UNTRUSTED_PROXY_SOURCE"}
		}
		var user, email string
		var emailVerified bool
		var groups []string
		if a.faJWKS != nil {
			rawJWT := strings.TrimSpace(r.Header.Get(a.cfg.ForwardAuthJWTHeader))
			if rawJWT == "" {
				return authResult{denyStatus: http.StatusUnauthorized, denyReason: "MISSING_PROXY_JWT"}
			}
			claims, err := a.faJWKS.verifyJWT(r.Context(), rawJWT)
			if err != nil {
				return authResult{denyStatus: http.StatusUnauthorized, denyReason: "INVALID_PROXY_JWT"}
			}
			email = extractStringClaim(claims, "email")
			emailVerified = extractBoolClaim(claims, "email_verified")
			user = extractStringClaim(claims, a.cfg.ForwardAuthUserClaim, "email", "preferred_username", "sub")
			groups = extractGroupsClaim(claims, a.cfg.ForwardAuthGroupsClaim)
		} else {
			user = strings.TrimSpace(r.Header.Get(a.cfg.UserHeader))
			// Unsigned header ForwardAuth relies on the trusted reverse proxy having
			// already authenticated and verified the forwarded identity.
			emailVerified = true
			groupsRaw := r.Header.Get(a.cfg.GroupsHeader)
			for _, g := range strings.Split(groupsRaw, ",") {
				if t := strings.TrimSpace(g); t != "" {
					groups = append(groups, t)
				}
			}
		}
		if user == "" {
			return authResult{denyStatus: http.StatusUnauthorized, denyReason: "MISSING_PROXY_USER"}
		}
		role, allowed := a.resolveRole(user, email, emailVerified, groups)
		if !allowed {
			// Backward-compatible default when no explicit viewer allowlist and no opt-out?
			// Per docs/security-spec.md §Web UI security, unmapped users are denied 403 unless
			// AllowAuthenticatedViewers is set.
			return authResult{
				user:       SessionUser{Username: user, Email: email, AuthMode: AuthForwardAuth},
				denyStatus: http.StatusForbidden,
				denyReason: "NO_MATCHING_ROLE",
			}
		}
		return authResult{
			user: SessionUser{
				Username: user,
				Email:    email,
				Role:     role,
				AuthMode: AuthForwardAuth,
			},
			ok: true,
		}
	}
	return authResult{denyStatus: http.StatusUnauthorized, denyReason: "UNAUTHENTICATED"}
}

func (a *authManager) matchToken(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	if a.cfg.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.cfg.AdminToken)) == 1 {
		return "admin", true
	}
	if a.cfg.ViewerToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.cfg.ViewerToken)) == 1 {
		return "viewer", true
	}
	return "", false
}

func (a *authManager) isTrustedProxy(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	for _, p := range a.trustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *authManager) isSecureRequest(r *http.Request, nativeTLS bool) bool {
	if nativeTLS || r.TLS != nil {
		return true
	}
	if len(a.trustedProxies) > 0 && !a.isTrustedProxy(r.RemoteAddr) {
		return false
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func securityHeadersMiddleware(nativeTLS bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if nativeTLS || r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func verifyCSRF(r *http.Request) error {
	if !isMutatingMethod(r.Method) {
		return nil
	}
	if r.Header.Get("X-RouteSight-CSRF") != "1" {
		return errors.New("missing X-RouteSight-CSRF header")
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New("cross-site request blocked by Sec-Fetch-Site")
	}
	return nil
}
