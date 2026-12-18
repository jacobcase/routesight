package bff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/config"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type cpPeer struct {
	endpoint string
	conn     *grpc.ClientConn
	cp       v1.ControlPlaneClient
	psk      v1.PSKServiceClient
	ha       v1.HostAdminClient
}

// Server is the RouteSight Web UI BFF HTTP server.
type Server struct {
	cfg          Config
	auth         *authManager
	audit        *auditLogger
	logger       *slog.Logger
	reloadCancel context.CancelFunc

	peerMu     sync.RWMutex
	peers      []*cpPeer
	activeIdx  int
	cpClient   v1.ControlPlaneClient
	pskClient  v1.PSKServiceClient
	haConn     *grpc.ClientConn
	haClient   v1.HostAdminClient
	hasHA      bool
	endpoint   string
	httpClient *http.Client

	// SSE fan-out for generation change notifications (single background poller).
	sseMu      sync.Mutex
	sseClients map[chan string]struct{}
	lastGenKey string
}

// New creates a new BFF server connected to the configured Control Plane.
func New(cfg Config, logger *slog.Logger) (*Server, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	am, err := newAuthManager(cfg)
	if err != nil {
		return nil, err
	}
	aud, err := newAuditLogger(cfg.AuditLogPath, cfg.AuditWriter)
	if err != nil {
		return nil, fmt.Errorf("init BFF audit logger: %w", err)
	}

	var endpoints []string
	for _, ep := range strings.Split(cfg.Dial.Endpoint, ",") {
		if t := strings.TrimSpace(ep); t != "" {
			endpoints = append(endpoints, t)
		}
	}
	if len(endpoints) == 0 {
		endpoints = []string{""}
	}

	reloadCtx, reloadCancel := context.WithCancel(context.Background())

	var peers []*cpPeer
	for _, ep := range endpoints {
		d := cfg.Dial
		d.Endpoint = ep
		d.ReloadContext = reloadCtx
		conn, derr := client.DialControlPlane(d)
		if derr != nil {
			if len(endpoints) == 1 {
				reloadCancel()
				_ = aud.Close()
				return nil, fmt.Errorf("dial control plane: %w", derr)
			}
			logger.Warn("failed to initialize CP endpoint", "endpoint", ep, "err", derr)
			continue
		}
		label := ep
		if label == "" {
			label = cfg.Dial.HostAdminSocket
		}
		if label == "" {
			label = "default-admin.sock"
		}
		peers = append(peers, &cpPeer{
			endpoint: label,
			conn:     conn,
			cp:       v1.NewControlPlaneClient(conn),
			psk:      v1.NewPSKServiceClient(conn),
			ha:       v1.NewHostAdminClient(conn),
		})
	}
	if len(peers) == 0 {
		reloadCancel()
		_ = aud.Close()
		return nil, errors.New("failed to initialize any CP endpoint")
	}

	// Optional dedicated HostAdmin socket override when dialing single TCP endpoint.
	var haConn *grpc.ClientConn
	var dedicatedHA v1.HostAdminClient
	if cfg.Dial.HostAdminSocket != "" && len(peers) == 1 && !strings.HasPrefix(peers[0].endpoint, "unix://") {
		hd := cfg.Dial
		hd.ReloadContext = reloadCtx
		if hc, herr := client.DialHostAdmin(hd); herr == nil {
			haConn = hc
			dedicatedHA = v1.NewHostAdminClient(hc)
		}
	}

	httpClient, err := newOutboundHTTPClient(cfg.ObservabilityCA, true)
	if err != nil {
		reloadCancel()
		_ = aud.Close()
		return nil, err
	}

	s := &Server{
		cfg:          cfg,
		auth:         am,
		audit:        aud,
		logger:       logger,
		reloadCancel: reloadCancel,
		peers:        peers,
		activeIdx:    0,
		cpClient:     peers[0].cp,
		pskClient:    peers[0].psk,
		haConn:       haConn,
		haClient:     peers[0].ha,
		endpoint:     peers[0].endpoint,
		httpClient:   httpClient,
		sseClients:   make(map[chan string]struct{}),
	}
	if dedicatedHA != nil {
		s.haClient = dedicatedHA
	}

	s.selectActivePeer(context.Background())
	return s, nil
}

// selectActivePeer probes all configured CP peers and routes traffic to the current Raft Leader
// (falling back to any healthy reachable node if an election is in progress).
func (s *Server) selectActivePeer(ctx context.Context) {
	bestIdx := -1
	bestIsLeader := false
	bestHasHA := false

	for i, p := range s.peers {
		pCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		st, err := p.cp.GetStatus(pCtx, &v1.GetStatusRequest{})
		cancel()
		if err != nil {
			continue
		}
		isLeader := strings.EqualFold(st.GetRaftState(), "Leader")
		haOK := false
		haCli := p.ha
		if s.haConn != nil {
			haCli = s.haClient
		}
		if haCli != nil {
			hCtx, hCancel := context.WithTimeout(ctx, 800*time.Millisecond)
			if _, herr := haCli.GetClusterStatus(hCtx, &v1.GetClusterStatusRequest{}); herr == nil {
				haOK = true
			}
			hCancel()
		}
		if bestIdx == -1 || (isLeader && !bestIsLeader) {
			bestIdx = i
			bestIsLeader = isLeader
			bestHasHA = haOK
		}
		if isLeader {
			break
		}
	}

	if bestIdx < 0 {
		return
	}
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if bestIdx != s.activeIdx {
		s.logger.Info("switched active CP endpoint", "from", s.endpoint, "to", s.peers[bestIdx].endpoint, "leader", bestIsLeader)
	}
	s.activeIdx = bestIdx
	s.cpClient = s.peers[bestIdx].cp
	s.pskClient = s.peers[bestIdx].psk
	if s.haConn == nil {
		s.haClient = s.peers[bestIdx].ha
	}
	s.hasHA = bestHasHA
	s.endpoint = s.peers[bestIdx].endpoint
}

func (s *Server) activeClients() (v1.ControlPlaneClient, v1.PSKServiceClient, v1.HostAdminClient, bool, string) {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return s.cpClient, s.pskClient, s.haClient, s.hasHA, s.endpoint
}

func (s *Server) cp() v1.ControlPlaneClient {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return s.cpClient
}

func (s *Server) psk() v1.PSKServiceClient {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return s.pskClient
}

func (s *Server) ha() (v1.HostAdminClient, bool) {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return s.haClient, s.hasHA
}

// Close shuts down upstream gRPC connections, cert reloaders, and the BFF audit log file.
func (s *Server) Close() error {
	if s.reloadCancel != nil {
		s.reloadCancel()
	}
	var firstErr error
	if s.audit != nil {
		if err := s.audit.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.haConn != nil {
		if err := s.haConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, p := range s.peers {
		if p.conn != nil {
			if err := p.conn.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Handler returns the root http.Handler with security headers, auth, CSRF, API routes, and SPA fallback.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Session endpoints (login/session/oidc are accessible unauthenticated so the SPA can show login UI).
	mux.HandleFunc("GET /api/v1/session", s.handleGetSession)
	mux.HandleFunc("POST /api/v1/session/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/session/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/session/oidc/login", s.handleOIDCLogin)
	mux.HandleFunc("GET /api/v1/session/oidc/callback", s.handleOIDCCallback)

	// Read endpoints (require authenticated viewer or admin).
	mux.HandleFunc("GET /api/v1/overview", s.requireAuth(false, s.handleOverview))
	mux.HandleFunc("GET /api/v1/store", s.requireAuth(false, s.handleInspectStore))
	mux.HandleFunc("GET /api/v1/agents", s.requireAuth(false, s.handleListAgents))
	mux.HandleFunc("GET /api/v1/agents/{id}/bundle", s.requireAuth(false, s.handleGetAgentBundle))
	mux.HandleFunc("GET /api/v1/mesh", s.requireAuth(false, s.handleGetMesh))
	mux.HandleFunc("POST /api/v1/mesh/validate", s.requireAuth(false, s.handleValidateMesh))
	mux.HandleFunc("POST /api/v1/mesh/diff", s.requireAuth(false, s.handleDiffMesh))
	mux.HandleFunc("POST /api/v1/triggers/validate", s.requireAuth(false, s.handleValidateTriggerExpr))
	mux.HandleFunc("GET /api/v1/inventory", s.requireAuth(false, s.handleGetInventory))
	mux.HandleFunc("POST /api/v1/inventory/{source}/diff", s.requireAuth(false, s.handleDiffInventory))
	mux.HandleFunc("GET /api/v1/psks", s.requireAuth(false, s.handleListPSKs))
	mux.HandleFunc("POST /api/v1/egress/explain", s.requireAuth(false, s.handleExplainEgress))
	mux.HandleFunc("GET /api/v1/host-policy", s.requireAuth(false, s.handleGetHostPolicy))
	mux.HandleFunc("GET /api/v1/audit", s.requireAuth(false, s.handleInspectAudit))
	mux.HandleFunc("GET /api/v1/telemetry/summary", s.requireAuth(false, s.handleTelemetrySummary))
	mux.HandleFunc("GET /api/v1/stream", s.requireAuth(false, s.handleSSE))

	// Write endpoints (require authenticated admin + non-read-only BFF + CSRF check).
	mux.HandleFunc("POST /api/v1/mesh/apply", s.requireAuth(true, s.handleApplyMesh))
	mux.HandleFunc("POST /api/v1/inventory/{source}/apply", s.requireAuth(true, s.handleApplyInventory))
	mux.HandleFunc("DELETE /api/v1/inventory/{source}", s.requireAuth(true, s.handleDeleteInventorySource))
	mux.HandleFunc("DELETE /api/v1/inventory/{source}/agents/{agent}", s.requireAuth(true, s.handleDeleteInventoryAgent))
	mux.HandleFunc("POST /api/v1/psks/rotate", s.requireAuth(true, s.handleRotatePSK))
	mux.HandleFunc("POST /api/v1/psks/emergency-revoke", s.requireAuth(true, s.handleEmergencyRevokePSK))
	mux.HandleFunc("POST /api/v1/host-admin/revoke-cert", s.requireAuth(true, s.handleRevokeCert))

	// Static SPA fallback for non-/api/ routes.
	mux.Handle("/", s.spaHandler())

	return securityHeadersMiddleware(s.cfg.TLSCertPath != "", mux)
}

func (s *Server) auditEvent(r *http.Request, event, actor, role string, status int, receipt *v1.MutationReceipt, reason string) {
	if s.audit == nil {
		return
	}
	ev := AuditEvent{
		Event:    event,
		Actor:    actor,
		Role:     role,
		AuthMode: string(s.cfg.AuthMode),
		RemoteIP: remoteIPFromRequest(r),
		Method:   r.Method,
		Path:     r.URL.Path,
		Status:   status,
		Reason:   reason,
	}
	if receipt != nil {
		ev.CPMutationSeq = receipt.GetMutationSeq()
		ev.AuditRequestHash = receipt.GetAuditRequestHash()
	}
	s.audit.Emit(ev)
}

func (s *Server) requireAuth(needWrite bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := verifyCSRF(r); err != nil {
			s.auditEvent(r, "csrf_denied", "", "", http.StatusForbidden, nil, err.Error())
			writeError(w, http.StatusForbidden, "CSRF_FAILED", err.Error(), nil)
			return
		}
		res := s.auth.authenticate(r)
		if !res.ok {
			code := res.denyStatus
			if code == 0 {
				code = http.StatusUnauthorized
			}
			reason := res.denyReason
			if reason == "" {
				reason = "UNAUTHENTICATED"
			}
			evName := "auth_denied"
			if code == http.StatusForbidden {
				evName = "rbac_denied"
			}
			s.auditEvent(r, evName, res.user.Username, "", code, nil, reason)
			writeError(w, code, reason, "authentication or role authorization failed", nil)
			return
		}
		user := res.user
		if needWrite {
			if s.cfg.ReadOnly {
				s.auditEvent(r, "rbac_denied", user.Username, user.Role, http.StatusForbidden, nil, "READ_ONLY_MODE")
				writeError(w, http.StatusForbidden, "READ_ONLY_MODE", "routesight-ui is running in read-only mode", nil)
				return
			}
			if user.Role != "admin" {
				s.auditEvent(r, "rbac_denied", user.Username, user.Role, http.StatusForbidden, nil, "ADMIN_ROLE_REQUIRED")
				writeError(w, http.StatusForbidden, "FORBIDDEN", "admin role required for write operations", nil)
				return
			}
		}
		ctx := context.WithValue(r.Context(), sessionCtxKey{}, user)
		next(w, r.WithContext(ctx))
	}
}

// --- Session handlers ---

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	res := s.auth.authenticate(r)
	user := res.user
	ok := res.ok
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"auth_mode":     s.cfg.AuthMode,
			"deny_reason":   res.denyReason,
			"capabilities": map[string]any{
				"can_write":      false,
				"read_only_mode": s.cfg.ReadOnly,
				"has_host_admin": false,
				"has_vm":         false,
				"has_vl":         false,
				"demo_mode":      s.cfg.DemoMode,
			},
			"cp_endpoint": "",
		})
		return
	}
	var ver *v1.BuildVersion
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	cpCli, _, _, hasHA, ep := s.activeClients()
	if vr, err := cpCli.GetVersion(ctx, &v1.GetVersionRequest{}); err == nil {
		ver = vr.GetVersion()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"user":          user,
		"auth_mode":     s.cfg.AuthMode,
		"deny_reason":   res.denyReason,
		"capabilities": map[string]any{
			"can_write":      !s.cfg.ReadOnly && user.Role == "admin",
			"read_only_mode": s.cfg.ReadOnly,
			"has_host_admin": hasHA,
			"has_vm":         s.cfg.VMEndpoint != "",
			"has_vl":         s.cfg.VLEndpoint != "",
			"demo_mode":      s.cfg.DemoMode,
		},
		"cp_endpoint": ep,
		"cp_version":  ver,
	})
}

func (s *Server) setAuthCookie(w http.ResponseWriter, r *http.Request, name, val, cookiePath string, maxAge int) {
	//nolint:gosec // G124: Secure is dynamically set true over TLS/HTTPS and false only on local HTTP dev loopback; HttpOnly & SameSite=Lax are always enforced.
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   s.auth.isSecureRequest(r, s.cfg.TLSCertPath != ""),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := verifyCSRF(r); err != nil {
		s.auditEvent(r, "csrf_denied", "", "", http.StatusForbidden, nil, err.Error())
		writeError(w, http.StatusForbidden, "CSRF_FAILED", err.Error(), nil)
		return
	}
	if s.cfg.AuthMode != AuthToken {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_AUTH_MODE", "login endpoint is only active in token auth mode", nil)
		return
	}
	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	role, ok := s.auth.matchToken(strings.TrimSpace(req.Token))
	if !ok {
		s.auditEvent(r, "auth_denied", strings.TrimSpace(req.Username), "", http.StatusUnauthorized, nil, "INVALID_TOKEN")
		writeError(w, http.StatusUnauthorized, "INVALID_TOKEN", "invalid access token", nil)
		return
	}
	uname := strings.TrimSpace(req.Username)
	if uname == "" {
		uname = role
	}
	if s.cfg.ReadOnly {
		role = "viewer"
	}
	u := SessionUser{
		Username:  uname,
		Role:      role,
		AuthMode:  AuthToken,
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}
	sealed, err := s.auth.sealSession(u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error(), nil)
		return
	}
	s.setAuthCookie(w, r, sessionCookieName, sealed, "/", int((12 * time.Hour).Seconds()))
	s.auditEvent(r, "login", u.Username, u.Role, http.StatusOK, nil, "token")
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := verifyCSRF(r); err != nil {
		s.auditEvent(r, "csrf_denied", "", "", http.StatusForbidden, nil, err.Error())
		writeError(w, http.StatusForbidden, "CSRF_FAILED", err.Error(), nil)
		return
	}
	res := s.auth.authenticate(r)
	s.setAuthCookie(w, r, sessionCookieName, "", "/", -1)
	s.auditEvent(r, "logout", res.user.Username, res.user.Role, http.StatusOK, nil, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuthMode != AuthOIDC || s.auth.oidc == nil {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_AUTH_MODE", "OIDC login is only active in oidc auth mode", nil)
		return
	}
	redirectTo := sanitizeRelativeRedirect(r.URL.Query().Get("redirect"))
	authURL, txn, err := s.auth.oidc.startAuth(r.Context(), redirectTo)
	if err != nil {
		s.auditEvent(r, "auth_denied", "", "", http.StatusBadGateway, nil, "OIDC_DISCOVERY_FAILED")
		writeError(w, http.StatusBadGateway, "OIDC_DISCOVERY_FAILED", err.Error(), nil)
		return
	}
	sealed, err := s.auth.sealOIDCTxn(txn)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error(), nil)
		return
	}
	s.setAuthCookie(w, r, oidcTxnCookieName, sealed, "/api/v1/session/oidc", int(oidcTxnTTL.Seconds()))
	//nolint:gosec // G710: authURL is built exclusively from operator-configured OIDC discovery authorization_endpoint (never user input).
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuthMode != AuthOIDC || s.auth.oidc == nil {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_AUTH_MODE", "OIDC callback is only active in oidc auth mode", nil)
		return
	}
	// Always clear transaction cookie immediately (single-use).
	s.setAuthCookie(w, r, oidcTxnCookieName, "", "/api/v1/session/oidc", -1)

	if idpErr := r.URL.Query().Get("error"); idpErr != "" {
		s.auditEvent(r, "auth_denied", "", "", http.StatusUnauthorized, nil, "OIDC_IDP_ERROR:"+idpErr)
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape(idpErr), http.StatusFound)
		return
	}
	c, err := r.Cookie(oidcTxnCookieName)
	if err != nil || c.Value == "" {
		s.auditEvent(r, "auth_denied", "", "", http.StatusBadRequest, nil, "MISSING_OIDC_TXN")
		writeError(w, http.StatusBadRequest, "MISSING_OIDC_TXN", "missing or expired OIDC login transaction cookie", nil)
		return
	}
	txn, ok := s.auth.openOIDCTxn(c.Value)
	if !ok {
		s.auditEvent(r, "auth_denied", "", "", http.StatusBadRequest, nil, "INVALID_OIDC_TXN")
		writeError(w, http.StatusBadRequest, "INVALID_OIDC_TXN", "invalid or expired OIDC login transaction", nil)
		return
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		s.auditEvent(r, "auth_denied", "", "", http.StatusBadRequest, nil, "MISSING_OIDC_PARAMS")
		writeError(w, http.StatusBadRequest, "MISSING_OIDC_PARAMS", "missing code or state", nil)
		return
	}

	id, err := s.auth.oidc.exchangeAndVerify(r.Context(), code, state, txn)
	if err != nil {
		s.auditEvent(r, "auth_denied", "", "", http.StatusUnauthorized, nil, "OIDC_VERIFY_FAILED")
		writeError(w, http.StatusUnauthorized, "OIDC_VERIFY_FAILED", err.Error(), nil)
		return
	}
	role, allowed := s.auth.resolveRole(id.Username, id.Email, id.EmailVerified, id.Groups)
	if !allowed {
		s.auditEvent(r, "rbac_denied", id.Username, "", http.StatusForbidden, nil, "OIDC_NO_MATCHING_ROLE")
		http.Redirect(w, r, "/?auth_error=no_matching_role", http.StatusFound)
		return
	}

	u := SessionUser{
		Username:  id.Username,
		Email:     id.Email,
		Role:      role,
		AuthMode:  AuthOIDC,
		ExpiresAt: time.Now().Add(oidcSessionMaxLife),
	}
	sealed, err := s.auth.sealSession(u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error(), nil)
		return
	}
	s.setAuthCookie(w, r, sessionCookieName, sealed, "/", int(oidcSessionMaxLife.Seconds()))
	s.auditEvent(r, "login", u.Username, u.Role, http.StatusOK, nil, "oidc")
	http.Redirect(w, r, sanitizeRelativeRedirect(txn.RedirectTo), http.StatusFound)
}

// --- Overview & Cluster ---

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli, pskCli, haCli, hasHA, _ := s.activeClients()
	st, err := cpCli.GetStatus(ctx, &v1.GetStatusRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	ver, _ := cpCli.GetVersion(ctx, &v1.GetVersionRequest{})
	meshResp, _ := cpCli.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
	invSources, _ := cpCli.ListInventorySources(ctx, &v1.ListInventorySourcesRequest{})
	invMerged, _ := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{})
	psksResp, _ := pskCli.ListPSKs(ctx, &v1.ListPSKsRequest{})
	agentsResp, _ := cpCli.ListAgents(ctx, &v1.ListAgentsRequest{PageSize: 1000})

	var clusterStatus *v1.GetClusterStatusResponse
	if hasHA && haCli != nil {
		if cs, cerr := haCli.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{}); cerr == nil {
			clusterStatus = cs
		}
	}

	var parsedMesh *config.MeshConfig
	var parsedInv *config.Inventory
	var plan *PlanSummaryDTO
	if meshResp != nil && len(meshResp.GetYamlBytes()) > 0 {
		parsedMesh, _ = config.ParseMeshConfig(meshResp.GetYamlBytes())
	}
	if invMerged != nil && len(invMerged.GetYamlBytes()) > 0 {
		parsedInv, _ = config.ParseInventory(invMerged.GetYamlBytes())
	}
	if parsedMesh != nil {
		hp := s.fetchParsedHostPolicy(ctx, cpCli)
		if vm, verr := config.ValidateMeshWithHostPolicy(parsedMesh, parsedInv, hp, true); verr == nil {
			plan = buildPlanSummary(vm)
		}
	}

	currentAgents := 0
	staleAgents := 0
	neverPolled := 0
	disabledAgents := 0
	if agentsResp != nil {
		for _, a := range agentsResp.GetAgents() {
			if a.GetDisabled() {
				disabledAgents++
				continue
			}
			if a.GetLastSeenVersionToken() == "" {
				neverPolled++
			} else if a.GetBundleVersionToken() == "" || a.GetLastSeenVersionToken() == a.GetBundleVersionToken() {
				currentAgents++
			} else {
				staleAgents++
			}
		}
	}

	meshCounts := map[string]int{}
	if parsedMesh != nil {
		meshCounts["probes"] = len(parsedMesh.Probes)
		meshCounts["listeners"] = len(parsedMesh.Listeners)
		meshCounts["test_sets"] = len(parsedMesh.TestSets)
		meshCounts["triggers"] = len(parsedMesh.Triggers)
		meshCounts["target_groups"] = len(parsedMesh.TargetGroups)
		meshCounts["address_sets"] = len(parsedMesh.AddressSets)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  st,
		"version": ver.GetVersion(),
		"cluster": clusterStatus,
		"fleet": map[string]any{
			"total":        len(agentsResp.GetAgents()),
			"current":      currentAgents,
			"stale":        staleAgents,
			"never_polled": neverPolled,
			"disabled":     disabledAgents,
		},
		"mesh_counts":       meshCounts,
		"inventory_sources": invSources.GetSources(),
		"psks":              psksResp.GetKeys(),
		"plan":              plan,
	})
}

// --- Full bbolt Store Inspector ---

func (s *Server) handleInspectStore(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli, pskCli, haCli, hasHA, _ := s.activeClients()
	if hasHA && haCli != nil {
		resp, err := haCli.InspectStore(ctx, &v1.InspectStoreRequest{})
		if err == nil {
			buckets := resp.GetBuckets()
			if buckets == nil {
				buckets = []*v1.StoreBucketView{}
			}
			for _, b := range buckets {
				if b.Entries == nil {
					b.Entries = []*v1.StoreBucketEntry{}
				}
			}
			agentReg := resp.GetAgentRegistry()
			if agentReg == nil {
				agentReg = []*v1.StoreAgentRegView{}
			}
			agentRun := resp.GetAgentRuntime()
			if agentRun == nil {
				agentRun = []*v1.StoreAgentRuntimeView{}
			}
			localRevs := resp.GetLocalRevocations()
			if localRevs == nil {
				localRevs = []*v1.StoreRevocationView{}
			}
			psks := resp.GetPsks()
			if psks == nil {
				psks = []*v1.PSKMetadata{}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"source":            "host_admin_direct",
				"meta":              resp.GetMeta(),
				"local_meta":        resp.GetLocalMeta(),
				"buckets":           buckets,
				"agent_registry":    agentReg,
				"agent_runtime":     agentRun,
				"local_revocations": localRevs,
				"psks":              psks,
			})
			return
		}
	}

	// Graceful fallback for non-HostAdmin TCP mTLS connections: synthesize replicated buckets.
	st, err := cpCli.GetStatus(ctx, &v1.GetStatusRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	meshResp, _ := cpCli.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
	invMerged, _ := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{})
	srcList, _ := cpCli.ListInventorySources(ctx, &v1.ListInventorySourcesRequest{})
	psksResp, _ := pskCli.ListPSKs(ctx, &v1.ListPSKsRequest{})
	agentsResp, _ := cpCli.ListAgents(ctx, &v1.ListAgentsRequest{PageSize: 1000})

	metaEntries := []*v1.StoreBucketEntry{
		{Key: "applied_index", ValueKind: "uint64", ValueText: strconv.FormatUint(st.GetAppliedIndex(), 10), SizeBytes: 8},
		{Key: "mesh_generation", ValueKind: "uint64", ValueText: strconv.FormatUint(st.GetMeshGeneration(), 10), SizeBytes: 8},
		{Key: "inventory_generation", ValueKind: "uint64", ValueText: strconv.FormatUint(st.GetInventoryGeneration(), 10), SizeBytes: 8},
		{Key: "psk_generation", ValueKind: "uint64", ValueText: strconv.FormatUint(st.GetPskGeneration(), 10), SizeBytes: 8},
		{Key: "feature_level", ValueKind: "uint64", ValueText: strconv.FormatUint(uint64(st.GetFeatureLevel()), 10), SizeBytes: 8},
	}
	cfgEntries := []*v1.StoreBucketEntry{}
	if len(meshResp.GetYamlBytes()) > 0 {
		cfgEntries = append(cfgEntries, &v1.StoreBucketEntry{
			Key: "mesh_yaml", ValueKind: "yaml", ValueText: string(meshResp.GetYamlBytes()), SizeBytes: uint64(len(meshResp.GetYamlBytes())),
		})
	}
	if len(invMerged.GetYamlBytes()) > 0 {
		cfgEntries = append(cfgEntries, &v1.StoreBucketEntry{
			Key: "inventory_yaml", ValueKind: "yaml", ValueText: string(invMerged.GetYamlBytes()), SizeBytes: uint64(len(invMerged.GetYamlBytes())),
		})
	}

	invSrcEntries := []*v1.StoreBucketEntry{}
	for _, src := range srcList.GetSources() {
		if r2, e2 := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{Source: src.GetName()}); e2 == nil {
			invSrcEntries = append(invSrcEntries, &v1.StoreBucketEntry{
				Key: src.GetName(), ValueKind: "yaml", ValueText: string(r2.GetYamlBytes()), SizeBytes: uint64(len(r2.GetYamlBytes())),
			})
		}
	}

	pskEntries := []*v1.StoreBucketEntry{}
	for _, p := range psksResp.GetKeys() {
		b, _ := json.MarshalIndent(map[string]any{
			"key_id":             p.GetKeyId(),
			"fingerprint":        p.GetFingerprint(),
			"state":              p.GetState(),
			"created_generation": p.GetCreatedGeneration(),
			"ciphertext":         "[REDACTED]",
		}, "", "  ")
		pskEntries = append(pskEntries, &v1.StoreBucketEntry{
			Key: fmt.Sprintf("psk/%d", p.GetKeyId()), ValueKind: "redacted", ValueText: string(b), SizeBytes: uint64(len(b)), Redacted: true,
		})
	}

	regEntries := []*v1.StoreBucketEntry{}
	regViews := []*v1.StoreAgentRegView{}
	for _, a := range agentsResp.GetAgents() {
		b, _ := json.Marshal(map[string]any{
			"agent_id":        a.GetAgentId(),
			"sender_agent_id": a.GetSenderAgentId(),
			"key_epoch":       a.GetKeyEpoch(),
		})
		regEntries = append(regEntries, &v1.StoreBucketEntry{
			Key: a.GetAgentId(), ValueKind: "json", ValueText: string(b), SizeBytes: uint64(len(b)),
		})
		regViews = append(regViews, &v1.StoreAgentRegView{
			AgentId: a.GetAgentId(), SenderAgentId: a.GetSenderAgentId(), KeyEpoch: a.GetKeyEpoch(),
		})
	}

	hpEntries := []*v1.StoreBucketEntry{}
	if hpResp, herr := cpCli.GetHostPolicy(ctx, &v1.GetHostPolicyRequest{}); herr == nil && len(hpResp.GetYamlBytes()) > 0 {
		hpEntries = append(hpEntries, &v1.StoreBucketEntry{
			Key: "host_policy_yaml", ValueKind: "yaml", ValueText: string(hpResp.GetYamlBytes()), SizeBytes: uint64(len(hpResp.GetYamlBytes())),
		})
	}

	buckets := []*v1.StoreBucketView{
		{Name: "meta", Replicated: true, KeyCount: uint32(len(metaEntries)), Entries: metaEntries},
		{Name: "configs", Replicated: true, KeyCount: uint32(len(cfgEntries)), Entries: cfgEntries},
		{Name: "host_policy", Replicated: true, KeyCount: uint32(len(hpEntries)), Entries: hpEntries},
		{Name: "inventory_sources", Replicated: true, KeyCount: uint32(len(invSrcEntries)), Entries: invSrcEntries},
		{Name: "psks", Replicated: true, KeyCount: uint32(len(pskEntries)), Entries: pskEntries},
		{Name: "agent_registry", Replicated: true, KeyCount: uint32(len(regEntries)), Entries: regEntries},
		{Name: "agent_runtime", Replicated: false, KeyCount: 0, Entries: []*v1.StoreBucketEntry{}},
		{Name: "local_revocations", Replicated: false, KeyCount: 0, Entries: []*v1.StoreBucketEntry{}},
		{Name: "local_meta", Replicated: false, KeyCount: 0, Entries: []*v1.StoreBucketEntry{}},
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"source": "control_plane_synthesized",
		"meta": &v1.StoreMetaView{
			AppliedIndex:        st.GetAppliedIndex(),
			MeshGeneration:      st.GetMeshGeneration(),
			InventoryGeneration: st.GetInventoryGeneration(),
			PskGeneration:       st.GetPskGeneration(),
			FeatureLevel:        st.GetFeatureLevel(),
		},
		"local_meta":        nil,
		"buckets":           buckets,
		"agent_registry":    regViews,
		"agent_runtime":     []*v1.StoreAgentRuntimeView{},
		"local_revocations": []*v1.StoreRevocationView{},
		"psks":              psksResp.GetKeys(),
	})
}

// --- Agents & Bundles ---

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli, _, haCli, hasHA, _ := s.activeClients()
	// Collect all pages from ListAgents.
	var all []*v1.AgentSummary
	var gen uint64
	pageToken := ""
	for {
		resp, err := cpCli.ListAgents(ctx, &v1.ListAgentsRequest{
			PageSize:  500,
			PageToken: pageToken,
		})
		if err != nil {
			writeGRPCError(w, err)
			return
		}
		gen = resp.GetGeneration()
		all = append(all, resp.GetAgents()...)
		if resp.GetNextPageToken() == "" {
			break
		}
		pageToken = resp.GetNextPageToken()
	}

	// Enrich with inventory source attribution & advertised endpoints + runtime last_seen_unix.
	agentSource := make(map[string]string)
	agentEndpoints := make(map[string]map[string]AdvertisedEndpointDTO)
	if srcs, err := cpCli.ListInventorySources(ctx, &v1.ListInventorySourcesRequest{}); err == nil {
		for _, src := range srcs.GetSources() {
			if invResp, ierr := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{Source: src.GetName()}); ierr == nil {
				if parsed, perr := config.ParseInventory(invResp.GetYamlBytes()); perr == nil {
					for aid, entry := range parsed.Agents {
						agentSource[aid] = src.GetName()
						eps := make(map[string]AdvertisedEndpointDTO, len(entry.AdvertisedEndpoints))
						for k, v := range entry.AdvertisedEndpoints {
							eps[k] = AdvertisedEndpointDTO{Address: v.Address, Port: v.Port}
						}
						agentEndpoints[aid] = eps
					}
				}
			}
		}
	}

	lastSeenMap := make(map[string]int64)
	if hasHA && haCli != nil {
		if stResp, serr := haCli.InspectStore(ctx, &v1.InspectStoreRequest{}); serr == nil {
			for _, rt := range stResp.GetAgentRuntime() {
				lastSeenMap[rt.GetAgentId()] = rt.GetLastSeenUnix()
			}
		}
	}

	type enrichedAgent struct {
		AgentID              string                           `json:"agent_id"`
		SenderAgentID        uint32                           `json:"sender_agent_id"`
		KeyEpoch             uint32                           `json:"key_epoch"`
		BundleVersionToken   string                           `json:"bundle_version_token"`
		LastSeenVersionToken string                           `json:"last_seen_version_token"`
		LastSeenUnix         int64                            `json:"last_seen_unix"`
		ProbeCount           uint32                           `json:"probe_count"`
		ListenerCount        uint32                           `json:"listener_count"`
		Disabled             bool                             `json:"disabled"`
		Labels               map[string]string                `json:"labels"`
		Source               string                           `json:"source"`
		AdvertisedEndpoints  map[string]AdvertisedEndpointDTO `json:"advertised_endpoints"`
		RolloutState         string                           `json:"rollout_state"` // "current" | "stale" | "never_polled" | "disabled"
	}

	out := make([]enrichedAgent, 0, len(all))
	for _, a := range all {
		rs := "never_polled"
		if a.GetDisabled() {
			rs = "disabled"
		} else if a.GetLastSeenVersionToken() != "" {
			if a.GetBundleVersionToken() == "" || a.GetLastSeenVersionToken() == a.GetBundleVersionToken() {
				rs = "current"
			} else {
				rs = "stale"
			}
		}
		lbls := a.GetLabels()
		if lbls == nil {
			lbls = map[string]string{}
		}
		eps := agentEndpoints[a.GetAgentId()]
		if eps == nil {
			eps = map[string]AdvertisedEndpointDTO{}
		}
		out = append(out, enrichedAgent{
			AgentID:              a.GetAgentId(),
			SenderAgentID:        a.GetSenderAgentId(),
			KeyEpoch:             a.GetKeyEpoch(),
			BundleVersionToken:   a.GetBundleVersionToken(),
			LastSeenVersionToken: a.GetLastSeenVersionToken(),
			LastSeenUnix:         lastSeenMap[a.GetAgentId()],
			ProbeCount:           a.GetProbeCount(),
			ListenerCount:        a.GetListenerCount(),
			Disabled:             a.GetDisabled(),
			Labels:               lbls,
			Source:               agentSource[a.GetAgentId()],
			AdvertisedEndpoints:  eps,
			RolloutState:         rs,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generation": gen,
		"agents":     out,
	})
}

func (s *Server) handleGetAgentBundle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_AGENT_ID", "agent id required", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	// ALWAYS force redact_keys = true so raw pair key bytes never reach the browser.
	resp, err := s.cp().GetAgentBundle(ctx, &v1.GetAgentBundleRequest{
		AgentId:    id,
		RedactKeys: true,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	// Defense in depth: scrub pair key slices even if server returned any.
	b := resp.GetBundle()
	if b != nil {
		for _, k := range b.GetKeys() {
			k.PairKey = nil
			k.ReplyPairKey = nil
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bundle": b,
	})
}

// --- Mesh Config, Validation, Diff, Apply, Trigger Validator ---

func (s *Server) handleGetMesh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli := s.cp()
	resp, err := cpCli.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	invResp, _ := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{})

	var dto *MeshDTO
	var plan *PlanSummaryDTO
	var parseErr string
	if len(resp.GetYamlBytes()) > 0 {
		m, err := config.ParseMeshConfig(resp.GetYamlBytes())
		if err != nil {
			parseErr = err.Error()
		} else {
			dto = meshToDTO(m)
			var inv *config.Inventory
			if invResp != nil && len(invResp.GetYamlBytes()) > 0 {
				inv, _ = config.ParseInventory(invResp.GetYamlBytes())
			}
			hp := s.fetchParsedHostPolicy(ctx, cpCli)
			if vm, verr := config.ValidateMeshWithHostPolicy(m, inv, hp, true); verr == nil {
				plan = buildPlanSummary(vm)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generation": resp.GetGeneration(),
		"yaml":       string(resp.GetYamlBytes()),
		"mesh":       dto,
		"plan":       plan,
		"parse_err":  parseErr,
	})
}

type meshMutationBody struct {
	YAML               string   `json:"yaml"`
	Mesh               *MeshDTO `json:"mesh"`
	ExpectedGeneration *uint64  `json:"expected_generation"`
	DryRun             bool     `json:"dry_run"`
}

func resolveMeshYAML(body meshMutationBody) ([]byte, *config.MeshConfig, error) {
	if body.Mesh != nil {
		m, err := dtoToMesh(body.Mesh)
		if err != nil {
			return nil, nil, err
		}
		raw, err := marshalYAML(m)
		if err != nil {
			return nil, nil, err
		}
		return raw, m, nil
	}
	if strings.TrimSpace(body.YAML) == "" {
		return nil, nil, errors.New("either yaml or mesh object is required")
	}
	raw := []byte(body.YAML)
	m, _ := config.ParseMeshConfig(raw)
	return raw, m, nil
}

func (s *Server) handleValidateMesh(w http.ResponseWriter, r *http.Request) {
	var body meshMutationBody
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	raw, parsed, err := resolveMeshYAML(body)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":  false,
			"errors": []string{err.Error()},
			"yaml":   string(raw),
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli := s.cp()
	cpResp, err := cpCli.ValidateMeshConfig(ctx, &v1.ValidateMeshConfigRequest{YamlBytes: raw})
	if err != nil {
		writeGRPCError(w, err)
		return
	}

	var plan *PlanSummaryDTO
	if cpResp.GetValid() && parsed != nil {
		invResp, _ := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{})
		var inv *config.Inventory
		if invResp != nil && len(invResp.GetYamlBytes()) > 0 {
			inv, _ = config.ParseInventory(invResp.GetYamlBytes())
		}
		hp := s.fetchParsedHostPolicy(ctx, cpCli)
		if vm, verr := config.ValidateMeshWithHostPolicy(parsed, inv, hp, true); verr == nil {
			plan = buildPlanSummary(vm)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"valid":           cpResp.GetValid(),
		"errors":          cpResp.GetErrors(),
		"agent_count":     cpResp.GetAgentCount(),
		"total_instances": cpResp.GetTotalInstances(),
		"yaml":            string(raw),
		"plan":            plan,
	})
}

func (s *Server) handleDiffMesh(w http.ResponseWriter, r *http.Request) {
	var body meshMutationBody
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	raw, _, err := resolveMeshYAML(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_MESH", err.Error(), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().DiffMeshConfig(ctx, &v1.DiffMeshConfigRequest{YamlBytes: raw})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_changes":        resp.GetHasChanges(),
		"current_generation": resp.GetCurrentGeneration(),
		"unified_diff":       resp.GetUnifiedDiff(),
		"affected_agents":    resp.GetAffectedAgents(),
		"yaml":               string(raw),
	})
}

func (s *Server) handleApplyMesh(w http.ResponseWriter, r *http.Request) {
	var body meshMutationBody
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	raw, _, err := resolveMeshYAML(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_MESH", err.Error(), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	req := &v1.ApplyMeshConfigRequest{
		YamlBytes:          raw,
		ExpectedGeneration: body.ExpectedGeneration,
		DryRun:             body.DryRun,
	}
	resp, err := s.cp().ApplyMeshConfig(ctx, req)
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	if !body.DryRun {
		u, _ := userFromContext(r.Context())
		s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "ApplyMeshConfig")
		s.broadcastSSE("mesh_updated")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":         resp.GetReceipt(),
		"changed":         resp.GetChanged(),
		"affected_agents": resp.GetAffectedAgents(),
		"yaml":            string(raw),
	})
}

func (s *Server) handleValidateTriggerExpr(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Condition string `json:"condition"`
		MaxWindow string `json:"max_window"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	maxWin := config.DefaultLimits().MaxTriggerWindow.Duration
	if body.MaxWindow != "" {
		if d, err := time.ParseDuration(body.MaxWindow); err == nil && d > 0 {
			maxWin = d
		}
	}
	ct, err := config.CompileTriggerExpr(body.Condition, maxWin)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":      true,
		"max_window": ct.MaxWindow.String(),
	})
}

// --- Inventory Sources ---

func (s *Server) handleGetInventory(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	cpCli := s.cp()
	srcsResp, err := cpCli.ListInventorySources(ctx, &v1.ListInventorySourcesRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	mergedResp, _ := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{})

	type sourceDetail struct {
		Name       string        `json:"name"`
		AgentCount uint32        `json:"agent_count"`
		YAML       string        `json:"yaml"`
		Inventory  *InventoryDTO `json:"inventory"`
	}
	sources := make([]sourceDetail, 0, len(srcsResp.GetSources()))
	for _, src := range srcsResp.GetSources() {
		item := sourceDetail{
			Name:       src.GetName(),
			AgentCount: src.GetAgentCount(),
		}
		if resp, ierr := cpCli.GetInventory(ctx, &v1.GetInventoryRequest{Source: src.GetName()}); ierr == nil {
			item.YAML = string(resp.GetYamlBytes())
			if parsed, perr := config.ParseInventory(resp.GetYamlBytes()); perr == nil {
				item.Inventory = inventoryToDTO(parsed)
			}
		}
		sources = append(sources, item)
	}

	var mergedDTO *InventoryDTO
	if mergedResp != nil && len(mergedResp.GetYamlBytes()) > 0 {
		if parsed, perr := config.ParseInventory(mergedResp.GetYamlBytes()); perr == nil {
			mergedDTO = inventoryToDTO(parsed)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generation":  srcsResp.GetGeneration(),
		"sources":     sources,
		"merged_yaml": string(mergedResp.GetYamlBytes()),
		"merged":      mergedDTO,
	})
}

type inventoryMutationBody struct {
	YAML               string        `json:"yaml"`
	Inventory          *InventoryDTO `json:"inventory"`
	ExpectedGeneration *uint64       `json:"expected_generation"`
	DryRun             bool          `json:"dry_run"`
}

func resolveInventoryYAML(body inventoryMutationBody) ([]byte, error) {
	if body.Inventory != nil {
		inv, err := dtoToInventory(body.Inventory)
		if err != nil {
			return nil, err
		}
		return marshalYAML(inv)
	}
	if strings.TrimSpace(body.YAML) == "" {
		return nil, errors.New("either yaml or inventory payload is required")
	}
	return []byte(body.YAML), nil
}

func (s *Server) handleDiffInventory(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	var body inventoryMutationBody
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	raw, err := resolveInventoryYAML(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INVENTORY", err.Error(), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().DiffInventory(ctx, &v1.DiffInventoryRequest{
		Source:    source,
		YamlBytes: raw,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_changes":        resp.GetHasChanges(),
		"current_generation": resp.GetCurrentGeneration(),
		"unified_diff":       resp.GetUnifiedDiff(),
		"added_agents":       resp.GetAddedAgents(),
		"removed_agents":     resp.GetRemovedAgents(),
		"yaml":               string(raw),
	})
}

func (s *Server) handleApplyInventory(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	var body inventoryMutationBody
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	raw, err := resolveInventoryYAML(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INVENTORY", err.Error(), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().ApplyInventory(ctx, &v1.ApplyInventoryRequest{
		Source:             source,
		YamlBytes:          raw,
		ExpectedGeneration: body.ExpectedGeneration,
		DryRun:             body.DryRun,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	if !body.DryRun {
		u, _ := userFromContext(r.Context())
		s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "ApplyInventory:"+source)
		s.broadcastSSE("inventory_updated")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":     resp.GetReceipt(),
		"changed":     resp.GetChanged(),
		"agent_count": resp.GetAgentCount(),
		"warnings":    resp.GetWarnings(),
		"yaml":        string(raw),
	})
}

func (s *Server) handleDeleteInventorySource(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().DeleteInventorySource(ctx, &v1.DeleteInventorySourceRequest{Source: source})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	u, _ := userFromContext(r.Context())
	s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "DeleteInventorySource:"+source)
	s.broadcastSSE("inventory_updated")
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":  resp.GetReceipt(),
		"deleted":  resp.GetDeleted(),
		"warnings": resp.GetWarnings(),
	})
}

func (s *Server) handleDeleteInventoryAgent(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	agent := r.PathValue("agent")
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().DeleteInventoryAgent(ctx, &v1.DeleteInventoryAgentRequest{
		Source:  source,
		AgentId: agent,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	u, _ := userFromContext(r.Context())
	s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "DeleteInventoryAgent:"+source+"/"+agent)
	s.broadcastSSE("inventory_updated")
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":  resp.GetReceipt(),
		"deleted":  resp.GetDeleted(),
		"warnings": resp.GetWarnings(),
	})
}

// --- PSK Management ---

func (s *Server) handleListPSKs(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.psk().ListPSKs(ctx, &v1.ListPSKsRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	keys := resp.GetKeys()
	if keys == nil {
		keys = []*v1.PSKMetadata{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"psk_generation": resp.GetPskGeneration(),
		"keys":           keys,
	})
}

func (s *Server) handleRotatePSK(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason             string  `json:"reason"`
		ExpectedGeneration *uint64 `json:"expected_generation"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "REASON_REQUIRED", "a non-empty audit reason is required to rotate PSK", nil)
		return
	}
	actor := "ui"
	if u, ok := userFromContext(r.Context()); ok && u.Username != "" {
		actor = u.Username
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.psk().RotatePSK(ctx, &v1.RotatePSKRequest{
		Reason:             fmt.Sprintf("[ui:%s] %s", actor, strings.TrimSpace(body.Reason)),
		ExpectedGeneration: body.ExpectedGeneration,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	u, _ := userFromContext(r.Context())
	s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "RotatePSK")
	s.broadcastSSE("psk_updated")
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":     resp.GetReceipt(),
		"new_primary": resp.GetNewPrimary(),
	})
}

func (s *Server) handleEmergencyRevokePSK(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyID  uint32 `json:"key_id"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "REASON_REQUIRED", "a non-empty audit reason is required for emergency revoke", nil)
		return
	}
	actor := "ui"
	if u, ok := userFromContext(r.Context()); ok && u.Username != "" {
		actor = u.Username
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.psk().EmergencyRevokePSK(ctx, &v1.EmergencyRevokePSKRequest{
		KeyId:  body.KeyID,
		Reason: fmt.Sprintf("[ui:%s] %s", actor, strings.TrimSpace(body.Reason)),
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	u, _ := userFromContext(r.Context())
	s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "EmergencyRevokePSK")
	s.broadcastSSE("psk_updated")
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":             resp.GetReceipt(),
		"replacement_primary": resp.GetReplacementPrimary(),
	})
}

// --- Egress Policy Explainer ---

func (s *Server) handleExplainEgress(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address   string   `json:"address"`
		Addresses []string `json:"addresses"`
		Probe     string   `json:"probe"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	addrs := body.Addresses
	if body.Address != "" {
		addrs = append([]string{body.Address}, addrs...)
	}
	if len(addrs) == 0 {
		writeError(w, http.StatusBadRequest, "ADDRESS_REQUIRED", "provide address or addresses", nil)
		return
	}
	if len(addrs) > 32 {
		writeError(w, http.StatusBadRequest, "TOO_MANY_ADDRESSES", "at most 32 addresses per batch", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	type result struct {
		Address  string                 `json:"address"`
		Decision *v1.EgressRuleDecision `json:"decision,omitempty"`
		Error    string                 `json:"error,omitempty"`
	}
	results := make([]result, 0, len(addrs))
	for _, a := range addrs {
		addr := strings.TrimSpace(a)
		if addr == "" {
			continue
		}
		resp, err := s.cp().ExplainEgress(ctx, &v1.ExplainEgressRequest{Address: addr, ProbeName: strings.TrimSpace(body.Probe)})
		if err != nil {
			results = append(results, result{Address: addr, Error: err.Error()})
		} else {
			results = append(results, result{Address: addr, Decision: resp.GetDecision()})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results":           results,
		"builtin_deny_sets": config.BuiltinDefaultDenySets,
	})
}

// --- HostAdmin: HostPolicy, Audit, Revoke ---

func (s *Server) handleGetHostPolicy(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := s.cp().GetHostPolicy(ctx, &v1.GetHostPolicyRequest{})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	var parsed *config.HostPolicy
	if len(resp.GetYamlBytes()) > 0 {
		parsed, _ = config.ParseHostPolicy(resp.GetYamlBytes())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"serial": resp.GetSerial(),
		"sha256": resp.GetSha256(),
		"yaml":   string(resp.GetYamlBytes()),
		"policy": parsed,
	})
}

func (s *Server) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	haCli, hasHA := s.ha()
	if !hasHA || haCli == nil {
		writeError(w, http.StatusNotImplemented, "HOST_ADMIN_UNAVAILABLE", "HostAdmin is not reachable on this connection", nil)
		return
	}
	var body struct {
		CertSerialHex string `json:"cert_serial_hex"`
		Entry         string `json:"entry"`
		Reason        string `json:"reason"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	entry := strings.TrimSpace(body.Entry)
	serial := strings.TrimSpace(body.CertSerialHex)
	reason := strings.TrimSpace(body.Reason)
	if (entry == "" && serial == "") || reason == "" {
		writeError(w, http.StatusBadRequest, "INVALID_ARGS", "entry (or cert_serial_hex) and reason are required", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	resp, err := haCli.RevokeCert(ctx, &v1.RevokeCertRequest{
		CertSerialHex: serial,
		Entry:         entry,
		Reason:        reason,
	})
	if err != nil {
		writeGRPCError(w, err)
		return
	}
	target := entry
	if target == "" {
		target = serial
	}
	u, _ := userFromContext(r.Context())
	s.auditEvent(r, "mutation", u.Username, u.Role, http.StatusOK, resp.GetReceipt(), "RevokeCert:"+target)
	s.broadcastSSE("host_admin_updated")
	writeJSON(w, http.StatusOK, map[string]any{
		"receipt":         resp.GetReceipt(),
		"cert_serial_hex": resp.GetCertSerialHex(),
		"entry":           resp.GetEntry(),
	})
}

func (s *Server) handleInspectAudit(w http.ResponseWriter, r *http.Request) {
	haCli, hasHA := s.ha()
	if !hasHA || haCli == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"records":   []any{},
			"note":      "HostAdmin socket not connected; configure VictoriaLogs or connect via admin.sock",
		})
		return
	}
	q := r.URL.Query()
	sinceSeq, _ := strconv.ParseUint(q.Get("since_seq"), 10, 64)
	limit, _ := strconv.ParseUint(q.Get("limit"), 10, 32)
	if limit == 0 || limit > 500 {
		limit = 200
	}

	ctx, cancel := context.WithTimeout(r.Context(), client.DefaultRPCTimeout)
	defer cancel()

	var recs []*v1.AuditRecordView
	if sinceSeq > 0 {
		resp, err := haCli.InspectAudit(ctx, &v1.InspectAuditRequest{
			SinceSeq:        sinceSeq,
			RpcFilter:       q.Get("rpc"),
			PrincipalFilter: q.Get("principal"),
			Limit:           uint32(limit),
		})
		if err != nil {
			writeGRPCError(w, err)
			return
		}
		recs = resp.GetRecords()
	} else {
		// Page forward to the tail so the UI always sees the newest `limit` records
		// even on long-running CPs with thousands of audit entries.
		const pageSize = 1000
		const maxPages = 10
		var cursor uint64
		for page := 0; page < maxPages; page++ {
			resp, err := haCli.InspectAudit(ctx, &v1.InspectAuditRequest{
				SinceSeq:        cursor,
				RpcFilter:       q.Get("rpc"),
				PrincipalFilter: q.Get("principal"),
				Limit:           pageSize,
			})
			if err != nil {
				writeGRPCError(w, err)
				return
			}
			batch := resp.GetRecords()
			if len(batch) == 0 {
				break
			}
			recs = append(recs, batch...)
			if len(recs) > int(limit) {
				recs = recs[len(recs)-int(limit):]
			}
			lastSeq := batch[len(batch)-1].GetSeq()
			if lastSeq <= cursor || len(batch) < pageSize {
				break
			}
			cursor = lastSeq
		}
	}
	if recs == nil {
		recs = []*v1.AuditRecordView{}
	}
	// Return newest first for operator ergonomics.
	slices.Reverse(recs)
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"records":   recs,
	})
}

// --- Optional VictoriaMetrics / VictoriaLogs Telemetry (strictly typed queries) ---

func (s *Server) handleTelemetrySummary(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"vm_configured": s.cfg.VMEndpoint != "",
		"vl_configured": s.cfg.VLEndpoint != "",
		"vm_endpoint":   s.cfg.VMEndpoint,
		"vl_endpoint":   s.cfg.VLEndpoint,
	}
	if s.cfg.VMEndpoint != "" {
		const (
			lossExpr       = `clamp_min(1 - (sum by (agent, src, dst, probe, family) (rate(routesight_replies_received_total[1m])) / clamp_min(sum by (agent, src, dst, probe, family) (rate(routesight_packets_sent_total[1m])), 1e-9)), 0)`
			rttExpr        = `histogram_quantile(0.95, sum by (le, agent, src, dst, probe, family) (rate(routesight_rtt_seconds_bucket[1m])))`
			sampleRateExpr = `sum by (agent, src, dst, probe, family) (rate(routesight_packets_sent_total[1m]))`
			triggersExpr   = `sum by (agent, trigger_id) (increase(routesight_trigger_fires_total[5m]))`
		)
		loss, lossErr := s.queryVM(r.Context(), lossExpr)
		rtt, rttErr := s.queryVM(r.Context(), rttExpr)
		rates, rateErr := s.queryVM(r.Context(), sampleRateExpr)
		triggers, trigErr := s.queryVM(r.Context(), triggersExpr)
		out["loss_matrix"] = loss
		out["rtt_p95_matrix"] = rtt
		out["sample_rate_matrix"] = rates
		out["trigger_fires"] = triggers
		for _, err := range []error{lossErr, rttErr, rateErr, trigErr} {
			if err != nil {
				out["vm_error"] = err.Error()
				break
			}
		}
	}
	if s.cfg.VLEndpoint != "" {
		events, err := s.queryVL(r.Context(), `* | sort by (_time) desc | limit 60`)
		out["recent_events"] = events
		if err != nil {
			out["vl_error"] = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) queryVM(ctx context.Context, promQL string) (any, error) {
	base := strings.TrimRight(s.cfg.VMEndpoint, "/")
	u := fmt.Sprintf("%s/api/v1/query?query=%s", base, url.QueryEscape(promQL))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("vm HTTP %d: %s", resp.StatusCode, string(body))
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func (s *Server) queryVL(ctx context.Context, logsQL string) ([]map[string]any, error) {
	base := strings.TrimRight(s.cfg.VLEndpoint, "/")
	u := fmt.Sprintf("%s/select/logsql/query?query=%s", base, url.QueryEscape(logsQL))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("vl HTTP %d: %s", resp.StatusCode, string(body))
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

// --- Single-flight CP generation poller + SSE fan-out ---

func (s *Server) runPoller(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cpCli, _, _, _, _ := s.activeClients()
			pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			st, err := cpCli.GetStatus(pCtx, &v1.GetStatusRequest{})
			cancel()
			if err != nil || !strings.EqualFold(st.GetRaftState(), "Leader") {
				if len(s.peers) > 1 {
					s.selectActivePeer(ctx)
					cpCli, _, _, _, _ = s.activeClients()
					pCtx2, cancel2 := context.WithTimeout(ctx, 1500*time.Millisecond)
					st, err = cpCli.GetStatus(pCtx2, &v1.GetStatusRequest{})
					cancel2()
				}
				if err != nil {
					continue
				}
			}
			key := fmt.Sprintf("%s:%d:%d:%d:%d:%t",
				st.GetLeaderId(),
				st.GetMeshGeneration(),
				st.GetInventoryGeneration(),
				st.GetPskGeneration(),
				st.GetAppliedIndex(),
				st.GetSafeMode(),
			)
			s.sseMu.Lock()
			changed := s.lastGenKey != "" && s.lastGenKey != key
			s.lastGenKey = key
			s.sseMu.Unlock()
			if changed {
				s.broadcastSSE("state_changed")
			}
		}
	}
}

func (s *Server) broadcastSSE(event string) {
	payload, _ := json.Marshal(map[string]any{
		"event": event,
		"time":  time.Now().UTC().Format(time.RFC3339),
	})
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for ch := range s.sseClients {
		select {
		case ch <- string(payload):
		default:
		}
	}
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "streaming unsupported", nil)
		return
	}
	const maxSSEClients = 256
	ch := make(chan string, 8)
	s.sseMu.Lock()
	if len(s.sseClients) >= maxSSEClients {
		s.sseMu.Unlock()
		writeError(w, http.StatusTooManyRequests, "TOO_MANY_STREAMS", "maximum concurrent SSE streams reached", nil)
		return
	}
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, ch)
		s.sseMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprintf(w, "event: update\ndata: %s\n\n", msg)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// --- Static SPA handler ---

func (s *Server) spaHandler() http.Handler {
	if s.cfg.StaticFS == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "NOT_FOUND", "unknown API endpoint", nil)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><body style="font-family:system-ui;background:#0b101b;color:#e2e8f0;padding:2rem">
<h2>RouteSight UI BFF is running (API-only dev mode)</h2>
<p>Start the Vite dev server in <code>ui/</code> (<code>npm run dev</code>) or build with <code>make build-ui</code> to embed the SPA.</p>
</body></html>`)
		})
	}

	fileServer := http.FileServer(http.FS(s.cfg.StaticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "unknown API endpoint", nil)
			return
		}
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}
		if f, err := s.cfg.StaticFS.Open(clean); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// Fallback to index.html for client-side SPA routes.
		raw, err := fs.ReadFile(s.cfg.StaticFS, "index.html")
		if err != nil {
			http.Error(w, "UI assets not built", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
	})
}

// --- JSON & gRPC error helpers ---

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, httpCode int, reason, msg string, meta map[string]string) {
	writeJSON(w, httpCode, map[string]any{
		"error": map[string]any{
			"reason":   reason,
			"message":  msg,
			"metadata": meta,
		},
	})
}

func (s *Server) fetchParsedHostPolicy(ctx context.Context, cpCli v1.ControlPlaneClient) *config.HostPolicy {
	if cpCli == nil {
		return nil
	}
	hpResp, err := cpCli.GetHostPolicy(ctx, &v1.GetHostPolicyRequest{})
	if err != nil || len(hpResp.GetYamlBytes()) == 0 {
		return nil
	}
	hp, err := config.ParseHostPolicy(hpResp.GetYamlBytes())
	if err != nil {
		return nil
	}
	return hp
}

func writeGRPCError(w http.ResponseWriter, err error) {
	st, ok := status.FromError(err)
	if !ok {
		writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), nil)
		return
	}
	httpCode := http.StatusInternalServerError
	switch st.Code() {
	case codes.InvalidArgument:
		httpCode = http.StatusBadRequest
	case codes.Unauthenticated:
		httpCode = http.StatusUnauthorized
	case codes.PermissionDenied:
		httpCode = http.StatusForbidden
	case codes.NotFound:
		httpCode = http.StatusNotFound
	case codes.FailedPrecondition:
		httpCode = http.StatusConflict
	case codes.ResourceExhausted:
		httpCode = http.StatusTooManyRequests
	case codes.Unavailable:
		httpCode = http.StatusServiceUnavailable
	}
	reason := st.Code().String()
	var meta map[string]string
	for _, d := range st.Details() {
		switch det := d.(type) {
		case *errdetails.ErrorInfo:
			if det.GetReason() != "" {
				reason = det.GetReason()
			}
			if len(det.GetMetadata()) > 0 {
				meta = det.GetMetadata()
			}
		case *errdetails.PreconditionFailure:
			for _, v := range det.GetViolations() {
				if strings.EqualFold(v.GetType(), "CAPACITY_EXCEEDED") {
					reason = "CAPACITY_EXCEEDED"
					httpCode = http.StatusUnprocessableEntity
				}
			}
		}
	}
	if strings.EqualFold(reason, "CAPACITY_EXCEEDED") {
		httpCode = http.StatusUnprocessableEntity
	}
	writeError(w, httpCode, reason, st.Message(), meta)
}
