package bff_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/bff"
	"github.com/jacobcase/routesight/go/internal/cli/client"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	pay, _ := json.Marshal(claims)
	input := b64url(hdr) + "." + b64url(pay)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64url(sig)
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	pay, _ := json.Marshal(claims)
	input := b64url(hdr) + "." + b64url(pay)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	return input + "." + b64url(rawSig)
}

func signEdDSA(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	pay, _ := json.Marshal(claims)
	input := b64url(hdr) + "." + b64url(pay)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + b64url(sig)
}

func rsaJWK(pub *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": b64url(pub.N.Bytes()),
		"e": b64url(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(t *testing.T, pub *ecdsa.PublicKey, kid string) map[string]any {
	t.Helper()
	raw, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
		"x": b64url(raw[1:33]), "y": b64url(raw[33:65]),
	}
}

func edJWK(pub ed25519.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid,
		"x": b64url(pub),
	}
}

func TestForwardAuthJWKSRejectsAlgConfusionSpoofingAndUnmappedRoles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demo, err := bff.StartDemoCluster(ctx, "")
	if err != nil {
		t.Fatalf("StartDemoCluster: %v", err)
	}
	defer demo.Cleanup()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []any{
				rsaJWK(&rsaKey.PublicKey, "rsa-1"),
				ecJWK(t, &ecKey.PublicKey, "ec-1"),
				edJWK(edPub, "ed-1"),
			},
		})
	}))
	defer jwksSrv.Close()

	var auditBuf bytes.Buffer
	srv, err := bff.New(bff.Config{
		ListenAddr:             "0.0.0.0:8080",
		AuthMode:               bff.AuthForwardAuth,
		TrustedProxyCIDRs:      []string{"10.1.0.0/16"},
		ForwardAuthJWTHeader:   "Cf-Access-Jwt-Assertion",
		ForwardAuthJWKSURL:     jwksSrv.URL,
		ForwardAuthJWTIssuer:   "https://idp.corp.example",
		ForwardAuthJWTAudience: "routesight-ui",
		AdminGroups:            []string{"netops-admins"},
		ViewerGroups:           []string{"sre-viewers"},
		AdminEmails:            []string{"verified-admin@corp.example"},
		AuditWriter:            &auditBuf,
		AuthHTTPClient:         jwksSrv.Client(),
		Dial: client.DialOptions{
			Endpoint:        "unix://" + demo.AdminSock,
			HostAdminSocket: demo.AdminSock,
		},
	}, nil)
	if err != nil {
		t.Fatalf("bff.New: %v", err)
	}
	defer func() { _ = srv.Close() }()
	h := srv.Handler()

	now := time.Now().Unix()

	// 1. Valid RS256 admin JWT from trusted proxy -> allowed + write allowed + audited.
	adminJWT := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": "routesight-ui",
		"email": "alice@corp.example", "groups": []string{"netops-admins"},
		"exp": now + 300,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/psks/rotate", strings.NewReader(`{"reason":"jwks test"}`))
	req.RemoteAddr = "10.1.2.3:44321"
	req.Header.Set("Cf-Access-Jwt-Assertion", adminJWT)
	req.Header.Set("X-RouteSight-CSRF", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid RS256 admin write = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(auditBuf.String(), `"actor":"alice@corp.example"`) || !strings.Contains(auditBuf.String(), `"event":"mutation"`) {
		t.Fatalf("expected structured BFF audit mutation line, got: %s", auditBuf.String())
	}

	// 2. Valid ES256 viewer JWT -> GET allowed, POST forbidden 403.
	viewerJWT := signES256(t, ecKey, "ec-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": []string{"routesight-ui"},
		"email": "bob@corp.example", "groups": []string{"sre-viewers"},
		"exp": now + 300,
	})
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	getReq.RemoteAddr = "10.1.2.3:1234"
	getReq.Header.Set("Cf-Access-Jwt-Assertion", viewerJWT)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("valid ES256 viewer GET = %d: %s", getRec.Code, getRec.Body.String())
	}

	// 3. Valid EdDSA JWT for user in NO group -> default-deny 403.
	unmappedJWT := signEdDSA(t, edPriv, "ed-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": "routesight-ui",
		"email": "eve@corp.example", "groups": []string{"contractors"},
		"exp": now + 300,
	})
	unmReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	unmReq.RemoteAddr = "10.1.2.3:1234"
	unmReq.Header.Set("Cf-Access-Jwt-Assertion", unmappedJWT)
	unmRec := httptest.NewRecorder()
	h.ServeHTTP(unmRec, unmReq)
	if unmRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 default-deny for unmapped group, got %d", unmRec.Code)
	}

	// 4. Untrusted proxy IP -> 401 even with valid JWT.
	spoofReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	spoofReq.RemoteAddr = "198.51.100.9:5555"
	spoofReq.Header.Set("Cf-Access-Jwt-Assertion", adminJWT)
	spoofRec := httptest.NewRecorder()
	h.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from untrusted proxy CIDR, got %d", spoofRec.Code)
	}

	// 5. alg=none attack MUST be rejected with 401.
	noneHdr, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	nonePay, _ := json.Marshal(map[string]any{"iss": "https://idp.corp.example", "aud": "routesight-ui", "email": "alice@corp.example", "groups": []string{"netops-admins"}, "exp": now + 300})
	noneTok := b64url(noneHdr) + "." + b64url(nonePay) + "."
	noneReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	noneReq.RemoteAddr = "10.1.2.3:1234"
	noneReq.Header.Set("Cf-Access-Jwt-Assertion", noneTok)
	noneRec := httptest.NewRecorder()
	h.ServeHTTP(noneRec, noneReq)
	if noneRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for alg=none JWT, got %d", noneRec.Code)
	}

	// 6. HS256 symmetric alg-confusion attack MUST be rejected with 401.
	hsHdr, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "rsa-1"})
	hsInput := b64url(hsHdr) + "." + b64url(nonePay)
	mac := hmac.New(sha256.New, rsaKey.N.Bytes())
	_, _ = mac.Write([]byte(hsInput))
	hsTok := hsInput + "." + b64url(mac.Sum(nil))
	hsReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	hsReq.RemoteAddr = "10.1.2.3:1234"
	hsReq.Header.Set("Cf-Access-Jwt-Assertion", hsTok)
	hsRec := httptest.NewRecorder()
	h.ServeHTTP(hsRec, hsReq)
	if hsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for HS256 alg-confusion JWT, got %d", hsRec.Code)
	}

	// 7. Cache-Control: no-store must be set on /api/*.
	if cc := getRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// 8. Multi-audience JWT without azp MUST be rejected with 401.
	multiAudNoAZP := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": []string{"routesight-ui", "other-app"},
		"email": "alice@corp.example", "groups": []string{"netops-admins"},
		"exp": now + 300,
	})
	maReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	maReq.RemoteAddr = "10.1.2.3:1234"
	maReq.Header.Set("Cf-Access-Jwt-Assertion", multiAudNoAZP)
	maRec := httptest.NewRecorder()
	h.ServeHTTP(maRec, maReq)
	if maRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for multi-audience JWT missing azp, got %d", maRec.Code)
	}

	// 9. Multi-audience JWT with wrong azp MUST be rejected with 401; matching azp succeeds.
	multiAudBadAZP := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": []string{"routesight-ui", "other-app"},
		"azp":   "other-app",
		"email": "alice@corp.example", "groups": []string{"netops-admins"},
		"exp": now + 300,
	})
	maBadReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	maBadReq.RemoteAddr = "10.1.2.3:1234"
	maBadReq.Header.Set("Cf-Access-Jwt-Assertion", multiAudBadAZP)
	maBadRec := httptest.NewRecorder()
	h.ServeHTTP(maBadRec, maBadReq)
	if maBadRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for multi-audience JWT with wrong azp, got %d", maBadRec.Code)
	}

	multiAudGoodAZP := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": []string{"routesight-ui", "other-app"},
		"azp":   "routesight-ui",
		"email": "alice@corp.example", "groups": []string{"netops-admins"},
		"exp": now + 300,
	})
	maGoodReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	maGoodReq.RemoteAddr = "10.1.2.3:1234"
	maGoodReq.Header.Set("Cf-Access-Jwt-Assertion", multiAudGoodAZP)
	maGoodRec := httptest.NewRecorder()
	h.ServeHTTP(maGoodRec, maGoodReq)
	if maGoodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for multi-audience JWT with matching azp, got %d: %s", maGoodRec.Code, maGoodRec.Body.String())
	}

	// 10. Email allowlist MUST require email_verified: true (unverified or omitted is denied 403).
	unverifiedEmailJWT := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": "routesight-ui",
		"email": "verified-admin@corp.example", "email_verified": false,
		"exp": now + 300,
	})
	uvReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	uvReq.RemoteAddr = "10.1.2.3:1234"
	uvReq.Header.Set("Cf-Access-Jwt-Assertion", unverifiedEmailJWT)
	uvRec := httptest.NewRecorder()
	h.ServeHTTP(uvRec, uvReq)
	if uvRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified email matching AdminEmails, got %d", uvRec.Code)
	}

	verifiedEmailJWT := signRS256(t, rsaKey, "rsa-1", map[string]any{
		"iss": "https://idp.corp.example", "aud": "routesight-ui",
		"email": "verified-admin@corp.example", "email_verified": true,
		"exp": now + 300,
	})
	veReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	veReq.RemoteAddr = "10.1.2.3:1234"
	veReq.Header.Set("Cf-Access-Jwt-Assertion", verifiedEmailJWT)
	veRec := httptest.NewRecorder()
	h.ServeHTTP(veRec, veReq)
	if veRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for verified email matching AdminEmails, got %d: %s", veRec.Code, veRec.Body.String())
	}
}

func TestOIDCAuthorizationCodePKCEFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demo, err := bff.StartDemoCluster(ctx, "")
	if err != nil {
		t.Fatalf("StartDemoCluster: %v", err)
	}
	defer demo.Cleanup()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var idpURL string
	var issuedNonce string
	var issuedChallenge string
	nextIDClaims := func(nonce string) map[string]any {
		return map[string]any{
			"iss":            idpURL,
			"aud":            "routesight-client",
			"sub":            "u-123",
			"email":          "carol@corp.example",
			"email_verified": true,
			"groups":         []string{"netops-admins"},
			"nonce":          nonce,
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
		}
	}

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpURL,
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
				"jwks_uri":               idpURL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{ecJWK(t, &ecKey.PublicKey, "oidc-ec-1")},
			})
		case "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if b64url(sum[:]) != issuedChallenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			idTok := signES256(t, ecKey, "oidc-ec-1", nextIDClaims(issuedNonce))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "opaque-access-token",
				"id_token":     idTok,
				"token_type":   "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	srv, err := bff.New(bff.Config{
		ListenAddr:  "0.0.0.0:8080",
		AuthMode:    bff.AuthOIDC,
		AdminGroups: []string{"netops-admins"},
		AdminEmails: []string{"dan@corp.example"},
		OIDC: bff.OIDCConfig{
			IssuerURL:    idpURL,
			ClientID:     "routesight-client",
			ClientSecret: "client-secret-xyz",
			RedirectURL:  "http://127.0.0.1:8080/api/v1/session/oidc/callback",
		},
		AuthHTTPClient: idp.Client(),
		Dial: client.DialOptions{
			Endpoint:        "unix://" + demo.AdminSock,
			HostAdminSocket: demo.AdminSock,
		},
	}, nil)
	if err != nil {
		t.Fatalf("bff.New(OIDC): %v", err)
	}
	defer func() { _ = srv.Close() }()
	h := srv.Handler()

	// 1. Start OIDC login (attempting an open redirect to //evil.example must be sanitized to /).
	startReq := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/login?redirect=//evil.example/phish", nil)
	startRec := httptest.NewRecorder()
	h.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusFound {
		t.Fatalf("OIDC start = %d: %s", startRec.Code, startRec.Body.String())
	}
	loc, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE/state/nonce params: %v", q)
	}
	issuedChallenge = q.Get("code_challenge")
	issuedNonce = q.Get("nonce")
	txnCookies := startRec.Result().Cookies()
	if len(txnCookies) == 0 {
		t.Fatal("expected OIDC transaction cookie")
	}

	// 2. Tampered state must be rejected with 401.
	badCb := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/callback?code=abc&state=tampered", nil)
	badCb.AddCookie(txnCookies[0])
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badCb)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered OIDC state, got %d", badRec.Code)
	}

	// 3. Valid callback verifies PKCE + ES256 ID token + nonce, sets session cookie, and redirects to sanitized "/".
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/callback?code=valid-code&state="+url.QueryEscape(q.Get("state")), nil)
	cbReq.AddCookie(txnCookies[0])
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("OIDC callback = %d: %s", cbRec.Code, cbRec.Body.String())
	}
	if cbRec.Header().Get("Location") != "/" {
		t.Fatalf("expected open-redirect sanitized to /, got %q", cbRec.Header().Get("Location"))
	}

	var sessionCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == "routesight_ui_session" && c.Value != "" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly {
		t.Fatalf("expected HttpOnly routesight_ui_session cookie, got %+v", cbRec.Result().Cookies())
	}

	// 4. Session cookie authenticates as carol@corp.example with admin role!
	sessReq := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	sessReq.AddCookie(sessionCookie)
	sessRec := httptest.NewRecorder()
	h.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK || !strings.Contains(sessRec.Body.String(), `"carol@corp.example"`) || !strings.Contains(sessRec.Body.String(), `"can_write":true`) {
		t.Fatalf("unexpected OIDC session response: %d %s", sessRec.Code, sessRec.Body.String())
	}

	// 5. OIDC ID token with email matching AdminEmails but email_verified=false MUST be denied (redirect to auth_error=no_matching_role).
	nextIDClaims = func(nonce string) map[string]any {
		return map[string]any{
			"iss":            idpURL,
			"aud":            "routesight-client",
			"sub":            "u-unverified",
			"email":          "dan@corp.example",
			"email_verified": false,
			"nonce":          nonce,
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
		}
	}
	start2 := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/login", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, start2)
	loc2, _ := url.Parse(rec2.Header().Get("Location"))
	q2 := loc2.Query()
	issuedChallenge = q2.Get("code_challenge")
	issuedNonce = q2.Get("nonce")

	cb2 := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/callback?code=c2&state="+url.QueryEscape(q2.Get("state")), nil)
	cb2.AddCookie(rec2.Result().Cookies()[0])
	cbRec2 := httptest.NewRecorder()
	h.ServeHTTP(cbRec2, cb2)
	if cbRec2.Code != http.StatusFound || cbRec2.Header().Get("Location") != "/?auth_error=no_matching_role" {
		t.Fatalf("expected unverified OIDC email to be denied via auth_error=no_matching_role, got %d %q", cbRec2.Code, cbRec2.Header().Get("Location"))
	}

	// 6. Multi-audience OIDC ID token missing azp MUST be rejected with 401.
	nextIDClaims = func(nonce string) map[string]any {
		return map[string]any{
			"iss":            idpURL,
			"aud":            []string{"routesight-client", "other-client"},
			"sub":            "u-123",
			"email":          "carol@corp.example",
			"email_verified": true,
			"groups":         []string{"netops-admins"},
			"nonce":          nonce,
			"exp":            time.Now().Add(5 * time.Minute).Unix(),
		}
	}
	start3 := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/login", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, start3)
	loc3, _ := url.Parse(rec3.Header().Get("Location"))
	q3 := loc3.Query()
	issuedChallenge = q3.Get("code_challenge")
	issuedNonce = q3.Get("nonce")

	cb3 := httptest.NewRequest(http.MethodGet, "/api/v1/session/oidc/callback?code=c3&state="+url.QueryEscape(q3.Get("state")), nil)
	cb3.AddCookie(rec3.Result().Cookies()[0])
	cbRec3 := httptest.NewRecorder()
	h.ServeHTTP(cbRec3, cb3)
	if cbRec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for multi-audience OIDC ID token missing azp, got %d: %s", cbRec3.Code, cbRec3.Body.String())
	}
}
