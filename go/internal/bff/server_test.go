package bff_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jacobcase/routesight/go/internal/bff"
	"github.com/jacobcase/routesight/go/internal/bff/static"
	"github.com/jacobcase/routesight/go/internal/cli/client"
)

func TestBFFEndToEndWithDemoCluster(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demo, err := bff.StartDemoCluster(ctx, "")
	if err != nil {
		t.Fatalf("StartDemoCluster: %v", err)
	}
	defer demo.Cleanup()

	srv, err := bff.New(bff.Config{
		ListenAddr:            "127.0.0.1:0",
		AllowInsecureLoopback: true,
		DemoMode:              true,
		AuthMode:              bff.AuthLoopback,
		Dial: client.DialOptions{
			Endpoint:        "unix://" + demo.AdminSock,
			HostAdminSocket: demo.AdminSock,
		},
		StaticFS: static.DistFS(),
	}, nil)
	if err != nil {
		t.Fatalf("bff.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	h := srv.Handler()

	// 1. Inspect full bbolt store (all 8 buckets, PSKs redacted).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/store", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store = %d: %s", rec.Code, rec.Body.String())
	}
	var storeResp struct {
		Source  string `json:"source"`
		Buckets []struct {
			Name     string `json:"name"`
			KeyCount uint32 `json:"key_count"`
			Entries  []struct {
				Key       string `json:"key"`
				ValueText string `json:"value_text"`
				Redacted  bool   `json:"redacted"`
			} `json:"entries"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &storeResp); err != nil {
		t.Fatalf("decode store response: %v", err)
	}
	if storeResp.Source != "host_admin_direct" {
		t.Fatalf("expected host_admin_direct, got %q", storeResp.Source)
	}
	if len(storeResp.Buckets) != 13 {
		t.Fatalf("expected 13 bbolt buckets, got %d", len(storeResp.Buckets))
	}
	for _, b := range storeResp.Buckets {
		if b.Name == "psks" {
			if len(b.Entries) == 0 {
				t.Fatal("expected at least 1 PSK entry in psks bucket")
			}
			for _, e := range b.Entries {
				if !e.Redacted || !strings.Contains(e.ValueText, "[REDACTED]") {
					t.Fatalf("expected PSK ciphertext to be redacted, got: %+v", e)
				}
			}
		}
		if b.Name == "key_check" {
			for _, e := range b.Entries {
				if !e.Redacted || !strings.Contains(e.ValueText, "[REDACTED]") {
					t.Fatalf("expected key_check ciphertext to be redacted, got: %+v", e)
				}
			}
		}
	}

	// 1b. Overview must return a non-nil compiled plan (proving HostPolicy egress_relaxable is applied).
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/overview = %d: %s", ovRec.Code, ovRec.Body.String())
	}
	var ovResp struct {
		Plan *bff.PlanSummaryDTO `json:"plan"`
	}
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ovResp); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ovResp.Plan == nil || ovResp.Plan.TotalInstances == 0 {
		t.Fatalf("expected non-empty compiled plan on overview, got %+v", ovResp.Plan)
	}

	// 2. CSRF protection must block POST without X-RouteSight-CSRF header.
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/triggers/validate", strings.NewReader(`{"condition":"loss_ratio(\"1m\") > 0.1"}`))
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF error, got %d", csrfRec.Code)
	}

	// 3. Trigger expression validator works with CSRF header.
	trReq := httptest.NewRequest(http.MethodPost, "/api/v1/triggers/validate", strings.NewReader(`{"condition":"loss_ratio(\"1m\") > 0.05 && consecutive_losses >= 2"}`))
	trReq.Header.Set("X-RouteSight-CSRF", "1")
	trRec := httptest.NewRecorder()
	h.ServeHTTP(trRec, trReq)
	if trRec.Code != http.StatusOK {
		t.Fatalf("trigger validate = %d: %s", trRec.Code, trRec.Body.String())
	}
	var trRes map[string]any
	_ = json.Unmarshal(trRec.Body.Bytes(), &trRes)
	if trRes["valid"] != true {
		t.Fatalf("expected trigger valid=true, got %+v", trRes)
	}

	// 4. Mesh round-trip via structured MeshDTO (add a probe + apply).
	meshGetRec := httptest.NewRecorder()
	h.ServeHTTP(meshGetRec, httptest.NewRequest(http.MethodGet, "/api/v1/mesh", nil))
	if meshGetRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/mesh = %d: %s", meshGetRec.Code, meshGetRec.Body.String())
	}
	var meshResp struct {
		Generation uint64       `json:"generation"`
		Mesh       *bff.MeshDTO `json:"mesh"`
	}
	if err := json.Unmarshal(meshGetRec.Body.Bytes(), &meshResp); err != nil {
		t.Fatalf("decode mesh: %v", err)
	}
	meshResp.Mesh.Probes["icmp_fast_canary"] = bff.ProbeDTO{
		Type:     "icmp",
		Interval: "500ms",
		Timeout:  "250ms",
	}
	applyPayload, _ := json.Marshal(map[string]any{
		"mesh":                meshResp.Mesh,
		"expected_generation": meshResp.Generation,
	})
	applyReq := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/apply", bytes.NewReader(applyPayload))
	applyReq.Header.Set("X-RouteSight-CSRF", "1")
	applyRec := httptest.NewRecorder()
	h.ServeHTTP(applyRec, applyReq)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/mesh/apply = %d: %s", applyRec.Code, applyRec.Body.String())
	}

	// 5. Egress explainer.
	egReq := httptest.NewRequest(http.MethodPost, "/api/v1/egress/explain", strings.NewReader(`{"addresses":["1.1.1.1","169.254.169.254","10.10.1.11"]}`))
	egReq.Header.Set("X-RouteSight-CSRF", "1")
	egRec := httptest.NewRecorder()
	h.ServeHTTP(egRec, egReq)
	if egRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/egress/explain = %d: %s", egRec.Code, egRec.Body.String())
	}

	// 6. Agent bundle inspection (keys strictly redacted).
	bndRec := httptest.NewRecorder()
	h.ServeHTTP(bndRec, httptest.NewRequest(http.MethodGet, "/api/v1/agents/iad-core-01/bundle", nil))
	if bndRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/agents/iad-core-01/bundle = %d: %s", bndRec.Code, bndRec.Body.String())
	}
	if strings.Contains(bndRec.Body.String(), `"pair_key":"`) {
		t.Fatalf("expected pair_key to be redacted from bundle response")
	}

	// 7. PSK rotation with audit reason.
	rotReq := httptest.NewRequest(http.MethodPost, "/api/v1/psks/rotate", strings.NewReader(`{"reason":"ui test rotation"}`))
	rotReq.Header.Set("X-RouteSight-CSRF", "1")
	rotRec := httptest.NewRecorder()
	h.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/psks/rotate = %d: %s", rotRec.Code, rotRec.Body.String())
	}

	// 8. Audit trail contains mutations.
	audRec := httptest.NewRecorder()
	h.ServeHTTP(audRec, httptest.NewRequest(http.MethodGet, "/api/v1/audit?limit=20", nil))
	if audRec.Code != http.StatusOK || !strings.Contains(audRec.Body.String(), "RotatePSK") {
		t.Fatalf("GET /api/v1/audit = %d: %s", audRec.Code, audRec.Body.String())
	}

	// 9. Embedded SPA index.html served at root.
	spaRec := httptest.NewRecorder()
	h.ServeHTTP(spaRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "RouteSight") {
		t.Fatalf("GET / = %d: %s", spaRec.Code, spaRec.Body.String())
	}
}

func TestBFFTokenAuthEnforcesRolesAndCookies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demo, err := bff.StartDemoCluster(ctx, "")
	if err != nil {
		t.Fatalf("StartDemoCluster: %v", err)
	}
	defer demo.Cleanup()

	srv, err := bff.New(bff.Config{
		ListenAddr:  "0.0.0.0:8080",
		AuthMode:    bff.AuthToken,
		AdminToken:  "super-secret-admin",
		ViewerToken: "super-secret-viewer",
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

	// Unauthenticated GET /api/v1/session must NOT leak cp_endpoint, cp_version, or host-admin topology.
	sessUnauth := httptest.NewRecorder()
	h.ServeHTTP(sessUnauth, httptest.NewRequest(http.MethodGet, "/api/v1/session", nil))
	if sessUnauth.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/session unauth = %d", sessUnauth.Code)
	}
	var sessBody struct {
		Authenticated bool   `json:"authenticated"`
		CPEndpoint    string `json:"cp_endpoint"`
		CPVersion     any    `json:"cp_version"`
		Capabilities  struct {
			HasHostAdmin bool `json:"has_host_admin"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(sessUnauth.Body.Bytes(), &sessBody); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if sessBody.Authenticated || sessBody.CPEndpoint != "" || sessBody.CPVersion != nil || sessBody.Capabilities.HasHostAdmin {
		t.Fatalf("unauthenticated /api/v1/session leaked CP metadata: %s", sessUnauth.Body.String())
	}

	// Unauthenticated request -> 401.
	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauth.Code)
	}

	// Login as viewer -> sets HttpOnly cookie, allowed GET, forbidden POST write.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/session/login", strings.NewReader(`{"token":"super-secret-viewer","username":"bob"}`))
	loginReq.Header.Set("X-RouteSight-CSRF", "1")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("viewer login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", cookies)
	}

	readReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	readReq.AddCookie(cookies[0])
	readRec := httptest.NewRecorder()
	h.ServeHTTP(readRec, readReq)
	if readRec.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/overview = %d", readRec.Code)
	}

	writeReq := httptest.NewRequest(http.MethodPost, "/api/v1/psks/rotate", strings.NewReader(`{"reason":"blocked"}`))
	writeReq.Header.Set("X-RouteSight-CSRF", "1")
	writeReq.AddCookie(cookies[0])
	writeRec := httptest.NewRecorder()
	h.ServeHTTP(writeRec, writeReq)
	if writeRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer write, got %d", writeRec.Code)
	}
}
