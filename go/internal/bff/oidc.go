package bff

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcTxnCookieName  = "routesight_ui_oidc_txn"
	oidcTxnTTL         = 10 * time.Minute
	oidcSessionMaxLife = 8 * time.Hour
)

// OIDCConfig configures standard OIDC Authorization Code + PKCE S256 login.
type OIDCConfig struct {
	IssuerURL     string
	ClientID      string
	ClientSecret  string // Optional for public PKCE clients; required for confidential clients
	RedirectURL   string // e.g. https://routesight.corp.example/api/v1/session/oidc/callback
	Scopes        []string
	GroupsClaim   string // default: "groups"
	UsernameClaim string // default: "email" (falls back to preferred_username, sub)
	CABundlePath  string // optional pinned CA PEM for private IdPs (Dex/Keycloak/Authentik)
}

type oidcTransaction struct {
	State        string    `json:"state"`
	Nonce        string    `json:"nonce"`
	CodeVerifier string    `json:"code_verifier"`
	RedirectTo   string    `json:"redirect_to"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type oidcIdentity struct {
	Username      string
	Email         string
	EmailVerified bool
	Groups        []string
}

type oidcClient struct {
	cfg       OIDCConfig
	http      *http.Client
	mu        sync.RWMutex
	provider  *oidc.Provider
	verifier  *oidc.IDTokenVerifier
	oauth2Cfg *oauth2.Config
}

func newOIDCClient(cfg OIDCConfig, httpClient *http.Client) (*oidcClient, error) {
	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return nil, errors.New("oidc requires --oidc-issuer-url")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("oidc requires --oidc-client-id")
	}
	if strings.TrimSpace(cfg.RedirectURL) == "" {
		return nil, errors.New("oidc requires --oidc-redirect-url")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, "groups"}
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "email"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &oidcClient{cfg: cfg, http: httpClient}, nil
}

func (o *oidcClient) ensureProvider(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, *oauth2.Config, error) {
	o.mu.RLock()
	if o.provider != nil && o.verifier != nil && o.oauth2Cfg != nil {
		p, v, oc := o.provider, o.verifier, o.oauth2Cfg
		o.mu.RUnlock()
		return p, v, oc, nil
	}
	o.mu.RUnlock()

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil && o.verifier != nil && o.oauth2Cfg != nil {
		return o.provider, o.verifier, o.oauth2Cfg, nil
	}

	oCtx := oidc.ClientContext(ctx, o.http)
	provider, err := oidc.NewProvider(oCtx, o.cfg.IssuerURL)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("oidc discovery %s: %w", o.cfg.IssuerURL, err)
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             o.cfg.ClientID,
		SupportedSigningAlgs: allowedAsymmetricAlgs,
	})
	oauth2Cfg := &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.cfg.ClientSecret,
		RedirectURL:  o.cfg.RedirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       o.cfg.Scopes,
	}

	o.provider = provider
	o.verifier = verifier
	o.oauth2Cfg = oauth2Cfg
	return o.provider, o.verifier, o.oauth2Cfg, nil
}

func randomURLToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sanitizeRelativeRedirect(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n\\") {
		return "/"
	}
	return raw
}

func (o *oidcClient) startAuth(ctx context.Context, redirectTo string) (authURL string, txn oidcTransaction, err error) {
	_, _, oauth2Cfg, err := o.ensureProvider(ctx)
	if err != nil {
		return "", oidcTransaction{}, err
	}
	state, err := randomURLToken(24)
	if err != nil {
		return "", oidcTransaction{}, err
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		return "", oidcTransaction{}, err
	}
	verifier := oauth2.GenerateVerifier()
	txn = oidcTransaction{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectTo:   sanitizeRelativeRedirect(redirectTo),
		ExpiresAt:    time.Now().Add(oidcTxnTTL),
	}

	authURL = oauth2Cfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
	)
	return authURL, txn, nil
}

func (o *oidcClient) exchangeAndVerify(ctx context.Context, code, returnedState string, txn oidcTransaction) (oidcIdentity, error) {
	if time.Now().After(txn.ExpiresAt) {
		return oidcIdentity{}, errors.New("oidc login transaction expired")
	}
	if subtle.ConstantTimeCompare([]byte(returnedState), []byte(txn.State)) != 1 {
		return oidcIdentity{}, errors.New("oidc state mismatch")
	}
	provider, verifier, oauth2Cfg, err := o.ensureProvider(ctx)
	if err != nil {
		return oidcIdentity{}, err
	}

	oCtx := oidc.ClientContext(ctx, o.http)
	tok, err := oauth2Cfg.Exchange(oCtx, code, oauth2.VerifierOption(txn.CodeVerifier))
	if err != nil {
		return oidcIdentity{}, fmt.Errorf("oidc token exchange: %w", err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return oidcIdentity{}, errors.New("oidc token response missing id_token")
	}
	if len(rawIDToken) > maxJWTBytes {
		return oidcIdentity{}, errors.New("id_token length out of bounds")
	}

	idToken, err := verifier.Verify(oCtx, rawIDToken)
	if err != nil {
		return oidcIdentity{}, fmt.Errorf("verify id_token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(txn.Nonce)) != 1 {
		return oidcIdentity{}, errors.New("id_token nonce mismatch")
	}
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(tok.AccessToken); err != nil {
			return oidcIdentity{}, fmt.Errorf("verify id_token at_hash: %w", err)
		}
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return oidcIdentity{}, fmt.Errorf("parse id_token claims: %w", err)
	}
	if err := verifyAuthorizedParty(idToken.Audience, claims, o.cfg.ClientID); err != nil {
		return oidcIdentity{}, fmt.Errorf("verify id_token: %w", err)
	}

	email := extractStringClaim(claims, "email")
	emailVerified := extractBoolClaim(claims, "email_verified")
	username := extractStringClaim(claims, o.cfg.UsernameClaim, "email", "preferred_username", "sub")
	groups := extractGroupsClaim(claims, o.cfg.GroupsClaim)

	// Optional UserInfo fetch if groups or email were omitted from the ID token.
	if (len(groups) == 0 || email == "") && tok.AccessToken != "" {
		if ui, uerr := provider.UserInfo(oCtx, oauth2.StaticTokenSource(tok)); uerr == nil {
			// OIDC Core §5.3.4: UserInfo sub MUST match ID token sub if present.
			if ui.Subject == "" || ui.Subject == idToken.Subject {
				var uiClaims map[string]any
				_ = ui.Claims(&uiClaims)
				if len(groups) == 0 {
					groups = extractGroupsClaim(uiClaims, o.cfg.GroupsClaim)
				}
				if email == "" && strings.TrimSpace(ui.Email) != "" {
					email = strings.TrimSpace(ui.Email)
					emailVerified = ui.EmailVerified
				} else if email != "" && strings.EqualFold(strings.TrimSpace(ui.Email), email) && ui.EmailVerified {
					emailVerified = true
				}
				if username == "" {
					username = extractStringClaim(uiClaims, o.cfg.UsernameClaim, "email", "preferred_username", "sub")
				}
			}
		}
	}
	if username == "" {
		return oidcIdentity{}, errors.New("oidc claims missing user identifier")
	}
	return oidcIdentity{
		Username:      username,
		Email:         email,
		EmailVerified: emailVerified,
		Groups:        groups,
	}, nil
}
