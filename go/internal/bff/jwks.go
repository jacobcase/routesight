package bff

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const maxJWTBytes = 64 << 10

// allowedAsymmetricAlgs is the closed asymmetric JWS algorithm allowlist passed to coreos/go-oidc.
// Strictly excludes "none" and symmetric HS* algorithms to prevent alg-confusion attacks.
var allowedAsymmetricAlgs = []string{
	oidc.RS256,
	oidc.RS384,
	oidc.RS512,
	oidc.PS256,
	oidc.PS384,
	oidc.PS512,
	oidc.ES256,
	oidc.ES384,
	oidc.ES512,
	oidc.EdDSA,
}

// jwksVerifier wraps coreos/go-oidc's RemoteKeySet and IDTokenVerifier to verify
// compact asymmetric JWS JWTs (used by ForwardAuth proxy JWT assertion mode).
type jwksVerifier struct {
	verifier *oidc.IDTokenVerifier
	audience string
}

func newJWKSVerifier(jwksURL, issuer, audience string, client *http.Client) *jwksVerifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	keySet := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), jwksURL)
	verifier := oidc.NewVerifier(issuer, keySet, &oidc.Config{
		ClientID:             audience,
		SkipClientIDCheck:    audience == "",
		SkipIssuerCheck:      issuer == "",
		SupportedSigningAlgs: allowedAsymmetricAlgs,
	})
	return &jwksVerifier{
		verifier: verifier,
		audience: audience,
	}
}

// verifyJWT verifies a compact JWS JWT against the remote JWKS endpoint with strict
// asymmetric alg allowlisting, mandatory exp/nbf, optional iss/aud, and multi-audience azp checks.
func (v *jwksVerifier) verifyJWT(ctx context.Context, rawToken string) (map[string]any, error) {
	if len(rawToken) == 0 || len(rawToken) > maxJWTBytes {
		return nil, errors.New("jwt length out of bounds")
	}
	tok, err := v.verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, fmt.Errorf("verify jwt: %w", err)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, fmt.Errorf("parse jwt claims: %w", err)
	}
	if err := verifyAuthorizedParty(tok.Audience, claims, v.audience); err != nil {
		return nil, err
	}
	return claims, nil
}

// verifyAuthorizedParty enforces OIDC Core §3.1.3.7 azp rules:
// - When a token contains multiple audiences, azp MUST be present and equal expected.
// - When azp is present on any token, it MUST equal expected.
func verifyAuthorizedParty(audiences []string, claims map[string]any, expected string) error {
	if expected == "" {
		return nil
	}
	azp, _ := claims["azp"].(string)
	if len(audiences) > 1 {
		if azp == "" {
			return errors.New("multi-audience jwt missing required azp claim")
		}
		if azp != expected {
			return fmt.Errorf("jwt azp %q does not match expected %q", azp, expected)
		}
	} else if azp != "" && azp != expected {
		return fmt.Errorf("jwt azp %q does not match expected %q", azp, expected)
	}
	return nil
}

func extractStringClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if s, ok := claims[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func extractBoolClaim(claims map[string]any, key string) bool {
	v, ok := claims[key]
	if !ok || v == nil {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(strings.TrimSpace(b), "true")
	default:
		return false
	}
}

func extractGroupsClaim(claims map[string]any, claimName string) []string {
	if claimName == "" {
		claimName = "groups"
	}
	raw, ok := claims[claimName]
	if !ok || raw == nil {
		return nil
	}
	var out []string
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case string:
		for _, part := range strings.Split(v, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
