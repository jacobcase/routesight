package auth

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"

	"github.com/jacobcase/routesight/go/internal/config"
)

// SANType identifies a normalized SAN kind prefix.
type SANType string

const (
	SANDNS   SANType = "dns"
	SANURI   SANType = "uri"
	SANEmail SANType = "email"
)

// NormalizeSAN canonicalizes a typed SAN string ("dns:...", "uri:...", "email:...").
func NormalizeSAN(raw string) (SANType, string, error) {
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 {
		return "", "", fmt.Errorf("SAN %q must have prefix dns, uri, or email", raw)
	}
	typ := SANType(strings.ToLower(raw[:idx]))
	val := raw[idx+1:]
	if val == "" {
		return "", "", fmt.Errorf("SAN %q has empty value", raw)
	}
	switch typ {
	case SANDNS:
		v := strings.ToLower(strings.TrimSuffix(val, "."))
		return SANDNS, v, nil
	case SANURI:
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" {
			return "", "", fmt.Errorf("invalid uri SAN %q", raw)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return SANURI, u.String(), nil
	case SANEmail:
		at := strings.LastIndexByte(val, '@')
		if at <= 0 || at == len(val)-1 {
			return "", "", fmt.Errorf("invalid email SAN %q", raw)
		}
		return SANEmail, val[:at] + "@" + strings.ToLower(val[at+1:]), nil
	default:
		return "", "", fmt.Errorf("unsupported SAN prefix %q", raw[:idx])
	}
}

// ExtractCertSANs extracts all normalized dns:, uri:, and email: SANs from a leaf cert.
func ExtractCertSANs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	out := make([]string, 0, len(cert.DNSNames)+len(cert.URIs)+len(cert.EmailAddresses))
	for _, d := range cert.DNSNames {
		if _, norm, err := NormalizeSAN("dns:" + d); err == nil {
			out = append(out, "dns:"+norm)
		}
	}
	for _, u := range cert.URIs {
		if _, norm, err := NormalizeSAN("uri:" + u.String()); err == nil {
			out = append(out, "uri:"+norm)
		}
	}
	for _, e := range cert.EmailAddresses {
		if _, norm, err := NormalizeSAN("email:" + e); err == nil {
			out = append(out, "email:"+norm)
		}
	}
	return out
}

// CompiledTemplate matches normalized SANs (supporting a single '*' wildcard segment).
type CompiledTemplate struct {
	Raw      string
	Type     SANType
	Pattern  string
	Role     Role
	Wildcard bool
	Prefix   string
	Suffix   string
}

// CompileTemplate parses and validates a SAN matching template.
func CompileTemplate(role Role, raw string) (CompiledTemplate, error) {
	typ, val, err := NormalizeSAN(raw)
	if err != nil {
		return CompiledTemplate{}, err
	}
	ct := CompiledTemplate{
		Raw:     raw,
		Type:    typ,
		Pattern: val,
		Role:    role,
	}
	star := strings.IndexByte(val, '*')
	if star >= 0 {
		if strings.LastIndexByte(val, '*') != star {
			return CompiledTemplate{}, fmt.Errorf("template %q may contain at most one '*' wildcard", raw)
		}
		ct.Wildcard = true
		ct.Prefix = val[:star]
		ct.Suffix = val[star+1:]
	}
	return ct, nil
}

// Match checks whether a normalized "type:value" SAN matches this template and
// returns the captured wildcard or full identity.
func (c CompiledTemplate) Match(normalizedSAN string) (identity string, ok bool) {
	idx := strings.IndexByte(normalizedSAN, ':')
	if idx <= 0 {
		return "", false
	}
	if SANType(normalizedSAN[:idx]) != c.Type {
		return "", false
	}
	val := normalizedSAN[idx+1:]
	if !c.Wildcard {
		if val == c.Pattern {
			return val, true
		}
		return "", false
	}
	if len(val) <= len(c.Prefix)+len(c.Suffix) {
		return "", false
	}
	if !strings.HasPrefix(val, c.Prefix) || !strings.HasSuffix(val, c.Suffix) {
		return "", false
	}
	captured := val[len(c.Prefix) : len(val)-len(c.Suffix)]
	if !isValidCapturedID(captured) {
		return "", false
	}
	return captured, true
}

func isValidCapturedID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			return false
		}
	}
	return true
}

// Matcher evaluates HostPolicy principal bindings and agent allowlists.
type Matcher struct {
	templates      []CompiledTemplate
	agentAllowlist map[string]struct{}
}

// NewMatcher compiles HostPolicy principal bindings and verifies no two
// distinct roles have overlapping templates.
func NewMatcher(hp *config.HostPolicy) (*Matcher, error) {
	if hp == nil {
		return &Matcher{}, nil
	}
	var all []CompiledTemplate
	add := func(role Role, list []string) error {
		for _, raw := range list {
			ct, err := CompileTemplate(role, raw)
			if err != nil {
				return fmt.Errorf("principals.%s: %w", role, err)
			}
			all = append(all, ct)
		}
		return nil
	}
	if err := add(RoleAdmin, hp.Principals.Admins); err != nil {
		return nil, err
	}
	if err := add(RoleInventory, hp.Principals.Inventory); err != nil {
		return nil, err
	}
	if err := add(RoleOperator, hp.Principals.Operators); err != nil {
		return nil, err
	}
	if err := add(RoleAgent, hp.Principals.Agents); err != nil {
		return nil, err
	}

	// Reject cross-role overlapping templates.
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[i].Role == all[j].Role {
				continue
			}
			if templatesOverlap(all[i], all[j]) {
				return nil, fmt.Errorf("overlapping principal templates across roles %s (%q) and %s (%q)",
					all[i].Role, all[i].Raw, all[j].Role, all[j].Raw)
			}
		}
	}

	allow := make(map[string]struct{}, len(hp.AgentAllowlist))
	for _, a := range hp.AgentAllowlist {
		allow[a] = struct{}{}
	}
	return &Matcher{templates: all, agentAllowlist: allow}, nil
}

// ResolveCert maps a verified leaf certificate to a unique (Role, identity, matchedSAN).
// Fails closed if 0 roles match or >1 distinct roles match.
func (m *Matcher) ResolveCert(cert *x509.Certificate) (Role, string, string, error) {
	sans := ExtractCertSANs(cert)
	if len(sans) == 0 {
		return "", "", "", fmt.Errorf("client certificate has no supported SANs")
	}
	var (
		found     bool
		foundRole Role
		foundID   string
		foundSAN  string
	)
	for _, san := range sans {
		for _, tmpl := range m.templates {
			id, ok := tmpl.Match(san)
			if !ok {
				continue
			}
			if found && (tmpl.Role != foundRole || id != foundID) {
				return "", "", "", fmt.Errorf("client certificate SANs ambiguously match multiple principals (%s:%s and %s:%s)", foundRole, foundID, tmpl.Role, id)
			}
			found = true
			foundRole = tmpl.Role
			foundID = id
			foundSAN = san
		}
	}
	if !found {
		return "", "", "", fmt.Errorf("client certificate SANs %v matched no authorized principal", sans)
	}
	if foundRole == RoleAgent && len(m.agentAllowlist) > 0 {
		if _, ok := m.agentAllowlist[foundID]; !ok {
			if _, okSAN := m.agentAllowlist[foundSAN]; !okSAN {
				return "", "", "", fmt.Errorf("agent %q is not in host_policy.agent_allowlist", foundID)
			}
		}
	}
	return foundRole, foundID, foundSAN, nil
}

func templatesOverlap(a, b CompiledTemplate) bool {
	if a.Type != b.Type {
		return false
	}
	if !a.Wildcard && !b.Wildcard {
		return a.Pattern == b.Pattern
	}
	if !a.Wildcard {
		_, ok := b.Match(string(a.Type) + ":" + a.Pattern)
		return ok
	}
	if !b.Wildcard {
		_, ok := a.Match(string(b.Type) + ":" + b.Pattern)
		return ok
	}
	// Both have a single '*': check whether any valid [A-Za-z0-9._-]{1,64} capture
	// could simultaneously satisfy both templates.
	if strings.HasPrefix(a.Prefix, b.Prefix) && strings.HasSuffix(a.Suffix, b.Suffix) {
		extraPrefix := strings.TrimPrefix(a.Prefix, b.Prefix)
		extraSuffix := strings.TrimSuffix(a.Suffix, b.Suffix)
		if isValidCapturedID(extraPrefix + "x" + extraSuffix) {
			return true
		}
	}
	if strings.HasPrefix(b.Prefix, a.Prefix) && strings.HasSuffix(b.Suffix, a.Suffix) {
		extraPrefix := strings.TrimPrefix(b.Prefix, a.Prefix)
		extraSuffix := strings.TrimSuffix(b.Suffix, a.Suffix)
		if isValidCapturedID(extraPrefix + "x" + extraSuffix) {
			return true
		}
	}
	return false
}
