package auth

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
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

var oidExtensionSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// NormalizeSAN canonicalizes a typed SAN string ("dns:...", "uri:...", "email:...").
// Per docs/security-spec.md §Principals:
//   - dns: lowercased (trailing dot stripped)
//   - uri: exact raw IA5String bytes (never lowercased via url.Parse)
//   - email: domain part after '@' lowercased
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
		// Validate raw IA5String (ASCII 0x20..0x7E) containing a scheme separator ':'.
		if !strings.ContainsRune(val, ':') {
			return "", "", fmt.Errorf("invalid uri SAN %q: missing scheme", raw)
		}
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 || val[i] > 0x7e {
				return "", "", fmt.Errorf("invalid uri SAN %q: non-IA5String byte", raw)
			}
		}
		return SANURI, val, nil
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

// ExtractCertSANs extracts all normalized dns:, uri:, and email: SANs from a leaf cert
// in canonical order: DNS SANs, then raw ASN.1 IA5String URI SANs, then email SANs.
func ExtractCertSANs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	rawURIs := extractRawURISANs(cert)
	out := make([]string, 0, len(cert.DNSNames)+len(rawURIs)+len(cert.EmailAddresses))
	for _, d := range cert.DNSNames {
		if _, norm, err := NormalizeSAN("dns:" + d); err == nil {
			out = append(out, "dns:"+norm)
		}
	}
	for _, u := range rawURIs {
		if _, norm, err := NormalizeSAN("uri:" + u); err == nil {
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

// extractRawURISANs extracts raw IA5String URI SANs (tag 6) from the X.509 SAN extension
// when present, falling back to cert.URIs (for synthetic test certs built without Raw extensions).
func extractRawURISANs(cert *x509.Certificate) []string {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidExtensionSubjectAltName) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			break
		}
		var out []string
		rest := seq.Bytes
		for len(rest) > 0 {
			var v asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &v)
			if err != nil {
				break
			}
			// GeneralName uniformResourceIdentifier is context-specific tag 6 (IA5String).
			if v.Class == asn1.ClassContextSpecific && v.Tag == 6 {
				out = append(out, string(v.Bytes))
			}
		}
		return out
	}
	if len(cert.URIs) == 0 {
		return nil
	}
	out := make([]string, 0, len(cert.URIs))
	for _, u := range cert.URIs {
		if u != nil {
			out = append(out, u.String())
		}
	}
	return out
}

// CompiledTemplate matches normalized SANs using `{name}` capture syntax
// (capturing 1..64 characters of [A-Za-z0-9._-]).
type CompiledTemplate struct {
	Raw      string
	Type     SANType
	Pattern  string
	Role     Role
	Wildcard bool
	Prefix   string
	Suffix   string
}

const namePlaceholder = "{name}"

// CompileTemplate parses and validates a SAN matching template.
// Templates must contain `{name}` at most once; `*` wildcards are rejected
// (docs/security-spec.md §Principals).
func CompileTemplate(role Role, raw string) (CompiledTemplate, error) {
	if strings.ContainsRune(raw, '*') {
		return CompiledTemplate{}, fmt.Errorf("template %q uses disallowed '*' wildcard; use {name} placeholder", raw)
	}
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
	idx := strings.Index(val, namePlaceholder)
	if idx >= 0 {
		if strings.LastIndex(val, namePlaceholder) != idx {
			return CompiledTemplate{}, fmt.Errorf("template %q may contain at most one {name} placeholder", raw)
		}
		ct.Wildcard = true
		ct.Prefix = val[:idx]
		ct.Suffix = val[idx+len(namePlaceholder):]
	}
	return ct, nil
}

// Match checks whether a normalized "type:value" SAN matches this template and
// returns the captured `{name}` or exact pattern value.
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
		if !isCapturedChar(s[i]) {
			return false
		}
	}
	return true
}

func allCapturedChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isCapturedChar(s[i]) {
			return false
		}
	}
	return true
}

func isCapturedChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
}

// ErrNoPrincipal is returned when a cert's SANs match no configured template.
var ErrNoPrincipal = errors.New("no_principal")

// ErrAmbiguousPrincipal is returned when a cert's SANs match multiple distinct principals.
var ErrAmbiguousPrincipal = errors.New("ambiguous_principal")

// Matcher evaluates HostPolicy principal bindings (or a dedicated host_admin listener template).
type Matcher struct {
	templates []CompiledTemplate
}

// NewMatcher compiles HostPolicy principal bindings and verifies no two
// templates across roles (or distinct templates) overlap.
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
	if err := add(RoleAdmin, hp.Principals.EffectiveAdmins()); err != nil {
		return nil, err
	}
	if err := add(RoleInventory, hp.Principals.EffectiveInventory()); err != nil {
		return nil, err
	}
	if err := add(RoleOperator, hp.Principals.EffectiveOperators()); err != nil {
		return nil, err
	}
	if err := add(RoleAgent, hp.Principals.EffectiveAgents()); err != nil {
		return nil, err
	}

	// Reject any overlapping templates across roles (preventing ambiguous_principal lockouts).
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
	return &Matcher{templates: all}, nil
}

// NewHostAdminMatcher compiles a dedicated opt-in TCP HostAdmin listener's
// principal template (mapping exclusively to RoleHostAdmin).
func NewHostAdminMatcher(template string) (*Matcher, error) {
	ct, err := CompileTemplate(RoleHostAdmin, template)
	if err != nil {
		return nil, fmt.Errorf("host_admin_principal: %w", err)
	}
	return &Matcher{templates: []CompiledTemplate{ct}}, nil
}

// ResolveCert maps a verified leaf certificate to a unique (Role, identity, matchedSAN).
// Fails closed with ErrNoPrincipal or ErrAmbiguousPrincipal.
func (m *Matcher) ResolveCert(cert *x509.Certificate) (Role, string, string, error) {
	sans := ExtractCertSANs(cert)
	if len(sans) == 0 {
		return "", "", "", fmt.Errorf("%w: client certificate has no supported SANs", ErrNoPrincipal)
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
				return "", "", "", fmt.Errorf("%w: client certificate SANs match multiple principals (%s:%s and %s:%s)",
					ErrAmbiguousPrincipal, foundRole, foundID, tmpl.Role, id)
			}
			found = true
			foundRole = tmpl.Role
			foundID = id
			foundSAN = san
		}
	}
	if !found {
		return "", "", "", fmt.Errorf("%w: client certificate SANs %v matched no authorized principal", ErrNoPrincipal, sans)
	}
	return foundRole, foundID, foundSAN, nil
}

// templatesOverlap reports whether there exists any string that simultaneously matches
// both templates a and b with valid {name} captures in [A-Za-z0-9._-]{1,64}.
// Handles same-side containment AND cross-prefix/suffix overlap (e.g. a{name}bc vs ab{name}c).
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

	// Both templates have form Prefix + X + Suffix where X ∈ [A-Za-z0-9._-]{1,64}.
	// For any string S to match both, one prefix must be a prefix of the other,
	// and one suffix must be a suffix of the other.
	var pExtraA, pExtraB string
	switch {
	case strings.HasPrefix(b.Prefix, a.Prefix):
		pExtraA = b.Prefix[len(a.Prefix):] // must lie inside A's capture
	case strings.HasPrefix(a.Prefix, b.Prefix):
		pExtraB = a.Prefix[len(b.Prefix):] // must lie inside B's capture
	default:
		return false
	}
	var sExtraA, sExtraB string
	switch {
	case strings.HasSuffix(b.Suffix, a.Suffix):
		sExtraA = b.Suffix[:len(b.Suffix)-len(a.Suffix)] // must lie inside A's capture
	case strings.HasSuffix(a.Suffix, b.Suffix):
		sExtraB = a.Suffix[:len(a.Suffix)-len(b.Suffix)] // must lie inside B's capture
	default:
		return false
	}
	if !allCapturedChars(pExtraA) || !allCapturedChars(sExtraA) || !allCapturedChars(pExtraB) || !allCapturedChars(sExtraB) {
		return false
	}
	// Try witness string formed from longerPrefix + "x" + longerSuffix (or direct overlap when they meet).
	longerPrefix := a.Prefix
	if len(b.Prefix) > len(longerPrefix) {
		longerPrefix = b.Prefix
	}
	longerSuffix := a.Suffix
	if len(b.Suffix) > len(longerSuffix) {
		longerSuffix = b.Suffix
	}
	// Check witness with 1 filler byte between longerPrefix and longerSuffix.
	witness := string(a.Type) + ":" + longerPrefix + "x" + longerSuffix
	if _, okA := a.Match(witness); okA {
		if _, okB := b.Match(witness); okB {
			return true
		}
	}
	// Also check zero-filler witness (when longerPrefix + longerSuffix already leaves >= 1 byte in each capture).
	witness0 := string(a.Type) + ":" + longerPrefix + longerSuffix
	if _, okA := a.Match(witness0); okA {
		if _, okB := b.Match(witness0); okB {
			return true
		}
	}
	// Check overlapping boundary between longerPrefix and longerSuffix (e.g. a{name}bc vs ab{name}c with witness "abbc" or "abc").
	for overlap := 1; overlap <= len(longerPrefix) && overlap <= len(longerSuffix); overlap++ {
		if strings.HasSuffix(longerPrefix, longerSuffix[:overlap]) {
			w := string(a.Type) + ":" + longerPrefix + longerSuffix[overlap:]
			if _, okA := a.Match(w); okA {
				if _, okB := b.Match(w); okB {
					return true
				}
			}
		}
	}
	return false
}
