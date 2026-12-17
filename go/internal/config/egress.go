package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
)

// BuiltinDefaultDenySets lists the 7 built-in default-deny Address Sets
// (docs/security-spec.md §Egress policy).
var BuiltinDefaultDenySets = map[string][]string{
	"@cloud_metadata": {"168.63.129.16/32", "169.254.169.254/32", "100.100.100.200/32", "fd00:ec2::254/128"},
	"@loopback":       {"127.0.0.0/8", "::1/128"},
	"@link-local":     {"169.254.0.0/16", "fe80::/10"},
	"@rfc1918":        {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
	"@cgnat":          {"100.64.0.0/10"},
	"@ula":            {"fc00::/7", "64:ff9b:1::/48"},
	"@multicast":      {"224.0.0.0/4", "ff00::/8"},
	"@reserved":       {"0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::/96", "::ffff:0:0:0/96", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16"},
}

// BuiltinAllSet expands @all strictly to all IPv4 and IPv6 addresses.
var BuiltinAllSet = []string{"0.0.0.0/0", "::/0"}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUsePrefix  = netip.MustParsePrefix("64:ff9b:1::/48")
)

// EgressRuleEntry tracks a resolved CIDR prefix and its human-readable provenance.
type EgressRuleEntry struct {
	Prefix netip.Prefix
	Source string // e.g. "@link-local", "allow:corp-edge", or literal CIDR
}

// EgressDecision is the structured explanation returned by EgressEvaluator.Explain.
type EgressDecision struct {
	Allowed       bool   `json:"allowed"`
	Layer         int    `json:"layer"`          // 0=invalid, 1=default-deny, 2=explicit-deny, 3=allow, 4=default-drop
	Rule          string `json:"rule"`           // provenance name
	MatchedPrefix string `json:"matched_prefix"` // CIDR that matched (empty if default-drop)
	EmbeddedIPv4  string `json:"embedded_ipv4,omitempty"`
	Reason        string `json:"reason"`
}

// EgressEvaluator evaluates target IPs through Layers 0 -> 1 -> 2 -> 3 with
// dual IPv4-in-IPv6 checking (::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48).
type EgressEvaluator struct {
	defaultDenySets map[string]*netipx.IPSet
	defaultDenyOrd  []string
	excludeSet      *netipx.IPSet
	excludeEntries  []EgressRuleEntry
	denySet         *netipx.IPSet
	denyEntries     []EgressRuleEntry
	allowSet        *netipx.IPSet
	allowEntries    []EgressRuleEntry
	hasAllowList    bool
}

// NewEgressEvaluator compiles AddressSets and EgressPolicy into an immutable evaluator.
func NewEgressEvaluator(policy EgressPolicy, addrSets map[string][]string) (*EgressEvaluator, error) {
	ev := &EgressEvaluator{
		defaultDenySets: make(map[string]*netipx.IPSet, len(BuiltinDefaultDenySets)),
	}
	names := make([]string, 0, len(BuiltinDefaultDenySets))
	for k := range BuiltinDefaultDenySets {
		names = append(names, k)
	}
	slices.Sort(names)
	ev.defaultDenyOrd = names

	for _, name := range names {
		var b netipx.IPSetBuilder
		for _, cidr := range BuiltinDefaultDenySets[name] {
			p, err := parsePrefixOrAddr(cidr)
			if err != nil {
				return nil, fmt.Errorf("builtin set %s: %w", name, err)
			}
			b.AddPrefix(p)
		}
		s, err := b.IPSet()
		if err != nil {
			return nil, err
		}
		ev.defaultDenySets[name] = s
	}

	var err error
	if ev.excludeSet, ev.excludeEntries, err = compileRuleList(policy.DenylistExclude, addrSets, "egress_denylist_exclude"); err != nil {
		return nil, err
	}
	if ev.denySet, ev.denyEntries, err = compileRuleList(policy.Deny, addrSets, "deny"); err != nil {
		return nil, err
	}
	if ev.allowSet, ev.allowEntries, err = compileRuleList(policy.Allow, addrSets, "allow"); err != nil {
		return nil, err
	}
	ev.hasAllowList = len(policy.Allow) > 0
	return ev, nil
}

const maxExpandedPrefixes = 65536

func compileRuleList(items []string, addrSets map[string][]string, label string) (*netipx.IPSet, []EgressRuleEntry, error) {
	var b netipx.IPSetBuilder
	var entries []EgressRuleEntry
	memo := make(map[string][]netip.Prefix)
	total := 0
	for _, item := range items {
		visiting := make(map[string]bool)
		resolved, err := resolveAddressToken(item, addrSets, 0, visiting, memo, &total)
		if err != nil {
			return nil, nil, fmt.Errorf("egress_policy.%s %q: %w", label, item, err)
		}
		for _, p := range resolved {
			b.AddPrefix(p)
			entries = append(entries, EgressRuleEntry{Prefix: p, Source: item})
		}
	}
	s, err := b.IPSet()
	if err != nil {
		return nil, nil, err
	}
	return s, entries, nil
}

func resolveAddressToken(tok string, addrSets map[string][]string, depth int, visiting map[string]bool, memo map[string][]netip.Prefix, total *int) ([]netip.Prefix, error) {
	if depth > 8 {
		return nil, fmt.Errorf("address set nesting exceeds depth 8 at %q", tok)
	}
	if cached, ok := memo[tok]; ok {
		*total += len(cached)
		if *total > maxExpandedPrefixes {
			return nil, fmt.Errorf("expanded address set exceeds %d prefix cap", maxExpandedPrefixes)
		}
		return cached, nil
	}
	if tok == "@all" {
		out := make([]netip.Prefix, 0, len(BuiltinAllSet))
		for _, c := range BuiltinAllSet {
			out = append(out, netip.MustParsePrefix(c))
		}
		*total += len(out)
		return out, nil
	}
	if cidrs, ok := BuiltinDefaultDenySets[tok]; ok {
		out := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			out = append(out, netip.MustParsePrefix(c))
		}
		*total += len(out)
		return out, nil
	}
	if strings.HasPrefix(tok, "@") {
		if visiting[tok] {
			return nil, fmt.Errorf("cycle detected in address set %q", tok)
		}
		name := strings.TrimPrefix(tok, "@")
		members, ok := addrSets[name]
		if !ok {
			return nil, fmt.Errorf("unknown address set %q", tok)
		}
		visiting[tok] = true
		var out []netip.Prefix
		for _, m := range members {
			sub, err := resolveAddressToken(m, addrSets, depth+1, visiting, memo, total)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			if len(out) > maxExpandedPrefixes || *total > maxExpandedPrefixes {
				return nil, fmt.Errorf("expanded address set exceeds %d prefix cap", maxExpandedPrefixes)
			}
		}
		delete(visiting, tok)
		memo[tok] = out
		return out, nil
	}
	p, err := parsePrefixOrAddr(tok)
	if err != nil {
		return nil, err
	}
	*total++
	if *total > maxExpandedPrefixes {
		return nil, fmt.Errorf("expanded address set exceeds %d prefix cap", maxExpandedPrefixes)
	}
	return []netip.Prefix{p}, nil
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.ContainsRune(s, '%') {
		return netip.Prefix{}, fmt.Errorf("zoned IPv6 %q is forbidden", s)
	}
	if strings.ContainsRune(s, '/') {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("zoned IPv6 %q is forbidden", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Allow reports whether addr is permitted by the egress policy.
func (e *EgressEvaluator) Allow(addr netip.Addr) bool {
	return e.Explain(addr).Allowed
}

// Explain evaluates addr (and any embedded IPv4 address for IPv4-mapped / NAT64 /
// RFC 8215 addresses) across Layers 0..3 and returns the decisive match.
func (e *EgressEvaluator) Explain(addr netip.Addr) EgressDecision {
	if !addr.IsValid() || addr.Zone() != "" {
		return EgressDecision{
			Allowed: false,
			Layer:   0,
			Rule:    "invalid_or_zoned",
			Reason:  "address is invalid or contains an IPv6 zone identifier",
		}
	}

	// Collect primary address + any embedded IPv4 representations.
	candidates := extractEmbeddedIPv4(addr)

	// Layer 1: Default-deny sets minus egress_denylist_exclude.
	// Every candidate (original + embedded IPv4) must pass Layer 1.
	if dec, denied := e.checkDefaultDeny(addr, ""); denied {
		return dec
	}
	for _, emb := range candidates {
		if dec, denied := e.checkDefaultDeny(emb, emb.String()); denied {
			return dec
		}
	}

	// Layer 2: Explicit egress_policy.deny (also checked on embedded IPv4).
	if dec, denied := e.checkExplicitDeny(addr, ""); denied {
		return dec
	}
	for _, emb := range candidates {
		if dec, denied := e.checkExplicitDeny(emb, emb.String()); denied {
			return dec
		}
	}

	// Layer 3: Explicit egress_policy.allow (when empty, non-denied addresses are allowed).
	if !e.hasAllowList {
		return EgressDecision{
			Allowed: true,
			Layer:   3,
			Rule:    "default_allow_non_denied",
			Reason:  "no explicit allowlist configured; address passed default-deny and explicit-deny",
		}
	}
	// For IPv4-mapped IPv6 (::ffff:0:0/96), require the unmapped IPv4 address to match allowSet
	// so an IPv6-only allow: ["::/0"] cannot silently authorize arbitrary IPv4 targets.
	if addr.Is4In6() {
		unmapped := addr.Unmap()
		if e.allowSet.Contains(unmapped) {
			p, src := findMatchingEntry(e.allowEntries, unmapped)
			return EgressDecision{
				Allowed:       true,
				Layer:         3,
				Rule:          src,
				MatchedPrefix: p,
				EmbeddedIPv4:  unmapped.String(),
				Reason:        "IPv4-mapped address matched egress_policy.allow",
			}
		}
		return EgressDecision{
			Allowed:      false,
			Layer:        4,
			Rule:         "implicit_deny",
			EmbeddedIPv4: unmapped.String(),
			Reason:       "IPv4-mapped address did not match any IPv4 egress_policy.allow rule",
		}
	}
	if e.allowSet.Contains(addr) {
		p, src := findMatchingEntry(e.allowEntries, addr)
		return EgressDecision{
			Allowed:       true,
			Layer:         3,
			Rule:          src,
			MatchedPrefix: p,
			Reason:        "matched egress_policy.allow",
		}
	}

	return EgressDecision{
		Allowed: false,
		Layer:   4,
		Rule:    "implicit_deny",
		Reason:  "address did not match any egress_policy.allow rule",
	}
}

func (e *EgressEvaluator) checkDefaultDeny(a netip.Addr, embLabel string) (EgressDecision, bool) {
	if e.excludeSet.Contains(a) {
		return EgressDecision{}, false
	}
	for _, setName := range e.defaultDenyOrd {
		if e.defaultDenySets[setName].Contains(a) {
			matched := ""
			for _, cidr := range BuiltinDefaultDenySets[setName] {
				if p := netip.MustParsePrefix(cidr); p.Contains(a) {
					matched = cidr
					break
				}
			}
			reason := fmt.Sprintf("matched default-deny set %s", setName)
			if embLabel != "" {
				reason = fmt.Sprintf("embedded IPv4 %s matched default-deny set %s", embLabel, setName)
			}
			return EgressDecision{
				Allowed:       false,
				Layer:         1,
				Rule:          setName,
				MatchedPrefix: matched,
				EmbeddedIPv4:  embLabel,
				Reason:        reason,
			}, true
		}
	}
	return EgressDecision{}, false
}

func (e *EgressEvaluator) checkExplicitDeny(a netip.Addr, embLabel string) (EgressDecision, bool) {
	if !e.denySet.Contains(a) {
		return EgressDecision{}, false
	}
	p, src := findMatchingEntry(e.denyEntries, a)
	reason := fmt.Sprintf("matched egress_policy.deny (%s)", src)
	if embLabel != "" {
		reason = fmt.Sprintf("embedded IPv4 %s matched egress_policy.deny (%s)", embLabel, src)
	}
	return EgressDecision{
		Allowed:       false,
		Layer:         2,
		Rule:          src,
		MatchedPrefix: p,
		EmbeddedIPv4:  embLabel,
		Reason:        reason,
	}, true
}

func findMatchingEntry(entries []EgressRuleEntry, a netip.Addr) (string, string) {
	for _, ent := range entries {
		if ent.Prefix.Contains(a) {
			return ent.Prefix.String(), ent.Source
		}
	}
	return "", ""
}

// extractEmbeddedIPv4 extracts IPv4 addresses embedded inside:
//   - ::ffff:0:0/96 (IPv4-mapped IPv6)
//   - 64:ff9b::/96 (RFC 6052 well-known NAT64 prefix)
//   - 64:ff9b:1::/48 (RFC 8215 local-use NAT64 across /48, /56, /64, and /96 layouts per RFC 6052 §2.2)
func extractEmbeddedIPv4(addr netip.Addr) []netip.Addr {
	if !addr.Is6() {
		return nil
	}
	b := addr.As16()
	var out []netip.Addr
	add := func(v4 [4]byte) {
		a := netip.AddrFrom4(v4)
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if addr.Is4In6() {
		add(addr.Unmap().As4())
	}
	if nat64WellKnownPrefix.Contains(addr) {
		add([4]byte{b[12], b[13], b[14], b[15]})
	}
	if nat64LocalUsePrefix.Contains(addr) {
		// RFC 6052 §2.2 byte layouts (skipping byte 8 = u-octet):
		// /48: bytes 6,7, 9,10
		add([4]byte{b[6], b[7], b[9], b[10]})
		// /56: bytes 7, 9,10,11
		add([4]byte{b[7], b[9], b[10], b[11]})
		// /64: bytes 9,10,11,12
		add([4]byte{b[9], b[10], b[11], b[12]})
		// /96: bytes 12,13,14,15
		add([4]byte{b[12], b[13], b[14], b[15]})
	}
	return out
}
