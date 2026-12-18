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
	"@cloud_metadata": {
		"169.254.169.254/32",
		"fd00:ec2::254/128",
		"168.63.129.16/32",
		"100.100.100.200/32",
		"169.254.170.2/32",
		"169.254.170.23/32",
		"fd00:ec2::23/128",
	},
	"@private":    {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
	"@cgnat":      {"100.64.0.0/10"},
	"@link_local": {"169.254.0.0/16", "fe80::/10"},
	"@loopback":   {"127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128"},
	"@ula":        {"fc00::/7", "64:ff9b:1::/48"},
	"@special": {
		"224.0.0.0/4",
		"255.255.255.255/32",
		"240.0.0.0/4",
		"ff00::/8",
		"::/96",
		"::ffff:0:0:0/96",
		"2002::/16",
		"2001::/32",
	},
}

// BuiltinAllSet expands @all strictly to all IPv4 and IPv6 addresses.
var BuiltinAllSet = []string{"0.0.0.0/0", "::/0"}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUsePrefix  = netip.MustParsePrefix("64:ff9b:1::/48")
)

// EgressBounds holds the Layer-0 HostPolicy bounds (docs/security-spec.md §Egress policy).
type EgressBounds struct {
	Relaxable []string // addresses inside default-deny sets that applied config may relax (default empty)
	Ceiling   []string // optional: when non-empty, every destination must lie inside it
}

// EgressRuleEntry tracks a resolved CIDR prefix and its human-readable provenance.
type EgressRuleEntry struct {
	Prefix netip.Prefix
	Source string
}

// EgressDecision is the structured explanation returned by EgressEvaluator.Explain.
type EgressDecision struct {
	Allowed       bool   `json:"allowed"`
	Layer         int    `json:"layer"`          // 0=host-policy/invalid, 1=probe-allow, 2=mesh-deny, 3=mesh-allow, 4=implicit-deny
	Rule          string `json:"rule"`           // egress_ceiling | default_deny | probe_allow_egress | egress_denylist | egress_allowlist_unmatched | ...
	MatchedPrefix string `json:"matched_prefix"` // CIDR that matched (empty if unmatched)
	EmbeddedIPv4  string `json:"embedded_ipv4,omitempty"`
	Reason        string `json:"reason"`
}

// EgressEvaluator evaluates target IPs strictly through Layers 0 -> 1 -> 2 -> 3 with
// dual IPv4-in-IPv6 checking (::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48).
type EgressEvaluator struct {
	hasBounds       bool
	relaxableSet    *netipx.IPSet
	hasCeiling      bool
	ceilingSet      *netipx.IPSet
	ceilingEntries  []EgressRuleEntry
	defaultDenySets map[string]*netipx.IPSet
	defaultDenyAll  *netipx.IPSet
	defaultDenyOrd  []string
	excludeSet      *netipx.IPSet
	excludeEntries  []EgressRuleEntry
	denySet         *netipx.IPSet
	denyEntries     []EgressRuleEntry
	allowSet        *netipx.IPSet
	allowEntries    []EgressRuleEntry
	hasAllowList    bool
	addrSets        map[string][]string
}

// NewEgressEvaluator compiles AddressSets and EgressPolicy without Layer-0 HostPolicy bounds.
func NewEgressEvaluator(policy EgressPolicy, addrSets map[string][]string) (*EgressEvaluator, error) {
	return newEgressEvaluator(policy, nil, addrSets)
}

// NewEgressEvaluatorWithBounds compiles AddressSets, EgressPolicy, and unoverridable
// Layer-0 HostPolicy bounds (egress_relaxable and egress_ceiling).
func NewEgressEvaluatorWithBounds(policy EgressPolicy, bounds EgressBounds, addrSets map[string][]string) (*EgressEvaluator, error) {
	return newEgressEvaluator(policy, &bounds, addrSets)
}

func newEgressEvaluator(policy EgressPolicy, bounds *EgressBounds, addrSets map[string][]string) (*EgressEvaluator, error) {
	ev := &EgressEvaluator{
		defaultDenySets: make(map[string]*netipx.IPSet, len(BuiltinDefaultDenySets)),
		addrSets:        addrSets,
	}
	names := make([]string, 0, len(BuiltinDefaultDenySets))
	for k := range BuiltinDefaultDenySets {
		names = append(names, k)
	}
	slices.Sort(names)
	ev.defaultDenyOrd = names

	var allDefaultB netipx.IPSetBuilder
	for _, name := range names {
		var b netipx.IPSetBuilder
		for _, cidr := range BuiltinDefaultDenySets[name] {
			p, err := parsePrefixOrAddr(cidr)
			if err != nil {
				return nil, fmt.Errorf("builtin set %s: %w", name, err)
			}
			b.AddPrefix(p)
			allDefaultB.AddPrefix(p)
		}
		s, err := b.IPSet()
		if err != nil {
			return nil, err
		}
		ev.defaultDenySets[name] = s
	}
	var err error
	if ev.defaultDenyAll, err = allDefaultB.IPSet(); err != nil {
		return nil, err
	}

	if bounds != nil {
		ev.hasBounds = true
		if ev.relaxableSet, _, err = compileRuleList(bounds.Relaxable, addrSets, "egress_relaxable"); err != nil {
			return nil, err
		}
		if len(bounds.Ceiling) > 0 {
			ev.hasCeiling = true
			if ev.ceilingSet, ev.ceilingEntries, err = compileRuleList(bounds.Ceiling, addrSets, "egress_ceiling"); err != nil {
				return nil, err
			}
		}
	}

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

// ValidateRelaxationBounds verifies that applied egress_denylist_exclude and per-probe
// allow_egress entries do not relax any default-deny address outside HostPolicy.EgressRelaxable.
func (e *EgressEvaluator) ValidateRelaxationBounds(probeAllowLists map[string][]string) error {
	if !e.hasBounds {
		return nil
	}
	var unrelaxableB netipx.IPSetBuilder
	unrelaxableB.AddSet(e.defaultDenyAll)
	unrelaxableB.RemoveSet(e.relaxableSet)
	unrelaxable, err := unrelaxableB.IPSet()
	if err != nil {
		return err
	}
	for _, ent := range e.excludeEntries {
		if unrelaxable.OverlapsPrefix(ent.Prefix) {
			return fmt.Errorf("egress_denylist_exclude entry %q (%s) relaxes default-deny addresses outside host_policy.egress_relaxable", ent.Source, ent.Prefix)
		}
	}
	for pname, list := range probeAllowLists {
		if len(list) == 0 {
			continue
		}
		_, entries, err := compileRuleList(list, e.addrSets, "probe."+pname+".allow_egress")
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if unrelaxable.OverlapsPrefix(ent.Prefix) {
				return fmt.Errorf("probe %s allow_egress entry %q (%s) relaxes default-deny addresses outside host_policy.egress_relaxable", pname, ent.Source, ent.Prefix)
			}
		}
	}
	return nil
}

// CompileACLSet compiles an auth: none listener's acl.source_cidrs list into an *netipx.IPSet.
// Requires at least one resolved address and rejects hostnames and IPv6 %zone literals.
func CompileACLSet(entries []string, addrSets map[string][]string) (*netipx.IPSet, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("auth: none listener requires non-empty acl.source_cidrs (use [@all] to intentionally allow all)")
	}
	set, compiled, err := compileRuleList(entries, addrSets, "acl.source_cidrs")
	if err != nil {
		return nil, err
	}
	if len(compiled) == 0 {
		return nil, fmt.Errorf("acl.source_cidrs resolved to zero addresses")
	}
	return set, nil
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
			return nil, nil, fmt.Errorf("%s %q: %w", label, item, err)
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

// AllowForProbe reports whether addr is permitted by the egress policy with an
// optional per-probe Layer-1 allow_egress list.
func (e *EgressEvaluator) AllowForProbe(addr netip.Addr, probeAllow []string) bool {
	return e.ExplainForProbe(addr, probeAllow).Allowed
}

// Explain evaluates addr across Layers 0..3 without per-probe allow_egress.
func (e *EgressEvaluator) Explain(addr netip.Addr) EgressDecision {
	return e.ExplainForProbe(addr, nil)
}

// ExplainForProbe evaluates addr (and all embedded IPv4 addresses for IPv4-mapped /
// NAT64 / RFC 8215 addresses) strictly in Layer 0 -> 1 -> 2 -> 3 order.
func (e *EgressEvaluator) ExplainForProbe(addr netip.Addr, probeAllow []string) EgressDecision {
	if !addr.IsValid() || addr.Zone() != "" {
		return EgressDecision{
			Allowed: false,
			Layer:   0,
			Rule:    "invalid_or_zoned",
			Reason:  "address is invalid or contains an IPv6 zone identifier",
		}
	}
	addr = addr.WithZone("")

	candidates := extractEmbeddedIPv4(addr)

	// Layer 0: Unoverridable HostPolicy bounds (egress_ceiling + default_deny outside egress_relaxable).
	if e.hasBounds {
		if dec, denied := e.checkHostPolicyBounds(addr, ""); denied {
			return dec
		}
		for _, emb := range candidates {
			if dec, denied := e.checkHostPolicyBounds(emb, emb.String()); denied {
				return dec
			}
		}
	}

	// Layer 1: Per-probe allow_egress (outranks global mesh deny/allow once Layer 0 passes).
	if len(probeAllow) > 0 {
		pSet, pEntries, err := compileRuleList(probeAllow, e.addrSets, "allow_egress")
		if err == nil {
			if e.matchesAllowSet(pSet, addr, candidates) {
				matchAddr := addr
				embStr := ""
				if addr.Is4In6() {
					matchAddr = addr.Unmap()
					embStr = matchAddr.String()
				}
				p, src := findMatchingEntry(pEntries, matchAddr)
				return EgressDecision{
					Allowed:       true,
					Layer:         1,
					Rule:          src,
					MatchedPrefix: p,
					EmbeddedIPv4:  embStr,
					Reason:        "matched probe allow_egress",
				}
			}
		}
	}

	// Layer 2: Mesh default-deny sets minus egress_denylist_exclude, plus explicit egress_policy.deny.
	if dec, denied := e.checkDefaultDeny(addr, ""); denied {
		return dec
	}
	for _, emb := range candidates {
		if dec, denied := e.checkDefaultDeny(emb, emb.String()); denied {
			return dec
		}
	}
	if dec, denied := e.checkExplicitDeny(addr, ""); denied {
		return dec
	}
	for _, emb := range candidates {
		if dec, denied := e.checkExplicitDeny(emb, emb.String()); denied {
			return dec
		}
	}

	// Layer 3: Mesh egress_allowlist (when empty, non-denied addresses are allowed).
	if !e.hasAllowList {
		return EgressDecision{
			Allowed: true,
			Layer:   3,
			Rule:    "default_allow_non_denied",
			Reason:  "no explicit allowlist configured; address passed bounds and denylists",
		}
	}
	// Dual evaluation on allowSet: BOTH raw address (except IPv4-mapped ::ffff:0:0/96 which
	// matches via its unmapped IPv4) AND every extracted NAT64 embedded IPv4 must match allowSet.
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
			Layer:        3,
			Rule:         "egress_allowlist_unmatched",
			EmbeddedIPv4: unmapped.String(),
			Reason:       "IPv4-mapped address did not match any IPv4 egress_policy.allow rule",
		}
	}
	if !e.allowSet.Contains(addr) {
		return EgressDecision{
			Allowed: false,
			Layer:   3,
			Rule:    "egress_allowlist_unmatched",
			Reason:  "address did not match any egress_policy.allow rule",
		}
	}
	for _, emb := range candidates {
		if !e.allowSet.Contains(emb) {
			return EgressDecision{
				Allowed:      false,
				Layer:        3,
				Rule:         "egress_allowlist_unmatched",
				EmbeddedIPv4: emb.String(),
				Reason:       fmt.Sprintf("embedded IPv4 %s did not match any egress_policy.allow rule", emb),
			}
		}
	}
	p, src := findMatchingEntry(e.allowEntries, addr)
	return EgressDecision{
		Allowed:       true,
		Layer:         3,
		Rule:          src,
		MatchedPrefix: p,
		Reason:        "matched egress_policy.allow",
	}
}

func (e *EgressEvaluator) matchesAllowSet(set *netipx.IPSet, addr netip.Addr, candidates []netip.Addr) bool {
	if addr.Is4In6() {
		return set.Contains(addr.Unmap())
	}
	if !set.Contains(addr) {
		return false
	}
	for _, emb := range candidates {
		if !set.Contains(emb) {
			return false
		}
	}
	return true
}

func (e *EgressEvaluator) checkHostPolicyBounds(a netip.Addr, embLabel string) (EgressDecision, bool) {
	if e.hasCeiling && !e.ceilingSet.Contains(a) {
		reason := "address lies outside host_policy.egress_ceiling"
		if embLabel != "" {
			reason = fmt.Sprintf("embedded IPv4 %s lies outside host_policy.egress_ceiling", embLabel)
		}
		return EgressDecision{
			Allowed:      false,
			Layer:        0,
			Rule:         "egress_ceiling",
			EmbeddedIPv4: embLabel,
			Reason:       reason,
		}, true
	}
	if e.defaultDenyAll.Contains(a) && !e.relaxableSet.Contains(a) {
		matched := ""
		matchedSet := ""
		for _, setName := range e.defaultDenyOrd {
			if e.defaultDenySets[setName].Contains(a) {
				matchedSet = setName
				bestBits := -1
				for _, cidr := range BuiltinDefaultDenySets[setName] {
					if p := netip.MustParsePrefix(cidr); p.Contains(a) && p.Bits() > bestBits {
						bestBits = p.Bits()
						matched = cidr
					}
				}
				break
			}
		}
		reason := fmt.Sprintf("address in default-deny set %s outside host_policy.egress_relaxable", matchedSet)
		if embLabel != "" {
			reason = fmt.Sprintf("embedded IPv4 %s in default-deny set %s outside host_policy.egress_relaxable", embLabel, matchedSet)
		}
		return EgressDecision{
			Allowed:       false,
			Layer:         0,
			Rule:          "default_deny",
			MatchedPrefix: matched,
			EmbeddedIPv4:  embLabel,
			Reason:        reason,
		}, true
	}
	return EgressDecision{}, false
}

func (e *EgressEvaluator) checkDefaultDeny(a netip.Addr, embLabel string) (EgressDecision, bool) {
	if e.excludeSet.Contains(a) {
		return EgressDecision{}, false
	}
	for _, setName := range e.defaultDenyOrd {
		if e.defaultDenySets[setName].Contains(a) {
			matched := ""
			bestBits := -1
			for _, cidr := range BuiltinDefaultDenySets[setName] {
				if p := netip.MustParsePrefix(cidr); p.Contains(a) && p.Bits() > bestBits {
					bestBits = p.Bits()
					matched = cidr
				}
			}
			reason := fmt.Sprintf("matched default-deny set %s", setName)
			if embLabel != "" {
				reason = fmt.Sprintf("embedded IPv4 %s matched default-deny set %s", embLabel, setName)
			}
			return EgressDecision{
				Allowed:       false,
				Layer:         2,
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

// findMatchingEntry returns the longest-prefix (most specific) matching rule entry.
func findMatchingEntry(entries []EgressRuleEntry, a netip.Addr) (string, string) {
	bestBits := -1
	var bestPrefix, bestSource string
	for _, ent := range entries {
		if ent.Prefix.Contains(a) && ent.Prefix.Bits() > bestBits {
			bestBits = ent.Prefix.Bits()
			bestPrefix = ent.Prefix.String()
			bestSource = ent.Source
		}
	}
	return bestPrefix, bestSource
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
