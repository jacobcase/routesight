// Package hostpolicy manages the CP's replicated security policy, local
// host_policy_path file sync, compiled principal matcher, fail-closed CRL
// verification keyed by (signer_spki_sha256, raw_issuer_dn), and chain-wide
// cert/SPKI/agent revocations (docs/security-spec.md §Host policy, §Certificate revocation).
// MUST NOT import internal/cp/bundle.
package hostpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/platform"
)

const (
	maxHostPolicyBytes = 2 * 1024 * 1024
	maxCRLFileBytes    = 16 * 1024 * 1024 // 16 MiB per docs/security-spec.md §819
)

var (
	oidDeltaCRLIndicator      = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPt  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidAuthorityKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber              = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidCertificateIssuer      = asn1.ObjectIdentifier{2, 5, 29, 29}
)

// crlKey uniquely identifies a CRL issuer by (signer SPKI SHA-256, raw issuer DN).
type crlKey struct {
	signerSPKISHA256 [32]byte
	rawIssuerDN      string
}

type parsedCRLEntry struct {
	revoked    map[string]struct{}
	crlNumber  *big.Int
	thisUpdate time.Time
	nextUpdate time.Time
}

// CRLMetricsHook receives fail-closed CRL load error reasons and stale CRL counts.
type CRLMetricsHook struct {
	OnFailure func(reason string) // "unreadable" | "unparseable" | "bad_signature" | "unsupported"
	OnStale   func(staleCount int)
}

// Manager implements auth.PolicyProvider with live reload, replicated HostPolicy
// hydration, chain-wide deny-list enforcement, and fail-closed CRL verification.
type Manager struct {
	path           string
	extraCRLPaths  []string
	store          *store.Store
	crlHooks       CRLMetricsHook
	onPolicyChange func()

	applyMu sync.Mutex

	mu         sync.RWMutex
	rawYAML    []byte
	sha256Hex  string
	generation uint64
	hp         *config.HostPolicy
	matcher    *auth.Matcher
	crlByPath  map[string]map[crlKey]parsedCRLEntry
	crlRevoked map[crlKey]parsedCRLEntry
	localRev   map[string]string // legacy hex serial -> reason
	denySHA256 map[string]string // lowercase 64-hex cert sha256 -> reason
	denySPKI   map[string]string // lowercase 64-hex spki sha256 -> reason
	denyAgent  map[string]string // agent name -> reason
	trustRoots func() []*x509.Certificate
}

// Load initializes Manager from path (when present) and/or replicated store,
// hydrating revocations and compiling the principal matcher.
func Load(path string, st *store.Store, trustRoots func() []*x509.Certificate) (*Manager, error) {
	return LoadWithOptions(path, nil, st, trustRoots, CRLMetricsHook{})
}

// LoadWithOptions initializes Manager with optional extra local CRL paths and CRL metrics hooks.
func LoadWithOptions(path string, extraCRLPaths []string, st *store.Store, trustRoots func() []*x509.Certificate, hooks CRLMetricsHook) (*Manager, error) {
	m := &Manager{
		path:          path,
		extraCRLPaths: append([]string(nil), extraCRLPaths...),
		store:         st,
		crlHooks:      hooks,
		crlByPath:     make(map[string]map[crlKey]parsedCRLEntry),
		crlRevoked:    make(map[crlKey]parsedCRLEntry),
		localRev:      make(map[string]string),
		denySHA256:    make(map[string]string),
		denySPKI:      make(map[string]string),
		denyAgent:     make(map[string]string),
		trustRoots:    trustRoots,
	}
	if st != nil {
		if revs, err := st.ListLocalRevocations(); err == nil {
			for k, v := range revs {
				m.indexRevocationLocked(k, v)
			}
		}
		if raw, gen, err := st.GetHostPolicy(); err == nil && len(raw) > 0 {
			if err := m.ApplyReplicated(raw, gen); err == nil {
				// Refresh CRLs after loading replicated policy.
				m.refreshCRLs()
				return m, nil
			}
		}
	}
	if path != "" {
		if err := m.Reload(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// SetOnPolicyChange registers a callback invoked whenever HostPolicy, revocations, or CRLs change.
func (m *Manager) SetOnPolicyChange(fn func()) {
	m.mu.Lock()
	m.onPolicyChange = fn
	m.mu.Unlock()
}

func (m *Manager) notifyChange() {
	m.mu.RLock()
	fn := m.onPolicyChange
	m.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (m *Manager) indexRevocationLocked(entry, reason string) {
	if hexPart, ok := strings.CutPrefix(entry, "sha256:"); ok {
		m.denySHA256[strings.ToLower(hexPart)] = reason
		return
	}
	if hexPart, ok := strings.CutPrefix(entry, "spki-sha256:"); ok {
		m.denySPKI[strings.ToLower(hexPart)] = reason
		return
	}
	if ag, ok := strings.CutPrefix(entry, "agent:"); ok {
		m.denyAgent[ag] = reason
		return
	}
	if norm, err := normalizeSerialHex(entry); err == nil {
		m.localRev[norm] = reason
	} else {
		m.localRev[strings.ToLower(entry)] = reason
	}
}

func (m *Manager) rebuildDenyMapsLocked(hp *config.HostPolicy) {
	sha := make(map[string]string)
	spki := make(map[string]string)
	ag := make(map[string]string)
	if hp != nil {
		for _, ent := range hp.DenyList {
			if h, ok := strings.CutPrefix(ent.Entry, "sha256:"); ok {
				sha[strings.ToLower(h)] = ent.Reason
			} else if h, ok := strings.CutPrefix(ent.Entry, "spki-sha256:"); ok {
				spki[strings.ToLower(h)] = ent.Reason
			} else if a, ok := strings.CutPrefix(ent.Entry, "agent:"); ok {
				ag[a] = ent.Reason
			}
		}
	}
	// Preserve any replicated/local standalone entries stored in store revocations.
	if m.store != nil {
		if revs, err := m.store.ListLocalRevocations(); err == nil {
			for k, v := range revs {
				if h, ok := strings.CutPrefix(k, "sha256:"); ok {
					sha[strings.ToLower(h)] = v
				} else if h, ok := strings.CutPrefix(k, "spki-sha256:"); ok {
					spki[strings.ToLower(h)] = v
				} else if a, ok := strings.CutPrefix(k, "agent:"); ok {
					ag[a] = v
				}
			}
		}
	}
	m.denySHA256 = sha
	m.denySPKI = spki
	m.denyAgent = ag
}

// ApplyReplicated installs a Raft-replicated HostPolicy snapshot into memory
// (called on FSM apply and startup hydration).
func (m *Manager) ApplyReplicated(rawYAML []byte, generation uint64) error {
	hp, matcher, err := parseAndCompile(rawYAML)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(rawYAML)
	sumHex := hex.EncodeToString(sum[:])

	paths := m.allCRLPaths(hp)
	byPath, merged := m.loadCRLs(paths)

	m.mu.Lock()
	m.rawYAML = append([]byte(nil), rawYAML...)
	m.sha256Hex = sumHex
	m.generation = generation
	m.hp = hp
	m.matcher = matcher
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.rebuildDenyMapsLocked(hp)
	m.mu.Unlock()
	m.notifyChange()
	return nil
}

func (m *Manager) allCRLPaths(hp *config.HostPolicy) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(list []string) {
		for _, p := range list {
			if p == "" {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	add(m.extraCRLPaths)
	if hp != nil {
		add(hp.CRLPaths)
	}
	return out
}

func (m *Manager) refreshCRLs() {
	m.mu.RLock()
	paths := m.allCRLPaths(m.hp)
	m.mu.RUnlock()
	if len(paths) == 0 {
		return
	}
	byPath, merged := m.loadCRLs(paths)
	m.mu.Lock()
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.mu.Unlock()
	if m.crlHooks.OnStale != nil {
		m.crlHooks.OnStale(m.StaleCRLCount(time.Now()))
	}
}

// Reload reads host-policy.yaml (when configured) and configured CRLs, validating
// monotonic serial and refreshing CRL revocations even when host-policy.yaml is unchanged.
func (m *Manager) Reload() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.path == "" {
		m.refreshCRLs()
		return nil
	}

	raw, err := platform.CheckHostPolicyFile(m.path, maxHostPolicyBytes)
	if err != nil {
		return fmt.Errorf("read host policy %s: %w", m.path, err)
	}
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])

	m.mu.RLock()
	unchanged := sumHex == m.sha256Hex && m.hp != nil
	var curSerial uint64
	if m.hp != nil {
		curSerial = m.hp.Serial
	}
	m.mu.RUnlock()
	if unchanged {
		m.refreshCRLs()
		return nil
	}

	hp, matcher, err := parseAndCompile(raw)
	if err != nil {
		return err
	}
	if hp.Serial < curSerial {
		return fmt.Errorf("host_policy reload rejected: serial %d < current serial %d", hp.Serial, curSerial)
	}
	byPath, merged := m.loadCRLs(m.allCRLPaths(hp))

	m.mu.Lock()
	m.rawYAML = raw
	m.sha256Hex = sumHex
	m.hp = hp
	m.matcher = matcher
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.rebuildDenyMapsLocked(hp)
	m.mu.Unlock()
	if m.crlHooks.OnStale != nil {
		m.crlHooks.OnStale(m.StaleCRLCount(time.Now()))
	}
	m.notifyChange()
	return nil
}

// ValidateApply validates newYAML against current stored policy, enforcing
// monotonic serial (when requireMonotonic is true) and --unrevoke guard for removed deny_list entries.
func (m *Manager) ValidateApply(newYAML []byte, unrevoke []string) (*config.HostPolicy, string, bool, error) {
	hp, _, err := parseAndCompile(newYAML)
	if err != nil {
		return nil, "", false, err
	}
	sum := sha256.Sum256(newYAML)
	sumHex := hex.EncodeToString(sum[:])

	m.mu.RLock()
	curHP := m.hp
	sameHash := sumHex == m.sha256Hex && curHP != nil
	m.mu.RUnlock()

	if curHP != nil {
		if err := CheckUnrevokeGuard(curHP, hp, unrevoke); err != nil {
			return nil, "", false, err
		}
	}
	if sameHash {
		return hp, sumHex, false, nil
	}
	return hp, sumHex, true, nil
}

// CheckUnrevokeGuard verifies that no stored deny_list entry is silently dropped
// unless explicitly named in reqUnrevoke or newHP.Unrevoke (security-spec.md §426, §496).
func CheckUnrevokeGuard(curHP, newHP *config.HostPolicy, reqUnrevoke []string) error {
	if curHP == nil || len(curHP.DenyList) == 0 {
		return nil
	}
	newSet := make(map[string]struct{}, len(newHP.DenyList))
	for _, e := range newHP.DenyList {
		newSet[e.Entry] = struct{}{}
	}
	allowedRemove := make(map[string]struct{}, len(reqUnrevoke)+len(newHP.Unrevoke))
	for _, u := range reqUnrevoke {
		allowedRemove[u] = struct{}{}
	}
	for _, u := range newHP.Unrevoke {
		allowedRemove[u] = struct{}{}
	}
	for _, oldEnt := range curHP.DenyList {
		if _, stillPresent := newSet[oldEnt.Entry]; !stillPresent {
			if _, ok := allowedRemove[oldEnt.Entry]; !ok {
				return &config.PreconditionError{
					Code:   "unrevoke_needed",
					Detail: fmt.Sprintf("host_policy apply would drop deny_list entry %q without --unrevoke", oldEnt.Entry),
				}
			}
		}
	}
	return nil
}

// IsTightening reports whether transitioning from oldHP to newHP contains at least
// one genuine tightening difference and zero loosening differences (security-spec.md §748-751).
func IsTightening(oldHP, newHP *config.HostPolicy) bool {
	if oldHP == nil || newHP == nil {
		return false
	}
	// Principal template changes are NEVER tightening.
	if !slices.Equal(oldHP.Principals.EffectiveAdmins(), newHP.Principals.EffectiveAdmins()) ||
		!slices.Equal(oldHP.Principals.EffectiveOperators(), newHP.Principals.EffectiveOperators()) ||
		!slices.Equal(oldHP.Principals.EffectiveInventory(), newHP.Principals.EffectiveInventory()) ||
		!slices.Equal(oldHP.Principals.EffectiveAgents(), newHP.Principals.EffectiveAgents()) {
		return false
	}
	// Lowering serial is NEVER tightening.
	if newHP.Serial < oldHP.Serial {
		return false
	}
	tightened := false

	// Deny-list: any removal is loosening; any addition is tightening.
	oldDeny := make(map[string]struct{}, len(oldHP.DenyList))
	for _, e := range oldHP.DenyList {
		oldDeny[e.Entry] = struct{}{}
	}
	newDeny := make(map[string]struct{}, len(newHP.DenyList))
	for _, e := range newHP.DenyList {
		newDeny[e.Entry] = struct{}{}
		if _, existed := oldDeny[e.Entry]; !existed {
			tightened = true
		}
	}
	for e := range oldDeny {
		if _, still := newDeny[e]; !still {
			return false
		}
	}

	// writer_cert_max_lifetime: raising is loosening, lowering is tightening.
	oldLife := oldHP.WriterCertMaxLifetime.Duration
	if oldLife <= 0 {
		oldLife = auth.DefaultWriterCertMaxLifetime
	}
	newLife := newHP.WriterCertMaxLifetime.Duration
	if newLife <= 0 {
		newLife = auth.DefaultWriterCertMaxLifetime
	}
	if newLife > oldLife {
		return false
	}
	if newLife < oldLife {
		tightened = true
	}

	// Egress bounds: adding entries to relaxable or removing ceiling is loosening.
	if len(newHP.EgressRelaxable) > len(oldHP.EgressRelaxable) {
		return false
	}
	if len(newHP.EgressRelaxable) < len(oldHP.EgressRelaxable) {
		tightened = true
	}
	if len(oldHP.EgressCeiling) > 0 && len(newHP.EgressCeiling) == 0 {
		return false
	}
	if len(oldHP.EgressCeiling) == 0 && len(newHP.EgressCeiling) > 0 {
		tightened = true
	}

	return tightened
}

// Apply validates newYAML, writes atomically to disk when m.path is set, and swaps it in.
func (m *Manager) Apply(newYAML []byte, dryRun bool) (serial uint64, sumHex string, changed bool, err error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	hp, matcher, err := parseAndCompile(newYAML)
	if err != nil {
		return 0, "", false, err
	}
	sum := sha256.Sum256(newYAML)
	sumHex = hex.EncodeToString(sum[:])

	m.mu.RLock()
	curSerial := uint64(0)
	if m.hp != nil {
		curSerial = m.hp.Serial
	}
	sameHash := sumHex == m.sha256Hex
	m.mu.RUnlock()

	if hp.Serial < curSerial {
		return 0, "", false, fmt.Errorf("host_policy serial %d < current serial %d (monotonic required)", hp.Serial, curSerial)
	}
	if sameHash {
		return hp.Serial, sumHex, false, nil
	}
	if dryRun {
		return hp.Serial, sumHex, true, nil
	}

	if m.path != "" {
		if err := platform.WriteFileAtomic(m.path, newYAML, 0o600); err != nil {
			return 0, "", false, fmt.Errorf("write host policy: %w", err)
		}
	}
	byPath, merged := m.loadCRLs(m.allCRLPaths(hp))

	m.mu.Lock()
	m.rawYAML = append([]byte(nil), newYAML...)
	m.sha256Hex = sumHex
	m.hp = hp
	m.matcher = matcher
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.rebuildDenyMapsLocked(hp)
	m.mu.Unlock()
	m.notifyChange()
	return hp.Serial, sumHex, true, nil
}

// StartWatcher polls host-policy.yaml and configured CRLs every interval.
func (m *Manager) StartWatcher(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = m.Reload()
			}
		}
	}()
}

// Snapshot returns current raw YAML, serial, SHA-256 hex, and replicated generation.
func (m *Manager) Snapshot() (raw []byte, serial uint64, sumHex string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.hp != nil {
		serial = m.hp.Serial
	}
	return append([]byte(nil), m.rawYAML...), serial, m.sha256Hex
}

// Generation returns the current replicated host-policy generation.
func (m *Manager) Generation() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.generation
}

// HostPolicy implements auth.PolicyProvider.
func (m *Manager) HostPolicy() *config.HostPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hp
}

// Matcher implements auth.PolicyProvider.
func (m *Manager) Matcher() *auth.Matcher {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.matcher
}

// RevokeEntry persists and immediately enforces a revocation entry:
// "sha256:<hex>", "spki-sha256:<hex>", "agent:<name>", or legacy hex serial.
func (m *Manager) RevokeEntry(entry, reason string) error {
	if strings.HasPrefix(entry, "sha256:") || strings.HasPrefix(entry, "spki-sha256:") || strings.HasPrefix(entry, "agent:") {
		if err := config.ValidateDenyListEntry(config.DenyListEntry{Entry: entry, Reason: reason}); err != nil {
			return err
		}
		if m.store != nil {
			if err := m.store.AddLocalRevocation(entry, reason); err != nil {
				return err
			}
		}
		m.mu.Lock()
		m.indexRevocationLocked(entry, reason)
		m.mu.Unlock()
		m.notifyChange()
		return nil
	}
	return m.RevokeCert(entry, reason)
}

// RevokeCert persists and immediately enforces a cert serial revocation.
func (m *Manager) RevokeCert(serialHex, reason string) error {
	norm, err := normalizeSerialHex(serialHex)
	if err != nil {
		return err
	}
	if m.store != nil {
		if err := m.store.AddLocalRevocation(norm, reason); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.localRev[norm] = reason
	m.mu.Unlock()
	m.notifyChange()
	return nil
}

func normalizeSerialHex(serialHex string) (string, error) {
	s := strings.TrimSpace(serialHex)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return "", errors.New("cert serial hex is required")
	}
	bi, ok := new(big.Int).SetString(s, 16)
	if !ok || bi.Sign() < 0 {
		return "", fmt.Errorf("invalid hex cert serial %q", serialHex)
	}
	return strings.ToLower(bi.Text(16)), nil
}

// IsAgentQuarantined implements auth.PolicyProvider.
func (m *Manager) IsAgentQuarantined(agentName string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.denyAgent[agentName]
	return ok
}

// CheckPeerCertsRevoked checks every certificate in PeerCertificates against
// sha256:, spki-sha256:, and local serial revocations (security-spec.md §351, §425).
func (m *Manager) CheckPeerCertsRevoked(certs []*x509.Certificate) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		if err := m.checkCertDenyLocked(cert); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) checkCertDenyLocked(cert *x509.Certificate) error {
	if len(cert.Raw) > 0 {
		fp := sha256.Sum256(cert.Raw)
		fpHex := hex.EncodeToString(fp[:])
		if reason, rev := m.denySHA256[fpHex]; rev {
			return fmt.Errorf("certificate sha256:%s revoked (%s)", fpHex, reason)
		}
	}
	if len(cert.RawSubjectPublicKeyInfo) > 0 {
		spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		spkiHex := hex.EncodeToString(spki[:])
		if reason, rev := m.denySPKI[spkiHex]; rev {
			return fmt.Errorf("certificate key spki-sha256:%s revoked (%s)", spkiHex, reason)
		}
	}
	if cert.SerialNumber != nil {
		serHex := strings.ToLower(cert.SerialNumber.Text(16))
		if reason, rev := m.localRev[serHex]; rev {
			return fmt.Errorf("certificate %s revoked (%s)", serHex, reason)
		}
	}
	return nil
}

// VerifyChainLive implements auth.PolicyProvider checking live validity, live
// trust-root membership (FAIL-CLOSED when empty), chain-wide sha256:/spki-sha256:
// deny-list entries (including root CAs!), local serial revocations, and verified
// CRL entries keyed by (signer_spki_sha256, raw_issuer_dn).
func (m *Manager) VerifyChainLive(chain []*x509.Certificate, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("empty certificate chain")
	}
	if m.trustRoots != nil {
		roots := m.trustRoots()
		if len(roots) == 0 {
			return errors.New("no live inbound trust anchors loaded (fail-closed)")
		}
		anchor := chain[len(chain)-1]
		trusted := false
		for _, r := range roots {
			if bytes.Equal(anchor.Raw, r.Raw) {
				trusted = true
				break
			}
		}
		if !trusted {
			return errors.New("certificate chain root is no longer present in live trust bundle")
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for i, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return fmt.Errorf("certificate %s is outside validity window", cert.SerialNumber.Text(16))
		}
		if err := m.checkCertDenyLocked(cert); err != nil {
			return err
		}
		// Check CRL keyed by immediate issuer's (SPKI SHA-256, raw issuer DN).
		var issuer *x509.Certificate
		if i+1 < len(chain) {
			issuer = chain[i+1]
		} else {
			issuer = cert // self-signed root
		}
		key := crlKey{
			signerSPKISHA256: sha256.Sum256(issuer.RawSubjectPublicKeyInfo),
			rawIssuerDN:      string(cert.RawIssuer),
		}
		if ent, ok := m.crlRevoked[key]; ok {
			serHex := strings.ToLower(cert.SerialNumber.Text(16))
			if _, rev := ent.revoked[serHex]; rev {
				return fmt.Errorf("certificate %s revoked by CRL", serHex)
			}
		}
	}
	return nil
}

// StaleCRLCount returns how many loaded CRLs are past their NextUpdate at now.
func (m *Manager) StaleCRLCount(now time.Time) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	stale := 0
	for _, ent := range m.crlRevoked {
		if !ent.nextUpdate.IsZero() && now.After(ent.nextUpdate) {
			stale++
		}
	}
	return stale
}

// IsAuthorizedClusterPeer checks whether a verified cluster peer leaf cert SAN
// matches host_policy.cluster_peers (legacy static fallback when dynamic membership
// callback is not provided).
func (m *Manager) IsAuthorizedClusterPeer(leaf *x509.Certificate) error {
	m.mu.RLock()
	hp := m.hp
	m.mu.RUnlock()
	if hp == nil || len(hp.ClusterPeers) == 0 {
		return errors.New("cluster peer denied: host_policy.cluster_peers is empty")
	}
	sans := auth.ExtractCertSANs(leaf)
	for _, peer := range hp.ClusterPeers {
		typ, norm, err := auth.NormalizeSAN(peer.SAN)
		if err != nil {
			continue
		}
		want := string(typ) + ":" + norm
		for _, got := range sans {
			if got == want {
				return nil
			}
		}
	}
	return fmt.Errorf("cluster peer certificate SANs %v not in host_policy.cluster_peers", sans)
}

func parseAndCompile(raw []byte) (*config.HostPolicy, *auth.Matcher, error) {
	hp, err := config.ParseHostPolicy(raw)
	if err != nil {
		return nil, nil, err
	}
	if err := config.ValidateHostPolicy(hp); err != nil {
		return nil, nil, err
	}
	matcher, err := auth.NewMatcher(hp)
	if err != nil {
		return nil, nil, err
	}
	return hp, matcher, nil
}

func (m *Manager) recordCRLFail(reason string) {
	if m.crlHooks.OnFailure != nil {
		m.crlHooks.OnFailure(reason)
	}
}

// loadCRLs loads every configured CRL file all-or-nothing (PEM or DER, 16 MiB cap).
// On ANY read, parse, signature, or unsupported-extension error, prior CRL revocations
// for that path are strictly retained (FAIL-CLOSED; docs/security-spec.md §429).
func (m *Manager) loadCRLs(paths []string) (map[string]map[crlKey]parsedCRLEntry, map[crlKey]parsedCRLEntry) {
	m.mu.RLock()
	prevByPath := m.crlByPath
	m.mu.RUnlock()

	byPath := make(map[string]map[crlKey]parsedCRLEntry, len(paths))
	merged := make(map[crlKey]parsedCRLEntry)
	if len(paths) == 0 {
		return byPath, merged
	}
	var roots []*x509.Certificate
	if m.trustRoots != nil {
		roots = m.trustRoots()
	}

	retainPrior := func(p, reason string) {
		m.recordCRLFail(reason)
		if prior, ok := prevByPath[p]; ok {
			byPath[p] = prior
		}
	}

	for _, p := range paths {
		raw, _, err := platform.ReadRegularFileLimited(p, maxCRLFileBytes, false)
		if err != nil {
			retainPrior(p, "unreadable")
			continue
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			retainPrior(p, "unparseable")
			continue
		}
		crlLists, parseErr := parseCRLBlocksPEMOrDER(raw)
		if parseErr != nil {
			retainPrior(p, "unparseable")
			continue
		}
		perFile := make(map[crlKey]parsedCRLEntry)
		fileFailed := false
		failReason := ""

		for _, rl := range crlLists {
			if err := checkCRLSupported(rl); err != nil {
				fileFailed = true
				failReason = "unsupported"
				break
			}
			var signer *x509.Certificate
			for _, ca := range roots {
				if !ca.IsCA {
					continue
				}
				if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
					continue
				}
				if !bytes.Equal(ca.RawSubject, rl.RawIssuer) {
					continue
				}
				if err := rl.CheckSignatureFrom(ca); err == nil {
					signer = ca
					break
				}
			}
			if signer == nil {
				fileFailed = true
				failReason = "bad_signature"
				break
			}
			key := crlKey{
				signerSPKISHA256: sha256.Sum256(signer.RawSubjectPublicKeyInfo),
				rawIssuerDN:      string(rl.RawIssuer),
			}
			revSet := make(map[string]struct{}, len(rl.RevokedCertificateEntries))
			for _, ent := range rl.RevokedCertificateEntries {
				revSet[strings.ToLower(ent.SerialNumber.Text(16))] = struct{}{}
			}
			candidate := parsedCRLEntry{
				revoked:    revSet,
				crlNumber:  rl.Number,
				thisUpdate: rl.ThisUpdate,
				nextUpdate: rl.NextUpdate,
			}
			if prev, exists := perFile[key]; !exists || crlIsNewer(candidate, prev) {
				perFile[key] = candidate
			}
		}

		if fileFailed || len(perFile) == 0 {
			if failReason == "" {
				failReason = "unparseable"
			}
			retainPrior(p, failReason)
			continue
		}
		byPath[p] = perFile
	}

	for _, perFile := range byPath {
		for key, ent := range perFile {
			if existing, exists := merged[key]; !exists || crlIsNewer(ent, existing) {
				merged[key] = ent
			}
		}
	}
	return byPath, merged
}

func parseCRLBlocksPEMOrDER(raw []byte) ([]*x509.RevocationList, error) {
	// If input contains PEM headers, require ALL blocks to be valid X509 CRL blocks.
	if bytes.Contains(raw, []byte("-----BEGIN ")) {
		var out []*x509.RevocationList
		rest := raw
		for {
			blk, next := pem.Decode(rest)
			if blk == nil {
				if len(bytes.TrimSpace(rest)) > 0 {
					return nil, errors.New("trailing non-PEM bytes in CRL file")
				}
				break
			}
			rest = next
			if blk.Type != "X509 CRL" {
				return nil, fmt.Errorf("unexpected PEM block type %q in CRL file", blk.Type)
			}
			rl, err := x509.ParseRevocationList(blk.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, rl)
		}
		if len(out) == 0 {
			return nil, errors.New("empty PEM CRL file")
		}
		return out, nil
	}
	// Otherwise try single DER-encoded CRL.
	rl, err := x509.ParseRevocationList(raw)
	if err != nil {
		return nil, err
	}
	return []*x509.RevocationList{rl}, nil
}

// checkCRLSupported rejects delta CRLs, partitioned CRLs (Issuing Distribution Point),
// any unhandled critical CRL extension, and any critical entry extension (such as
// CertificateIssuer OID 2.5.29.29 for indirect CRLs) per security-spec.md §429.
func checkCRLSupported(rl *x509.RevocationList) error {
	for _, ext := range rl.Extensions {
		if ext.Id.Equal(oidDeltaCRLIndicator) {
			return errors.New("delta CRL not supported")
		}
		if ext.Id.Equal(oidIssuingDistributionPt) {
			return errors.New("partitioned CRL (Issuing Distribution Point) not supported")
		}
		if ext.Critical && !ext.Id.Equal(oidAuthorityKeyIdentifier) && !ext.Id.Equal(oidCRLNumber) {
			return fmt.Errorf("unsupported critical CRL extension %s", ext.Id)
		}
	}
	for _, ent := range rl.RevokedCertificateEntries {
		for _, ext := range ent.Extensions {
			if ext.Critical || ext.Id.Equal(oidCertificateIssuer) {
				return fmt.Errorf("unsupported critical CRL entry extension %s", ext.Id)
			}
		}
	}
	return nil
}

// crlIsNewer implements security-spec.md §427 freshness comparison:
// higher CRL number wins; an unnumbered CRL NEVER replaces a numbered CRL;
// when neither has a CRL number, later ThisUpdate wins.
func crlIsNewer(cand, cur parsedCRLEntry) bool {
	switch {
	case cand.crlNumber != nil && cur.crlNumber != nil:
		return cand.crlNumber.Cmp(cur.crlNumber) > 0
	case cand.crlNumber != nil && cur.crlNumber == nil:
		return true
	case cand.crlNumber == nil && cur.crlNumber != nil:
		return false
	default:
		return cand.thisUpdate.After(cur.thisUpdate)
	}
}
