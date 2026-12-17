// Package hostpolicy manages the CP's host-local security policy file,
// compiled principal matcher, CRL verification keyed by (signer_spki_sha256, raw_issuer_dn),
// and immediate host-local cert revocations (docs/security-spec.md §Host policy).
// MUST NOT import internal/cp/bundle.
package hostpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/platform"
)

const maxHostPolicyBytes = 2 * 1024 * 1024

// crlKey uniquely identifies a CRL issuer by (signer SPKI SHA-256, raw issuer DN).
type crlKey struct {
	signerSPKISHA256 [32]byte
	rawIssuerDN      string
}

// Manager implements auth.PolicyProvider with live reload and CRL verification.
type Manager struct {
	path  string
	store *store.Store

	applyMu sync.Mutex

	mu          sync.RWMutex
	rawYAML     []byte
	sha256Hex   string
	hp          *config.HostPolicy
	matcher     *auth.Matcher
	crlByPath   map[string]map[crlKey]map[string]struct{}
	crlRevoked  map[crlKey]map[string]struct{} // merged crlKey -> set of canonical lowercase hex serials
	localRev    map[string]string              // canonical lowercase hex serial -> reason
	trustRoots  func() []*x509.Certificate
}

// Load initializes Manager from path (enforcing CheckHostPolicyFile hardening)
// and hydrates local immediate revocations from state.db.
func Load(path string, st *store.Store, trustRoots func() []*x509.Certificate) (*Manager, error) {
	m := &Manager{
		path:       path,
		store:      st,
		crlByPath:  make(map[string]map[crlKey]map[string]struct{}),
		crlRevoked: make(map[crlKey]map[string]struct{}),
		localRev:   make(map[string]string),
		trustRoots: trustRoots,
	}
	if st != nil {
		if revs, err := st.ListLocalRevocations(); err == nil {
			for k, v := range revs {
				if norm, err := normalizeSerialHex(k); err == nil {
					m.localRev[norm] = v
				} else {
					m.localRev[strings.ToLower(k)] = v
				}
			}
		}
	}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload reads host-policy.yaml and configured CRLs, validating monotonic serial
// and refreshing CRL revocations even when host-policy.yaml itself is unchanged.
func (m *Manager) Reload() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	raw, err := platform.CheckHostPolicyFile(m.path, maxHostPolicyBytes)
	if err != nil {
		return fmt.Errorf("read host policy %s: %w", m.path, err)
	}
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])

	m.mu.RLock()
	unchanged := sumHex == m.sha256Hex && m.hp != nil
	var curPaths []string
	var curSerial uint64
	if m.hp != nil {
		curPaths = append([]string(nil), m.hp.CRLPaths...)
		curSerial = m.hp.Serial
	}
	m.mu.RUnlock()
	if unchanged {
		// Always re-read configured CRLs so newly published revocations take effect.
		if len(curPaths) > 0 {
			byPath, merged := m.loadCRLs(curPaths)
			m.mu.Lock()
			m.crlByPath = byPath
			m.crlRevoked = merged
			m.mu.Unlock()
		}
		return nil
	}

	hp, matcher, err := parseAndCompile(raw)
	if err != nil {
		return err
	}
	if hp.Serial < curSerial {
		return fmt.Errorf("host_policy reload rejected: serial %d < current serial %d", hp.Serial, curSerial)
	}
	byPath, merged := m.loadCRLs(hp.CRLPaths)

	m.mu.Lock()
	m.rawYAML = raw
	m.sha256Hex = sumHex
	m.hp = hp
	m.matcher = matcher
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.mu.Unlock()
	return nil
}

// Apply validates newYAML, enforces monotonic serial >= current serial, writes
// atomically to disk (0600), and swaps it in immediately.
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

	if err := platform.WriteFileAtomic(m.path, newYAML, 0o600); err != nil {
		return 0, "", false, fmt.Errorf("write host policy: %w", err)
	}
	byPath, merged := m.loadCRLs(hp.CRLPaths)

	m.mu.Lock()
	m.rawYAML = append([]byte(nil), newYAML...)
	m.sha256Hex = sumHex
	m.hp = hp
	m.matcher = matcher
	m.crlByPath = byPath
	m.crlRevoked = merged
	m.mu.Unlock()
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

// Snapshot returns current raw YAML, serial, and SHA-256 hex.
func (m *Manager) Snapshot() (raw []byte, serial uint64, sumHex string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.hp != nil {
		serial = m.hp.Serial
	}
	return append([]byte(nil), m.rawYAML...), serial, m.sha256Hex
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

// RevokeCert persists and immediately enforces a local cert serial revocation.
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

// VerifyChainLive implements auth.PolicyProvider checking live validity, live
// trust-root membership, immediate local revocations, and verified CRL entries
// keyed by (signer_spki_sha256, raw_issuer_dn) across every cert in the chain.
func (m *Manager) VerifyChainLive(chain []*x509.Certificate, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("empty certificate chain")
	}
	if m.trustRoots != nil {
		if roots := m.trustRoots(); len(roots) > 0 {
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
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for i, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return fmt.Errorf("certificate %s is outside validity window", cert.SerialNumber.Text(16))
		}
		serHex := strings.ToLower(cert.SerialNumber.Text(16))
		if reason, revoked := m.localRev[serHex]; revoked {
			return fmt.Errorf("certificate %s revoked locally (%s)", serHex, reason)
		}
		// Check CRL keyed by issuer cert SPKI + raw issuer DN.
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
		if set, ok := m.crlRevoked[key]; ok {
			if _, rev := set[serHex]; rev {
				return fmt.Errorf("certificate %s revoked by CRL", serHex)
			}
		}
	}
	return nil
}

// IsAuthorizedClusterPeer checks whether a verified cluster peer leaf cert SAN
// matches host_policy.cluster_peers. Fails closed when cluster_peers is empty.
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
	if hp.SchemaVersion != 1 {
		return nil, nil, fmt.Errorf("unsupported host_policy schema_version %d (want 1)", hp.SchemaVersion)
	}
	matcher, err := auth.NewMatcher(hp)
	if err != nil {
		return nil, nil, err
	}
	return hp, matcher, nil
}

func (m *Manager) loadCRLs(paths []string) (map[string]map[crlKey]map[string]struct{}, map[crlKey]map[string]struct{}) {
	m.mu.RLock()
	prevByPath := m.crlByPath
	m.mu.RUnlock()

	byPath := make(map[string]map[crlKey]map[string]struct{}, len(paths))
	merged := make(map[crlKey]map[string]struct{})
	if len(paths) == 0 {
		return byPath, merged
	}
	var roots []*x509.Certificate
	if m.trustRoots != nil {
		roots = m.trustRoots()
	}
	for _, p := range paths {
		raw, _, err := platform.ReadRegularFileLimited(p, 8*1024*1024, false)
		if err != nil {
			// Retain prior CRL revocations for this path on transient read errors (fail-closed).
			if prior, ok := prevByPath[p]; ok {
				byPath[p] = prior
			}
			continue
		}
		perFile := make(map[crlKey]map[string]struct{})
		for rest := raw; len(rest) > 0; {
			blk, next := pem.Decode(rest)
			if blk == nil {
				break
			}
			rest = next
			if blk.Type != "X509 CRL" {
				continue
			}
			rl, err := x509.ParseRevocationList(blk.Bytes)
			if err != nil {
				continue
			}
			// Verify CRL signature against known roots matching RawIssuer.
			for _, ca := range roots {
				if !bytes.Equal(ca.RawSubject, rl.RawIssuer) {
					continue
				}
				if err := rl.CheckSignatureFrom(ca); err != nil {
					continue
				}
				key := crlKey{
					signerSPKISHA256: sha256.Sum256(ca.RawSubjectPublicKeyInfo),
					rawIssuerDN:      string(rl.RawIssuer),
				}
				set := perFile[key]
				if set == nil {
					set = make(map[string]struct{}, len(rl.RevokedCertificateEntries))
					perFile[key] = set
				}
				for _, ent := range rl.RevokedCertificateEntries {
					set[strings.ToLower(ent.SerialNumber.Text(16))] = struct{}{}
				}
			}
		}
		byPath[p] = perFile
	}
	for _, perFile := range byPath {
		for key, set := range perFile {
			dst := merged[key]
			if dst == nil {
				dst = make(map[string]struct{}, len(set))
				merged[key] = dst
			}
			for ser := range set {
				dst[ser] = struct{}{}
			}
		}
	}
	return byPath, merged
}
