// Package keys manages encrypted at-rest PSK lifecycle, master-key verification
// records, and generation-partitioned HKDF pair-key derivation for agent bundles
// (docs/security-spec.md §Master key, §PSK validity windows and rotation).
// MUST NOT import internal/cp/bundle, go.etcd.io/bbolt, or raw crypto/aes/cipher/hkdf.
package keys

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
)

type pairCacheKey struct {
	pskGen   uint64
	keyID    uint32
	proto    crypto.Protocol
	dir      crypto.Direction
	srcID    uint32
	dstID    uint32
	srcEpoch uint64
	dstEpoch uint64
}

// ActiveKey describes a decrypted PSK active for bundle derivation with its
// absolute validity window (converted to relative durations at FetchConfig time).
type ActiveKey struct {
	KeyID       uint32
	Generation  uint64
	Primary     bool
	ValidFromNS int64
	ExpiresAtNS int64 // 0 means unbounded
	Revoked     bool
}

// Manager decrypts PSKs using MasterKey and caches derived HKDF pair keys
// partitioned by psk_generation.
type Manager struct {
	mk    crypto.MasterKey
	store *store.Store

	mu           sync.RWMutex
	cacheLoaded  bool
	cachedGen    uint64
	cachedEpoch  string
	plainByID    map[uint32]crypto.SecretBytes
	recsByID     map[uint32]store.EncryptedPSK
	pairKeyCache map[pairCacheKey]wirehmac.Key
}

// NewManager creates a PSK Manager backed by mk and state.db.
func NewManager(mk crypto.MasterKey, st *store.Store) *Manager {
	return &Manager{
		mk:           mk,
		store:        st,
		plainByID:    make(map[uint32]crypto.SecretBytes),
		recsByID:     make(map[uint32]store.EncryptedPSK),
		pairKeyCache: make(map[pairCacheKey]wirehmac.Key),
	}
}

// Invalidate clears the cached PSK generation so the next call reloads from state.db
// (invoked on FSM state changes and snapshot restores).
func (m *Manager) Invalidate() {
	m.mu.Lock()
	m.cacheLoaded = false
	m.mu.Unlock()
}

// GenerateKeyCheckRecord mints a 32-byte random master-key verification record
// encrypted with MasterKey (written on the cluster's first commit so VerifyMasterKey
// and Cluster.Announce join checks work even when 0 PSKs exist).
func (m *Manager) GenerateKeyCheckRecord(clusterEpoch string) (*store.KeyCheckRecord, error) {
	raw, err := crypto.GenerateRandomBytes(crypto.PSKSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	ct, err := crypto.EncryptAtRest(m.mk, store.BucketKeyCheck, keyCheckAADKey(clusterEpoch), raw)
	if err != nil {
		return nil, err
	}
	fp, err := crypto.FingerprintPSK(m.mk, raw)
	if err != nil {
		return nil, err
	}
	return &store.KeyCheckRecord{
		Ciphertext:  ct,
		Fingerprint: fp,
	}, nil
}

// KeyCheckFingerprint decrypts the stored KeyCheckRecord with MasterKey and returns
// its constant-time comparable fingerprint (used by Cluster.Announce join step 3).
func (m *Manager) KeyCheckFingerprint() (string, error) {
	kc, err := m.store.GetKeyCheckRecord()
	if err != nil {
		return "", err
	}
	if kc == nil {
		return "", nil
	}
	meta, err := m.store.Meta()
	if err != nil {
		return "", err
	}
	pt, err := crypto.DecryptAtRest(m.mk, store.BucketKeyCheck, keyCheckAADKey(meta.ClusterEpoch), kc.Ciphertext)
	if err != nil {
		return "", fmt.Errorf("master key mismatch on key-check record: %w", err)
	}
	defer clear(pt)
	fp, err := crypto.FingerprintPSK(m.mk, pt)
	if err != nil {
		return "", err
	}
	if kc.Fingerprint != "" && subtle.ConstantTimeCompare([]byte(fp), []byte(kc.Fingerprint)) != 1 {
		return "", fmt.Errorf("master key check fingerprint mismatch")
	}
	return fp, nil
}

// GenerateEncryptedPSK mints a fresh random 32-byte PSK, encrypts it with MasterKey
// bound to ("psks", keyID || clusterEpoch) AAD, and returns the EncryptedPSK.
func (m *Manager) GenerateEncryptedPSK(keyID uint32, clusterEpoch string, createdGen uint64) (store.EncryptedPSK, error) {
	raw, err := crypto.GenerateRandomBytes(crypto.PSKSize)
	if err != nil {
		return store.EncryptedPSK{}, err
	}
	defer clear(raw)

	ct, err := crypto.EncryptAtRest(m.mk, store.BucketPSKs, pskAADKey(keyID, clusterEpoch), raw)
	if err != nil {
		return store.EncryptedPSK{}, err
	}
	fp, err := crypto.FingerprintPSK(m.mk, raw)
	if err != nil {
		return store.EncryptedPSK{}, err
	}
	return store.EncryptedPSK{
		KeyID:             keyID,
		Generation:        createdGen,
		Ciphertext:        ct,
		Fingerprint:       fp,
		State:             "active",
		CreatedGeneration: createdGen,
	}, nil
}

// VerifyMasterKey eagerly verifies both the stored KeyCheckRecord (if present,
// covering stores with 0 PSKs) and all stored active PSKs so a mismatched
// master.key is detected immediately on CP startup.
func (m *Manager) VerifyMasterKey() error {
	if _, err := m.KeyCheckFingerprint(); err != nil {
		return err
	}
	return m.ensureCache()
}

// ActiveKeys returns currently servable key metadata and psk_generation using
// current effective leader time and default 60s inbound drift grace.
func (m *Manager) ActiveKeys() ([]ActiveKey, uint64, error) {
	return m.ActiveKeysAt(time.Now(), 60*time.Second)
}

// ActiveKeysAt returns all non-revoked PSK generations whose expires_at is unbounded
// or effectiveNow < expires_at + driftGrace (docs/security-spec.md §282).
func (m *Manager) ActiveKeysAt(now time.Time, driftGrace time.Duration) ([]ActiveKey, uint64, error) {
	if err := m.ensureCache(); err != nil {
		return nil, 0, err
	}
	meta, err := m.store.Meta()
	if err != nil {
		return nil, 0, err
	}
	effNowNS := now.UnixNano()
	if meta.MaxLeaderTimeNS > effNowNS {
		effNowNS = meta.MaxLeaderTimeNS
	}
	graceNS := driftGrace.Nanoseconds()

	recs, gen, _, err := m.store.ActivePSKsSnapshot()
	if err != nil {
		return nil, 0, err
	}
	var out []ActiveKey
	bestPrimaryIdx := -1
	var bestValidFrom int64 = -1
	for _, r := range recs {
		if r.Revoked || r.State == "revoked" || len(r.Ciphertext) == 0 {
			continue
		}
		if r.ExpiresAtNS > 0 && effNowNS >= r.ExpiresAtNS+graceNS {
			continue
		}
		ak := ActiveKey{
			KeyID:       r.KeyID,
			Generation:  r.Generation,
			ValidFromNS: r.ValidFromNS,
			ExpiresAtNS: r.ExpiresAtNS,
		}
		if ak.Generation == 0 {
			ak.Generation = r.CreatedGeneration
		}
		// Sender primary is the active key with the largest valid_from <= effNowNS and unexpired.
		if (r.ValidFromNS == 0 || effNowNS >= r.ValidFromNS) && (r.ExpiresAtNS == 0 || effNowNS < r.ExpiresAtNS) {
			if r.ValidFromNS >= bestValidFrom {
				bestValidFrom = r.ValidFromNS
				bestPrimaryIdx = len(out)
			}
		}
		out = append(out, ak)
	}
	if bestPrimaryIdx >= 0 {
		out[bestPrimaryIdx].Primary = true
	} else if len(out) > 0 {
		out[len(out)-1].Primary = true
	}
	return out, gen, nil
}

// DerivePairKey returns the 32-byte HKDF-derived directional pair key
// for (proto, dir, srcID, dstID, srcEpoch, dstEpoch) under keyID, caching by psk_generation.
// Avoids per-call bbolt Meta() transactions on the hot bundle-render path.
func (m *Manager) DerivePairKey(keyID uint32, proto crypto.Protocol, dir crypto.Direction, srcID, dstID uint32, srcEpoch, dstEpoch uint64) (wirehmac.Key, error) {
	m.mu.RLock()
	loaded := m.cacheLoaded
	gen := m.cachedGen
	var ck pairCacheKey
	if loaded {
		ck = pairCacheKey{
			pskGen:   gen,
			keyID:    keyID,
			proto:    proto,
			dir:      dir,
			srcID:    srcID,
			dstID:    dstID,
			srcEpoch: srcEpoch,
			dstEpoch: dstEpoch,
		}
		if cached, ok := m.pairKeyCache[ck]; ok {
			m.mu.RUnlock()
			return cached, nil
		}
		if _, hasKey := m.plainByID[keyID]; !hasKey {
			loaded = false
		}
	}
	m.mu.RUnlock()

	if !loaded {
		if err := m.ensureCache(); err != nil {
			return wirehmac.Key{}, err
		}
	}

	var pskCopy [crypto.PSKSize]byte
	defer clear(pskCopy[:])

	m.mu.RLock()
	gen = m.cachedGen
	ck = pairCacheKey{
		pskGen:   gen,
		keyID:    keyID,
		proto:    proto,
		dir:      dir,
		srcID:    srcID,
		dstID:    dstID,
		srcEpoch: srcEpoch,
		dstEpoch: dstEpoch,
	}
	if cached, ok := m.pairKeyCache[ck]; ok {
		m.mu.RUnlock()
		return cached, nil
	}
	rawPSK, ok := m.plainByID[keyID]
	if ok && len(rawPSK) == crypto.PSKSize {
		copy(pskCopy[:], rawPSK)
	} else {
		ok = false
	}
	m.mu.RUnlock()
	if !ok {
		return wirehmac.Key{}, fmt.Errorf("psk key_id %d not active", keyID)
	}

	derived, err := crypto.DerivePairKey(m.mk, pskCopy[:], proto, dir, srcID, dstID, srcEpoch, dstEpoch)
	if err != nil {
		return wirehmac.Key{}, err
	}

	m.mu.Lock()
	if m.cachedGen == gen {
		if len(m.pairKeyCache) > 131072 {
			clear(m.pairKeyCache)
		}
		m.pairKeyCache[ck] = derived
	}
	m.mu.Unlock()
	return derived, nil
}

func (m *Manager) ensureCache() error {
	meta, err := m.store.Meta()
	if err != nil {
		return err
	}
	m.mu.RLock()
	if m.cacheLoaded && m.cachedGen == meta.PSKGen && m.cachedEpoch == meta.ClusterEpoch {
		m.mu.RUnlock()
		return nil
	}
	m.mu.RUnlock()

	recs, gen, clusterEpoch, err := m.store.ActivePSKsSnapshot()
	if err != nil {
		return err
	}
	plain := make(map[uint32]crypto.SecretBytes, len(recs))
	byID := make(map[uint32]store.EncryptedPSK, len(recs))
	for _, r := range recs {
		if r.Revoked || r.State == "revoked" || len(r.Ciphertext) == 0 {
			continue
		}
		pt, err := crypto.DecryptAtRest(m.mk, store.BucketPSKs, pskAADKey(r.KeyID, clusterEpoch), r.Ciphertext)
		if err != nil {
			for _, v := range plain {
				clear(v)
			}
			return fmt.Errorf("decrypt psk key_id=%d: %w", r.KeyID, err)
		}
		plain[r.KeyID] = pt
		byID[r.KeyID] = r
	}

	m.mu.Lock()
	// Reload whenever cache was invalidated OR gen/epoch changed (including rollback via snapshot restore).
	if m.cacheLoaded && m.cachedGen == gen && m.cachedEpoch == clusterEpoch {
		m.mu.Unlock()
		for _, v := range plain {
			clear(v)
		}
		return nil
	}
	for k, v := range m.plainByID {
		clear(v)
		delete(m.plainByID, k)
	}
	m.cacheLoaded = true
	m.cachedGen = gen
	m.cachedEpoch = clusterEpoch
	m.plainByID = plain
	m.recsByID = byID
	m.pairKeyCache = make(map[pairCacheKey]wirehmac.Key)
	m.mu.Unlock()
	return nil
}

func pskAADKey(keyID uint32, clusterEpoch string) []byte {
	b := make([]byte, 0, 4+len(clusterEpoch))
	b = binary.BigEndian.AppendUint32(b, keyID)
	b = append(b, clusterEpoch...)
	return b
}

func keyCheckAADKey(clusterEpoch string) []byte {
	return append([]byte("key_check:"), clusterEpoch...)
}
