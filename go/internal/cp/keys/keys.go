// Package keys manages encrypted at-rest PSK lifecycle and generation-partitioned
// HKDF pair-key derivation for agent bundles (docs/security-spec.md §PSK management).
// MUST NOT import internal/cp/bundle, go.etcd.io/bbolt, or raw crypto/aes/cipher/hkdf.
package keys

import (
	"encoding/binary"
	"fmt"
	"sync"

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

// Manager decrypts PSKs using MasterKey and caches derived HKDF pair keys
// partitioned by psk_generation.
type Manager struct {
	mk    crypto.MasterKey
	store *store.Store

	mu           sync.RWMutex
	cacheLoaded  bool
	cachedGen    uint64
	plainByID    map[uint32]crypto.SecretBytes
	pairKeyCache map[pairCacheKey]wirehmac.Key
}

// NewManager creates a PSK Manager backed by mk and state.db.
func NewManager(mk crypto.MasterKey, st *store.Store) *Manager {
	return &Manager{
		mk:           mk,
		store:        st,
		plainByID:    make(map[uint32]crypto.SecretBytes),
		pairKeyCache: make(map[pairCacheKey]wirehmac.Key),
	}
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
		Ciphertext:        ct,
		Fingerprint:       fp,
		State:             "primary",
		CreatedGeneration: createdGen,
	}, nil
}

// ActiveKey describes a decrypted PSK active for bundle derivation.
type ActiveKey struct {
	KeyID   uint32
	Primary bool
}

// VerifyMasterKey eagerly attempts to decrypt all stored active PSKs so a
// mismatched master.key is detected immediately on CP startup.
func (m *Manager) VerifyMasterKey() error {
	return m.ensureCache()
}

// ActiveKeys returns currently active (primary + optional secondary) key metadata and psk_generation.
func (m *Manager) ActiveKeys() ([]ActiveKey, uint64, error) {
	if err := m.ensureCache(); err != nil {
		return nil, 0, err
	}
	recs, gen, _, err := m.store.ActivePSKsSnapshot()
	if err != nil {
		return nil, 0, err
	}
	var out []ActiveKey
	for _, r := range recs {
		if r.State == "primary" || r.State == "secondary" {
			out = append(out, ActiveKey{KeyID: r.KeyID, Primary: r.State == "primary"})
		}
	}
	return out, gen, nil
}

// DerivePairKey returns the 32-byte HKDF-derived directional pair key
// for (proto, dir, srcID, dstID, srcEpoch, dstEpoch) under keyID, caching by psk_generation.
func (m *Manager) DerivePairKey(keyID uint32, proto crypto.Protocol, dir crypto.Direction, srcID, dstID uint32, srcEpoch, dstEpoch uint64) (wirehmac.Key, error) {
	if err := m.ensureCache(); err != nil {
		return wirehmac.Key{}, err
	}
	var pskCopy [crypto.PSKSize]byte
	defer clear(pskCopy[:])

	m.mu.RLock()
	gen := m.cachedGen
	ck := pairCacheKey{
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
	if m.cacheLoaded && m.cachedGen == meta.PSKGen {
		m.mu.RUnlock()
		return nil
	}
	m.mu.RUnlock()

	recs, gen, clusterEpoch, err := m.store.ActivePSKsSnapshot()
	if err != nil {
		return err
	}
	plain := make(map[uint32]crypto.SecretBytes, len(recs))
	for _, r := range recs {
		if r.State != "primary" && r.State != "secondary" {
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
	}

	m.mu.Lock()
	if m.cacheLoaded && m.cachedGen >= gen {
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
	m.plainByID = plain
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
