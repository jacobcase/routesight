// Package store manages the Control Plane's state.db (bbolt with FreelistMapType)
// keeping replicated FSM buckets cleanly separated from host-local metadata
// (docs/design.md §Control plane storage, docs/security-spec.md §Storage hardening).
package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	BucketMeta             = []byte("meta")
	BucketConfigs          = []byte("configs")
	BucketInventorySources = []byte("inventory_sources")
	BucketPSKs             = []byte("psks")
	BucketAgentRegistry    = []byte("agent_registry")
	BucketAgentRuntime     = []byte("agent_runtime")     // local-only (not replicated in snapshots)
	BucketLocalRevocations = []byte("local_revocations") // local-only (host-scoped revocations)
	BucketLocalMeta        = []byte("local_meta")        // local-only (hwm, joining, recovery_pending)
)

const (
	KeyAppliedIndex   = "applied_index"
	KeyMeshGen        = "mesh_generation"
	KeyInventoryGen   = "inventory_generation"
	KeyPSKGen         = "psk_generation"
	KeyMutationSeq    = "mutation_seq"
	KeyFeatureLevel   = "feature_level"
	KeyClusterEpoch   = "cluster_epoch"
	KeyNextAgentNumID = "next_agent_num_id"
	KeyNextPSKID      = "next_psk_id"

	KeyMeshYAML      = "mesh_yaml"
	KeyInventoryYAML = "inventory_yaml"

	LocalKeyHWMGen          = "hwm_generation"
	LocalKeyJoining         = "joining"
	LocalKeyRecoveryPending = "recovery_pending"
)

// EncryptedPSK is the durable at-rest representation of one probe PSK generation.
type EncryptedPSK struct {
	KeyID             uint32 `json:"key_id"`
	Ciphertext        []byte `json:"ciphertext"`
	Fingerprint       string `json:"fingerprint"`
	State             string `json:"state"` // "primary" | "secondary" | "revoked"
	CreatedGeneration uint64 `json:"created_generation"`
}

// AgentRegRecord holds immutable sender_agent_id and monotonic key_epoch.
type AgentRegRecord struct {
	AgentID       string `json:"agent_id"`
	SenderAgentID uint32 `json:"sender_agent_id"`
	KeyEpoch      uint32 `json:"key_epoch"`
}

// AgentRuntimeRecord holds host-local ephemeral poll telemetry (never replicated).
type AgentRuntimeRecord struct {
	AgentID              string `json:"agent_id"`
	LastSeenVersionToken string `json:"last_seen_version_token"`
	LastSeenUnix         int64  `json:"last_seen_unix"`
}

// MetaSnapshot captures all replicated monotonic counters atomically.
type MetaSnapshot struct {
	AppliedIndex   uint64
	MeshGen        uint64
	InventoryGen   uint64
	PSKGen         uint64
	MutationSeq    uint64
	FeatureLevel   uint32
	ClusterEpoch   string
	NextAgentNumID uint32
	NextPSKID      uint32
}

// Store wraps state.db with FreelistMapType and strict 0600 permissions.
type Store struct {
	mu   sync.RWMutex
	path string
	db   *bolt.DB
}

// Open opens or initializes state.db at path with FreelistMapType and mode 0600.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{
		Timeout:      5 * time.Second,
		FreelistType: bolt.FreelistMapType,
	})
	if err != nil {
		return nil, fmt.Errorf("open state.db %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)

	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{
			BucketMeta, BucketConfigs, BucketInventorySources, BucketPSKs,
			BucketAgentRegistry, BucketAgentRuntime,
			BucketLocalRevocations, BucketLocalMeta,
		} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		meta := tx.Bucket(BucketMeta)
		if meta.Get([]byte(KeyFeatureLevel)) == nil {
			if err := putU64(meta, KeyFeatureLevel, 1); err != nil {
				return err
			}
		}
		if meta.Get([]byte(KeyNextAgentNumID)) == nil {
			if err := putU64(meta, KeyNextAgentNumID, 1); err != nil {
				return err
			}
		}
		if meta.Get([]byte(KeyNextPSKID)) == nil {
			if err := putU64(meta, KeyNextPSKID, 1); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{path: path, db: db}, nil
}

// Close closes state.db.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// Path returns the filesystem path of state.db.
func (s *Store) Path() string { return s.path }

// View executes a read-only transaction.
func (s *Store) View(fn func(*bolt.Tx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return os.ErrClosed
	}
	return s.db.View(fn)
}

// Update executes a read-write transaction.
func (s *Store) Update(fn func(*bolt.Tx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return os.ErrClosed
	}
	return s.db.Update(fn)
}

// Meta returns a consistent snapshot of replicated metadata counters.
func (s *Store) Meta() (MetaSnapshot, error) {
	var m MetaSnapshot
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketMeta)
		m.AppliedIndex = getU64(b, KeyAppliedIndex)
		m.MeshGen = getU64(b, KeyMeshGen)
		m.InventoryGen = getU64(b, KeyInventoryGen)
		m.PSKGen = getU64(b, KeyPSKGen)
		m.MutationSeq = getU64(b, KeyMutationSeq)
		m.FeatureLevel = uint32(getU64(b, KeyFeatureLevel))
		if v := b.Get([]byte(KeyClusterEpoch)); v != nil {
			m.ClusterEpoch = string(v)
		}
		m.NextAgentNumID = uint32(getU64(b, KeyNextAgentNumID))
		m.NextPSKID = uint32(getU64(b, KeyNextPSKID))
		return nil
	})
	return m, err
}

// TotalGeneration returns mesh_generation + inventory_generation + psk_generation
// for HWM anti-rollback tracking.
func (m MetaSnapshot) TotalGeneration() uint64 {
	return m.MeshGen + m.InventoryGen + m.PSKGen
}

// GetConfigs returns raw mesh YAML, inventory YAML, and their generations.
func (s *Store) GetConfigs() (meshYAML []byte, meshGen uint64, invYAML []byte, invGen uint64, err error) {
	err = s.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		cb := tx.Bucket(BucketConfigs)
		meshGen = getU64(mb, KeyMeshGen)
		invGen = getU64(mb, KeyInventoryGen)
		if v := cb.Get([]byte(KeyMeshYAML)); v != nil {
			meshYAML = append([]byte(nil), v...)
		}
		if v := cb.Get([]byte(KeyInventoryYAML)); v != nil {
			invYAML = append([]byte(nil), v...)
		}
		return nil
	})
	return
}

// CheckAndUpdateHWM enforces host-local high-water mark anti-rollback using both
// an external atomic-fsynced sibling file (<state_dir>/applied-index.high-water)
// so replacing state.db with an older snapshot is always caught, and BucketLocalMeta.
func (s *Store) CheckAndUpdateHWM() (uint64, error) {
	var curGen, curIdx, localGen uint64
	if err := s.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		lb := tx.Bucket(BucketLocalMeta)
		curGen = getU64(mb, KeyMeshGen) + getU64(mb, KeyInventoryGen) + getU64(mb, KeyPSKGen)
		curIdx = getU64(mb, KeyAppliedIndex)
		localGen = getU64(lb, LocalKeyHWMGen)
		return nil
	}); err != nil {
		return 0, err
	}

	ext, err := s.readExternalHWM()
	if err != nil {
		return 0, err
	}
	hwmGen := max(localGen, ext.TotalGeneration)
	hwmIdx := ext.AppliedIndex

	if curGen < hwmGen {
		return hwmGen, fmt.Errorf("anti-rollback violation: state generation %d < local high-water mark %d", curGen, hwmGen)
	}
	if curIdx < hwmIdx {
		return hwmGen, fmt.Errorf("anti-rollback violation: applied_index %d < local high-water mark %d", curIdx, hwmIdx)
	}
	if curGen > hwmGen || curIdx > hwmIdx {
		if err := s.writeExternalHWM(hwmRecord{TotalGeneration: curGen, AppliedIndex: curIdx}); err != nil {
			return hwmGen, err
		}
		if err := s.Update(func(tx *bolt.Tx) error {
			return putU64(tx.Bucket(BucketLocalMeta), LocalKeyHWMGen, curGen)
		}); err != nil {
			return hwmGen, err
		}
		hwmGen = curGen
	}
	return hwmGen, nil
}

// ResetHWM resets both the external HWM file and local_meta HWM to the current
// replicated state (explicit HostAdmin recovery).
func (s *Store) ResetHWM() (uint64, error) {
	var curGen, curIdx uint64
	err := s.Update(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		lb := tx.Bucket(BucketLocalMeta)
		curGen = getU64(mb, KeyMeshGen) + getU64(mb, KeyInventoryGen) + getU64(mb, KeyPSKGen)
		curIdx = getU64(mb, KeyAppliedIndex)
		return putU64(lb, LocalKeyHWMGen, curGen)
	})
	if err != nil {
		return 0, err
	}
	if err := s.writeExternalHWM(hwmRecord{TotalGeneration: curGen, AppliedIndex: curIdx}); err != nil {
		return 0, err
	}
	return curGen, nil
}

type hwmRecord struct {
	TotalGeneration uint64 `json:"total_generation"`
	AppliedIndex    uint64 `json:"applied_index"`
}

func (s *Store) hwmPath() string {
	return filepath.Join(filepath.Dir(s.path), "applied-index.high-water")
}

func (s *Store) readExternalHWM() (hwmRecord, error) {
	raw, err := os.ReadFile(s.hwmPath())
	if errors.Is(err, os.ErrNotExist) {
		return hwmRecord{}, nil
	}
	if err != nil {
		return hwmRecord{}, fmt.Errorf("read external hwm: %w", err)
	}
	var rec hwmRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return hwmRecord{}, fmt.Errorf("parse external hwm: %w", err)
	}
	return rec, nil
}

func (s *Store) writeExternalHWM(rec hwmRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dst := s.hwmPath()
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("write external hwm: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(filepath.Dir(dst)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// SetLocalFlag sets or clears a boolean flag in local_meta (e.g., joining, recovery_pending).
func (s *Store) SetLocalFlag(key string, v bool) error {
	return s.Update(func(tx *bolt.Tx) error {
		lb := tx.Bucket(BucketLocalMeta)
		if v {
			return lb.Put([]byte(key), []byte{1})
		}
		return lb.Delete([]byte(key))
	})
}

// GetLocalFlag reads a boolean flag from local_meta.
func (s *Store) GetLocalFlag(key string) (bool, error) {
	var out bool
	err := s.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(BucketLocalMeta).Get([]byte(key))
		out = len(v) > 0 && v[0] == 1
		return nil
	})
	return out, err
}

// ActivePSKsSnapshot reads all stored PSK records, psk_generation, and cluster_epoch
// atomically in a single bbolt View transaction.
func (s *Store) ActivePSKsSnapshot() (recs []EncryptedPSK, pskGen uint64, clusterEpoch string, err error) {
	err = s.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		pskGen = getU64(mb, KeyPSKGen)
		if v := mb.Get([]byte(KeyClusterEpoch)); v != nil {
			clusterEpoch = string(v)
		}
		b := tx.Bucket(BucketPSKs)
		return b.ForEach(func(_, v []byte) error {
			var p EncryptedPSK
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			recs = append(recs, p)
			return nil
		})
	})
	slices.SortFunc(recs, func(a, b EncryptedPSK) int {
		if a.KeyID < b.KeyID {
			return -1
		}
		if a.KeyID > b.KeyID {
			return 1
		}
		return 0
	})
	return recs, pskGen, clusterEpoch, err
}

// ListPSKs returns all stored encrypted PSK records ordered by KeyID ascending.
func (s *Store) ListPSKs() ([]EncryptedPSK, uint64, error) {
	recs, gen, _, err := s.ActivePSKsSnapshot()
	return recs, gen, err
}

// ListAgentRegistrations returns all replicated agent registry records.
func (s *Store) ListAgentRegistrations() (map[string]AgentRegRecord, error) {
	out := make(map[string]AgentRegRecord)
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketAgentRegistry)
		return b.ForEach(func(k, v []byte) error {
			var rec AgentRegRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out[string(k)] = rec
			return nil
		})
	})
	return out, err
}

// UpdateAgentRuntime records host-local poll status without touching replicated buckets.
func (s *Store) UpdateAgentRuntime(rec AgentRuntimeRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketAgentRuntime).Put([]byte(rec.AgentID), raw)
	})
}

// GetAgentRuntimeMap returns host-local runtime observations keyed by agent_id.
func (s *Store) GetAgentRuntimeMap() (map[string]AgentRuntimeRecord, error) {
	out := make(map[string]AgentRuntimeRecord)
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketAgentRuntime)
		return b.ForEach(func(k, v []byte) error {
			var rec AgentRuntimeRecord
			if err := json.Unmarshal(v, &rec); err == nil {
				out[string(k)] = rec
			}
			return nil
		})
	})
	return out, err
}

// AddLocalRevocation records an immediate cert serial revocation in local storage.
func (s *Store) AddLocalRevocation(serialHex, reason string) error {
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketLocalRevocations).Put([]byte(serialHex), []byte(reason))
	})
}

// ListLocalRevocations returns all host-local revoked cert serials.
func (s *Store) ListLocalRevocations() (map[string]string, error) {
	out := make(map[string]string)
	err := s.View(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketLocalRevocations).ForEach(func(k, v []byte) error {
			out[string(k)] = string(v)
			return nil
		})
	})
	return out, err
}

// ListInventorySources returns a map of source name -> raw YAML bytes.
func (s *Store) ListInventorySources() (map[string][]byte, uint64, error) {
	out := make(map[string][]byte)
	var gen uint64
	err := s.View(func(tx *bolt.Tx) error {
		gen = getU64(tx.Bucket(BucketMeta), KeyInventoryGen)
		b := tx.Bucket(BucketInventorySources)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			out[string(k)] = append([]byte(nil), v...)
			return nil
		})
	})
	return out, gen, err
}

// GetInventorySource returns the raw YAML for one named source (or nil if absent).
func (s *Store) GetInventorySource(source string) ([]byte, uint64, error) {
	var out []byte
	var gen uint64
	err := s.View(func(tx *bolt.Tx) error {
		gen = getU64(tx.Bucket(BucketMeta), KeyInventoryGen)
		if b := tx.Bucket(BucketInventorySources); b != nil {
			if v := b.Get([]byte(source)); v != nil {
				out = append([]byte(nil), v...)
			}
		}
		return nil
	})
	return out, gen, err
}

// ReplicatedSnapshot is the JSON-serialized format for Raft FSM snapshots
// covering ONLY replicated buckets (never local_meta, local_revocations, or agent_runtime).
type ReplicatedSnapshot struct {
	Meta             map[string][]byte `json:"meta"`
	Configs          map[string][]byte `json:"configs"`
	InventorySources map[string][]byte `json:"inventory_sources,omitempty"`
	PSKs             map[string][]byte `json:"psks"`
	AgentRegistry    map[string][]byte `json:"agent_registry"`
}

// ExportSnapshot serializes all replicated buckets atomically for Raft snapshots.
func (s *Store) ExportSnapshot() ([]byte, error) {
	snap := ReplicatedSnapshot{
		Meta:             make(map[string][]byte),
		Configs:          make(map[string][]byte),
		InventorySources: make(map[string][]byte),
		PSKs:             make(map[string][]byte),
		AgentRegistry:    make(map[string][]byte),
	}
	err := s.View(func(tx *bolt.Tx) error {
		copyBucket := func(bname []byte, dst map[string][]byte) error {
			b := tx.Bucket(bname)
			if b == nil {
				return nil
			}
			return b.ForEach(func(k, v []byte) error {
				dst[string(k)] = append([]byte(nil), v...)
				return nil
			})
		}
		if err := copyBucket(BucketMeta, snap.Meta); err != nil {
			return err
		}
		if err := copyBucket(BucketConfigs, snap.Configs); err != nil {
			return err
		}
		if err := copyBucket(BucketInventorySources, snap.InventorySources); err != nil {
			return err
		}
		if err := copyBucket(BucketPSKs, snap.PSKs); err != nil {
			return err
		}
		return copyBucket(BucketAgentRegistry, snap.AgentRegistry)
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(snap)
}

// RestoreSnapshot replaces replicated buckets atomically while preserving
// host-local buckets (local_meta, local_revocations, agent_runtime).
func (s *Store) RestoreSnapshot(data []byte) error {
	var snap ReplicatedSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("decode snapshot: %w", err)
	}
	return s.Update(func(tx *bolt.Tx) error {
		replace := func(bname []byte, src map[string][]byte) error {
			if tx.Bucket(bname) != nil {
				if err := tx.DeleteBucket(bname); err != nil {
					return err
				}
			}
			b, err := tx.CreateBucket(bname)
			if err != nil {
				return err
			}
			for k, v := range src {
				if err := b.Put([]byte(k), v); err != nil {
					return err
				}
			}
			return nil
		}
		if err := replace(BucketMeta, snap.Meta); err != nil {
			return err
		}
		if err := replace(BucketConfigs, snap.Configs); err != nil {
			return err
		}
		if err := replace(BucketInventorySources, snap.InventorySources); err != nil {
			return err
		}
		if err := replace(BucketPSKs, snap.PSKs); err != nil {
			return err
		}
		return replace(BucketAgentRegistry, snap.AgentRegistry)
	})
}

// PutU64 / GetU64 helpers for internal CP packages operating inside Store.Update/View.
func PutU64(b *bolt.Bucket, key string, val uint64) error { return putU64(b, key, val) }
func GetU64(b *bolt.Bucket, key string) uint64            { return getU64(b, key) }

// LookupAgentReg returns the registration record for agentID if registered.
func (s *Store) LookupAgentReg(agentID string) (AgentRegRecord, bool, error) {
	var rec AgentRegRecord
	var ok bool
	err := s.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(BucketAgentRegistry).Get([]byte(agentID))
		if raw == nil {
			return nil
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("unmarshal agent reg %s: %w", agentID, err)
		}
		ok = true
		return nil
	})
	return rec, ok, err
}

// EnsureRegisteredTx guarantees agentID has an immutable sender_agent_id (1..0xffffff)
// and key_epoch >= 1 inside a Raft FSM bbolt Update transaction.
func EnsureRegisteredTx(tx *bolt.Tx, agentID string) (AgentRegRecord, error) {
	rb := tx.Bucket(BucketAgentRegistry)
	if raw := rb.Get([]byte(agentID)); raw != nil {
		var rec AgentRegRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return AgentRegRecord{}, err
		}
		return rec, nil
	}
	mb := tx.Bucket(BucketMeta)
	nextID := uint32(getU64(mb, KeyNextAgentNumID))
	if nextID == 0 {
		nextID = 1
	}
	if nextID > 0xffffff {
		return AgentRegRecord{}, errors.New("exhausted 24-bit sender_agent_id space")
	}
	rec := AgentRegRecord{
		AgentID:       agentID,
		SenderAgentID: nextID,
		KeyEpoch:      1,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return AgentRegRecord{}, err
	}
	if err := rb.Put([]byte(agentID), raw); err != nil {
		return AgentRegRecord{}, err
	}
	if err := putU64(mb, KeyNextAgentNumID, uint64(nextID)+1); err != nil {
		return AgentRegRecord{}, err
	}
	return rec, nil
}

// BumpKeyEpochTx monotonically increments agentID's key_epoch while preserving sender_agent_id.
func BumpKeyEpochTx(tx *bolt.Tx, agentID string) (AgentRegRecord, error) {
	rec, err := EnsureRegisteredTx(tx, agentID)
	if err != nil {
		return AgentRegRecord{}, err
	}
	rec.KeyEpoch++
	raw, err := json.Marshal(rec)
	if err != nil {
		return AgentRegRecord{}, err
	}
	if err := tx.Bucket(BucketAgentRegistry).Put([]byte(agentID), raw); err != nil {
		return AgentRegRecord{}, err
	}
	return rec, nil
}

// ApplyRotatePSKTx commits a rotated primary PSK inside an FSM bbolt Update transaction,
// demoting any prior primary to secondary and keeping at most 2 active keys.
func ApplyRotatePSKTx(tx *bolt.Tx, newPSK EncryptedPSK) (uint64, error) {
	mb := tx.Bucket(BucketMeta)
	pb := tx.Bucket(BucketPSKs)

	expectedNext := uint32(getU64(mb, KeyNextPSKID))
	if expectedNext == 0 {
		expectedNext = 1
	}
	if newPSK.KeyID != expectedNext {
		return 0, fmt.Errorf("psk key_id conflict: got %d, expected next_psk_id %d", newPSK.KeyID, expectedNext)
	}

	gen := getU64(mb, KeyPSKGen) + 1
	newPSK.CreatedGeneration = gen
	newPSK.State = "primary"

	var toUpdate []EncryptedPSK
	var toDelete [][]byte
	err := pb.ForEach(func(k, v []byte) error {
		var cur EncryptedPSK
		if err := json.Unmarshal(v, &cur); err != nil {
			return err
		}
		switch cur.State {
		case "primary":
			cur.State = "secondary"
			toUpdate = append(toUpdate, cur)
		default:
			toDelete = append(toDelete, append([]byte(nil), k...))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, k := range toDelete {
		if err := pb.Delete(k); err != nil {
			return 0, err
		}
	}
	for _, rec := range toUpdate {
		b, err := json.Marshal(rec)
		if err != nil {
			return 0, err
		}
		if err := pb.Put(u32Key(rec.KeyID), b); err != nil {
			return 0, err
		}
	}
	b, err := json.Marshal(newPSK)
	if err != nil {
		return 0, err
	}
	if err := pb.Put(u32Key(newPSK.KeyID), b); err != nil {
		return 0, err
	}
	if err := putU64(mb, KeyPSKGen, gen); err != nil {
		return 0, err
	}
	if err := putU64(mb, KeyNextPSKID, uint64(newPSK.KeyID)+1); err != nil {
		return 0, err
	}
	return gen, nil
}

// ApplyEmergencyRevokePSKTx purges ALL prior PSK entries immediately (zero grace window)
// and installs replacement as the sole active primary PSK.
func ApplyEmergencyRevokePSKTx(tx *bolt.Tx, _ uint32, replacement EncryptedPSK) (uint64, error) {
	pb := tx.Bucket(BucketPSKs)
	var keys [][]byte
	if err := pb.ForEach(func(k, _ []byte) error {
		keys = append(keys, append([]byte(nil), k...))
		return nil
	}); err != nil {
		return 0, err
	}
	for _, k := range keys {
		if err := pb.Delete(k); err != nil {
			return 0, err
		}
	}
	return ApplyRotatePSKTx(tx, replacement)
}

func u32Key(id uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], id)
	return b[:]
}

func putU64(b *bolt.Bucket, key string, val uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], val)
	return b.Put([]byte(key), buf[:])
}

func getU64(b *bolt.Bucket, key string) uint64 {
	v := b.Get([]byte(key))
	if len(v) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

// MoveAside renames state.db and raft.db in stateDir to timestamped .aside backups.
func MoveAside(stateDir string) ([]string, error) {
	ts := time.Now().UTC().Format("20060102T150405Z")
	var moved []string
	for _, name := range []string{"state.db", "raft.db"} {
		src := filepath.Join(stateDir, name)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		dst := fmt.Sprintf("%s.aside-%s", src, ts)
		if err := os.Rename(src, dst); err != nil {
			return moved, err
		}
		moved = append(moved, dst)
	}
	return moved, nil
}

// RestoreFile copies a validated snapshot or bbolt backup into stateDir/state.db
// atomically with mode 0600 and fsync.
func RestoreFile(backupPath, stateDir string) error {
	in, err := os.Open(backupPath)
	if err != nil {
		return err
	}
	defer in.Close()
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	// Verify valid JSON snapshot or valid bbolt database before replacing.
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		st, err := Open(filepath.Join(stateDir, "state.db"))
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		return st.RestoreSnapshot(raw)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(stateDir, "state.db")
	tmp := dst + ".restore-tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Validate bbolt file integrity and required schema bucket before swapping.
	checkDB, err := bolt.Open(tmp, 0o600, &bolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup file is not a valid bbolt database: %w", err)
	}
	validErr := checkDB.View(func(tx *bolt.Tx) error {
		if tx.Bucket(BucketMeta) == nil {
			return errors.New("backup bbolt missing required meta bucket")
		}
		return nil
	})
	_ = checkDB.Close()
	if validErr != nil {
		_ = os.Remove(tmp)
		return validErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(stateDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// StoreBucketEntryInspection holds one decoded/redacted bbolt key-value entry.
type StoreBucketEntryInspection struct {
	Key       string
	ValueKind string
	ValueText string
	SizeBytes uint64
	Redacted  bool
}

// StoreBucketInspection summarizes one bbolt bucket.
type StoreBucketInspection struct {
	Name       string
	Replicated bool
	KeyCount   uint32
	TotalBytes uint64
	Entries    []StoreBucketEntryInspection
}

// StoreLocalMetaInspection captures host-local HWM and recovery flags.
type StoreLocalMetaInspection struct {
	HWMGeneration           uint64
	ExternalHWMGeneration   uint64
	ExternalHWMAppliedIndex uint64
	Joining                 bool
	RecoveryPending         bool
	StateDBPath             string
	StateDBSizeBytes        uint64
}

// StoreInspection is a complete read-only snapshot of every bucket in state.db
// with PSK ciphertext bytes strictly redacted.
type StoreInspection struct {
	Meta             MetaSnapshot
	LocalMeta        StoreLocalMetaInspection
	Buckets          []StoreBucketInspection
	AgentRegistry    []AgentRegRecord
	AgentRuntime     []AgentRuntimeRecord
	LocalRevocations map[string]string
	PSKs             []EncryptedPSK
}

// InspectAll reads every bucket in state.db atomically for UI/operator inspection,
// strictly redacting PSK ciphertext bytes so encrypted key material never leaves the CP.
func (s *Store) InspectAll() (*StoreInspection, error) {
	out := &StoreInspection{
		LocalRevocations: make(map[string]string),
	}
	if fi, err := os.Stat(s.path); err == nil {
		out.LocalMeta.StateDBSizeBytes = uint64(fi.Size())
	}
	out.LocalMeta.StateDBPath = s.path
	if ext, err := s.readExternalHWM(); err == nil {
		out.LocalMeta.ExternalHWMGeneration = ext.TotalGeneration
		out.LocalMeta.ExternalHWMAppliedIndex = ext.AppliedIndex
	}

	type bucketSpec struct {
		name       []byte
		replicated bool
	}
	specs := []bucketSpec{
		{BucketMeta, true},
		{BucketConfigs, true},
		{BucketInventorySources, true},
		{BucketPSKs, true},
		{BucketAgentRegistry, true},
		{BucketAgentRuntime, false},
		{BucketLocalRevocations, false},
		{BucketLocalMeta, false},
	}

	err := s.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		if mb != nil {
			out.Meta.AppliedIndex = getU64(mb, KeyAppliedIndex)
			out.Meta.MeshGen = getU64(mb, KeyMeshGen)
			out.Meta.InventoryGen = getU64(mb, KeyInventoryGen)
			out.Meta.PSKGen = getU64(mb, KeyPSKGen)
			out.Meta.MutationSeq = getU64(mb, KeyMutationSeq)
			out.Meta.FeatureLevel = uint32(getU64(mb, KeyFeatureLevel))
			if v := mb.Get([]byte(KeyClusterEpoch)); v != nil {
				out.Meta.ClusterEpoch = string(v)
			}
			out.Meta.NextAgentNumID = uint32(getU64(mb, KeyNextAgentNumID))
			out.Meta.NextPSKID = uint32(getU64(mb, KeyNextPSKID))
		}
		if lb := tx.Bucket(BucketLocalMeta); lb != nil {
			out.LocalMeta.HWMGeneration = getU64(lb, LocalKeyHWMGen)
			if v := lb.Get([]byte(LocalKeyJoining)); len(v) > 0 && v[0] == 1 {
				out.LocalMeta.Joining = true
			}
			if v := lb.Get([]byte(LocalKeyRecoveryPending)); len(v) > 0 && v[0] == 1 {
				out.LocalMeta.RecoveryPending = true
			}
		}

		for _, sp := range specs {
			b := tx.Bucket(sp.name)
			bi := StoreBucketInspection{
				Name:       string(sp.name),
				Replicated: sp.replicated,
			}
			if b != nil {
				_ = b.ForEach(func(k, v []byte) error {
					bi.KeyCount++
					bi.TotalBytes += uint64(len(k) + len(v))
					ent := StoreBucketEntryInspection{
						Key:       string(k),
						SizeBytes: uint64(len(v)),
					}
					switch string(sp.name) {
					case string(BucketMeta):
						if string(k) == KeyClusterEpoch {
							ent.ValueKind = "string"
							ent.ValueText = string(v)
						} else if len(v) == 8 {
							ent.ValueKind = "uint64"
							ent.ValueText = fmt.Sprintf("%d", binary.BigEndian.Uint64(v))
						} else {
							ent.ValueKind = "string"
							ent.ValueText = string(v)
						}
					case string(BucketLocalMeta):
						if string(k) == LocalKeyHWMGen && len(v) == 8 {
							ent.ValueKind = "uint64"
							ent.ValueText = fmt.Sprintf("%d", binary.BigEndian.Uint64(v))
						} else if len(v) == 1 {
							ent.ValueKind = "bool"
							ent.ValueText = fmt.Sprintf("%t", v[0] == 1)
						} else {
							ent.ValueKind = "string"
							ent.ValueText = string(v)
						}
					case string(BucketConfigs), string(BucketInventorySources):
						ent.ValueKind = "yaml"
						ent.ValueText = string(v)
					case string(BucketPSKs):
						if len(k) == 4 {
							ent.Key = fmt.Sprintf("psk/%d", binary.BigEndian.Uint32(k))
						}
						var p EncryptedPSK
						if err := json.Unmarshal(v, &p); err == nil {
							redactedView := map[string]any{
								"key_id":             p.KeyID,
								"fingerprint":        p.Fingerprint,
								"state":              p.State,
								"created_generation": p.CreatedGeneration,
								"ciphertext_bytes":   len(p.Ciphertext),
								"ciphertext":         "[REDACTED]",
							}
							bJSON, _ := json.MarshalIndent(redactedView, "", "  ")
							ent.ValueKind = "redacted"
							ent.ValueText = string(bJSON)
							ent.Redacted = true
							p.Ciphertext = nil
							out.PSKs = append(out.PSKs, p)
						} else {
							ent.ValueKind = "redacted"
							ent.ValueText = "[REDACTED]"
							ent.Redacted = true
						}
					case string(BucketAgentRegistry):
						ent.ValueKind = "json"
						ent.ValueText = string(v)
						var rec AgentRegRecord
						if err := json.Unmarshal(v, &rec); err == nil {
							out.AgentRegistry = append(out.AgentRegistry, rec)
						}
					case string(BucketAgentRuntime):
						ent.ValueKind = "json"
						ent.ValueText = string(v)
						var rec AgentRuntimeRecord
						if err := json.Unmarshal(v, &rec); err == nil {
							out.AgentRuntime = append(out.AgentRuntime, rec)
						}
					case string(BucketLocalRevocations):
						ent.ValueKind = "string"
						ent.ValueText = string(v)
						out.LocalRevocations[string(k)] = string(v)
					}
					bi.Entries = append(bi.Entries, ent)
					return nil
				})
			}
			out.Buckets = append(out.Buckets, bi)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out.PSKs, func(a, b EncryptedPSK) int {
		if a.KeyID < b.KeyID {
			return -1
		}
		if a.KeyID > b.KeyID {
			return 1
		}
		return 0
	})
	slices.SortFunc(out.AgentRegistry, func(a, b AgentRegRecord) int {
		if a.AgentID < b.AgentID {
			return -1
		}
		if a.AgentID > b.AgentID {
			return 1
		}
		return 0
	})
	slices.SortFunc(out.AgentRuntime, func(a, b AgentRuntimeRecord) int {
		if a.AgentID < b.AgentID {
			return -1
		}
		if a.AgentID > b.AgentID {
			return 1
		}
		return 0
	})
	return out, nil
}
