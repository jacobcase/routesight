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

	"github.com/jacobcase/routesight/go/internal/platform"
	bolt "go.etcd.io/bbolt"
)

var (
	BucketMeta             = []byte("meta")
	BucketConfigs          = []byte("configs")
	BucketInventorySources = []byte("inventory_sources")
	BucketPSKs             = []byte("psks")
	BucketAgentRegistry    = []byte("agent_registry")
	BucketHostPolicy       = []byte("host_policy")       // replicated HostPolicy YAML + deny_list + stored CRLs
	BucketAuditIntents     = []byte("audit_intents")     // replicated durable audit-intent records (pruned in batches)
	BucketClusterMembers   = []byte("cluster_members")   // replicated membership identity pins
	BucketPendingJoins     = []byte("pending_joins")     // replicated pending join registrations
	BucketKeyCheck         = []byte("key_check")         // replicated AEAD master-key verification record
	BucketAgentRuntime     = []byte("agent_runtime")     // local-only (not replicated in snapshots)
	BucketLocalRevocations = []byte("local_revocations") // local-only (host-scoped revocations)
	BucketLocalMeta        = []byte("local_meta")        // local-only (hwm, joining, recovery_pending)
)

const (
	KeyAppliedIndex       = "applied_index"
	KeyMeshGen            = "mesh_generation"
	KeyInventoryGen       = "inventory_generation"
	KeyPSKGen             = "psk_generation"
	KeyHostPolicyGen      = "host_policy_generation"
	KeyMutationSeq        = "mutation_seq"
	KeyFeatureLevel       = "feature_level"
	KeyClusterEpoch       = "cluster_epoch"
	KeyNextAgentNumID     = "next_agent_num_id"
	KeyNextPSKID          = "next_psk_id"
	KeyMaxLeaderTimeNS    = "max_leader_time_ns"
	KeyRecoveryHold       = "recovery_hold"
	KeyHostPolicyRequired = "host_policy_required"

	KeyMeshYAML       = "mesh_yaml"
	KeyInventoryYAML  = "inventory_yaml"
	KeyHostPolicyYAML = "host_policy_yaml"
	KeyKeyCheckRecord = "key_check_record"

	LocalKeyHWMGen          = "hwm_generation"
	LocalKeyJoining         = "joining"
	LocalKeyRecoveryPending = "recovery_pending"
	LocalKeyRecoveryRecord  = "offline_recovery_record"
)

// KeyCheckRecord is a 32-byte random check secret encrypted with MasterKey on first
// cluster commit so VerifyMasterKey and Join checks work even with 0 PSKs.
type KeyCheckRecord struct {
	Ciphertext  []byte `json:"ciphertext"`
	Fingerprint string `json:"fingerprint"`
}

// AuditIntentRecord carries durable pre-computed attribution and redacted diff
// inside Raft so a leader crash between commit and audit.jsonl fsync is synthesized
// on recovery/failover (docs/security-spec.md §Emission ordering and crash recovery).
type AuditIntentRecord struct {
	MutationSeq      uint64         `json:"mutation_seq"`
	Time             string         `json:"time"`
	RPC              string         `json:"rpc"`
	Action           string         `json:"action"`
	PrincipalType    string         `json:"principal_type"`
	Subject          string         `json:"subject"`
	Role             string         `json:"role"`
	CertSAN          string         `json:"cert_san,omitempty"`
	CertFingerprint  string         `json:"cert_fingerprint,omitempty"`
	SourceIP         string         `json:"source_ip,omitempty"`
	LocalUID         *uint32        `json:"local_uid,omitempty"`
	LocalPID         *int32         `json:"local_pid,omitempty"`
	ViaNode          string         `json:"via_node,omitempty"`
	RequestHash      string         `json:"request_hash"`
	GenerationBefore uint64         `json:"generation_before"`
	GenerationAfter  uint64         `json:"generation_after"`
	Diff             map[string]any `json:"diff,omitempty"`
	Attrs            map[string]any `json:"attrs,omitempty"`
	LeaderNode       string         `json:"leader_node"`
}

// ClusterMemberPin pins a member's Raft ServerID to its cluster.identity SAN.
type ClusterMemberPin struct {
	NodeID     string `json:"node_id"`
	ServerID   string `json:"server_id"`
	Identity   string `json:"identity"`
	Address    string `json:"address"`
	Suffrage   string `json:"suffrage"` // "voter" | "nonvoter"
	JoinedUnix int64  `json:"joined_unix"`
}

// PendingJoinRecord registers an authorized joining node identity prior to Cluster.Announce.
type PendingJoinRecord struct {
	NodeID         string `json:"node_id"`
	Identity       string `json:"identity"`
	RegisteredUnix int64  `json:"registered_unix"`
}

// OfflineRecoveryRecord is written by offline `cp cluster recover` and cleared only after
// the node boots, writes `cp:cluster:recovered`, and commits replicated recovery flags.
type OfflineRecoveryRecord struct {
	LocalUID  uint32   `json:"local_uid"`
	Voters    []string `json:"voters"`
	Reason    string   `json:"reason"`
	Timestamp string   `json:"timestamp"`
}

// EncryptedPSK is the durable at-rest representation of one time-windowed probe PSK generation.
type EncryptedPSK struct {
	KeyID             uint32 `json:"key_id"`
	PSKName           string `json:"psk_name,omitempty"`
	Generation        uint64 `json:"generation,omitempty"`
	Ciphertext        []byte `json:"ciphertext,omitempty"`
	Fingerprint       string `json:"fingerprint"`
	State             string `json:"state"` // "active" | "pending" | "expired" | "revoked" (legacy: "primary"|"secondary")
	CreatedGeneration uint64 `json:"created_generation"`
	ValidFromNS       int64  `json:"valid_from_ns,omitempty"`
	ExpiresAtNS       int64  `json:"expires_at_ns,omitempty"` // 0 means unbounded (null)
	Revoked           bool   `json:"revoked,omitempty"`
	Emergency         bool   `json:"emergency,omitempty"`
	Reason            string `json:"reason,omitempty"`
	IdempotencyToken  string `json:"idempotency_token,omitempty"`
}

// EffectiveStatus computes the closed status enum {active, pending, expired, revoked} at now.
func (p EncryptedPSK) EffectiveStatus(now time.Time) string {
	if p.Revoked || p.State == "revoked" {
		return "revoked"
	}
	nowNS := now.UnixNano()
	if p.ValidFromNS > 0 && nowNS < p.ValidFromNS {
		return "pending"
	}
	if p.ExpiresAtNS > 0 && nowNS >= p.ExpiresAtNS {
		return "expired"
	}
	return "active"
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
	AppliedIndex       uint64
	MeshGen            uint64
	InventoryGen       uint64
	PSKGen             uint64
	HostPolicyGen      uint64
	MutationSeq        uint64
	FeatureLevel       uint32
	ClusterEpoch       string
	NextAgentNumID     uint32
	NextPSKID          uint32
	MaxLeaderTimeNS    int64
	RecoveryHold       bool
	HostPolicyRequired bool
}

// Store wraps state.db with FreelistMapType and strict 0600 permissions.
type Store struct {
	mu   sync.RWMutex
	path string
	db   *bolt.DB
}

// Open opens or initializes state.db at path with FreelistMapType, 10s flock timeout,
// and startup O_NOFOLLOW/0600 hardening (docs/security-spec.md §772, §833).
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := platform.HardenStateFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("harden state.db %s: %w", path, err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{
		Timeout:      10 * time.Second,
		FreelistType: bolt.FreelistMapType,
	})
	if err != nil {
		return nil, fmt.Errorf("open state.db %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)

	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{
			BucketMeta, BucketConfigs, BucketInventorySources, BucketPSKs,
			BucketAgentRegistry, BucketHostPolicy, BucketAuditIntents,
			BucketClusterMembers, BucketPendingJoins, BucketKeyCheck,
			BucketAgentRuntime, BucketLocalRevocations, BucketLocalMeta,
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
		m.HostPolicyGen = getU64(b, KeyHostPolicyGen)
		m.MutationSeq = getU64(b, KeyMutationSeq)
		m.FeatureLevel = uint32(getU64(b, KeyFeatureLevel))
		if v := b.Get([]byte(KeyClusterEpoch)); v != nil {
			m.ClusterEpoch = string(v)
		}
		m.NextAgentNumID = uint32(getU64(b, KeyNextAgentNumID))
		m.NextPSKID = uint32(getU64(b, KeyNextPSKID))
		m.MaxLeaderTimeNS = int64(getU64(b, KeyMaxLeaderTimeNS))
		m.RecoveryHold = getU64(b, KeyRecoveryHold) == 1
		m.HostPolicyRequired = getU64(b, KeyHostPolicyRequired) == 1
		return nil
	})
	return m, err
}

// TotalGeneration returns mesh_generation + inventory_generation + psk_generation + host_policy_generation
// for HWM anti-rollback tracking.
func (m MetaSnapshot) TotalGeneration() uint64 {
	return m.MeshGen + m.InventoryGen + m.PSKGen + m.HostPolicyGen
}

// GetHostPolicy returns the replicated HostPolicy YAML and generation from state.db.
func (s *Store) GetHostPolicy() ([]byte, uint64, error) {
	var raw []byte
	var gen uint64
	err := s.View(func(tx *bolt.Tx) error {
		gen = getU64(tx.Bucket(BucketMeta), KeyHostPolicyGen)
		if b := tx.Bucket(BucketHostPolicy); b != nil {
			if v := b.Get([]byte(KeyHostPolicyYAML)); v != nil {
				raw = append([]byte(nil), v...)
			}
		}
		return nil
	})
	return raw, gen, err
}

// GetKeyCheckRecord returns the replicated master-key verification record if present.
func (s *Store) GetKeyCheckRecord() (*KeyCheckRecord, error) {
	var rec *KeyCheckRecord
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketKeyCheck)
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(KeyKeyCheckRecord))
		if len(raw) == 0 {
			return nil
		}
		var kc KeyCheckRecord
		if err := json.Unmarshal(raw, &kc); err != nil {
			return err
		}
		rec = &kc
		return nil
	})
	return rec, err
}

// ListAuditIntents returns all unpruned durable audit-intent records ordered by MutationSeq ascending.
func (s *Store) ListAuditIntents() ([]AuditIntentRecord, error) {
	var out []AuditIntentRecord
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketAuditIntents)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec AuditIntentRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out = append(out, rec)
			return nil
		})
	})
	slices.SortFunc(out, func(a, b AuditIntentRecord) int {
		if a.MutationSeq < b.MutationSeq {
			return -1
		}
		if a.MutationSeq > b.MutationSeq {
			return 1
		}
		return 0
	})
	return out, err
}

// ListClusterMembers returns all replicated cluster membership pins.
func (s *Store) ListClusterMembers() ([]ClusterMemberPin, error) {
	var out []ClusterMemberPin
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketClusterMembers)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec ClusterMemberPin
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out = append(out, rec)
			return nil
		})
	})
	return out, err
}

// ListPendingJoins returns all replicated pending join registrations.
func (s *Store) ListPendingJoins() ([]PendingJoinRecord, error) {
	var out []PendingJoinRecord
	err := s.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketPendingJoins)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec PendingJoinRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out = append(out, rec)
			return nil
		})
	})
	return out, err
}

// WriteLocalRecoveryRecord persists an offline recovery record in local_meta.
func (s *Store) WriteLocalRecoveryRecord(rec OfflineRecoveryRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketLocalMeta).Put([]byte(LocalKeyRecoveryRecord), raw)
	})
}

// ReadLocalRecoveryRecord reads an uncleared offline recovery record if present.
func (s *Store) ReadLocalRecoveryRecord() (*OfflineRecoveryRecord, error) {
	var out *OfflineRecoveryRecord
	err := s.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(BucketLocalMeta).Get([]byte(LocalKeyRecoveryRecord))
		if len(v) == 0 {
			return nil
		}
		var rec OfflineRecoveryRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		out = &rec
		return nil
	})
	return out, err
}

// ClearLocalRecoveryRecord removes the local offline recovery record once replicated.
func (s *Store) ClearLocalRecoveryRecord() error {
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketLocalMeta).Delete([]byte(LocalKeyRecoveryRecord))
	})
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

// ErrHWMWrite indicates an I/O failure writing applied-index.high-water (classified as
// audit sink_failure rather than hwm_violation per docs/security-spec.md §780).
var ErrHWMWrite = errors.New("hwm write failed")

// CheckAndUpdateHWM enforces host-local high-water mark anti-rollback using both
// an external atomic-fsynced sibling file (<state_dir>/applied-index.high-water)
// and BucketLocalMeta (docs/security-spec.md §Anti-rollback).
// Missing external HWM beside a non-empty state.db triggers an anti-rollback violation.
func (s *Store) CheckAndUpdateHWM() (uint64, error) {
	var curGen, curIdx, localGen uint64
	var joining bool
	if err := s.View(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		lb := tx.Bucket(BucketLocalMeta)
		curGen = getU64(mb, KeyMeshGen) + getU64(mb, KeyInventoryGen) + getU64(mb, KeyPSKGen) + getU64(mb, KeyHostPolicyGen)
		curIdx = getU64(mb, KeyAppliedIndex)
		localGen = getU64(lb, LocalKeyHWMGen)
		if jv := lb.Get([]byte(LocalKeyJoining)); len(jv) > 0 && jv[0] == 1 {
			joining = true
		}
		return nil
	}); err != nil {
		return 0, err
	}

	ext, exists, err := s.readExternalHWM()
	if err != nil {
		return 0, err
	}
	if !exists {
		if (curIdx > 0 || curGen > 0) && !joining {
			return 0, fmt.Errorf("anti-rollback violation: applied-index.high-water missing beside non-empty state.db (applied_index=%d gen=%d)", curIdx, curGen)
		}
		// Empty first-start store: initialize applied-index.high-water at 0.
		if err := s.writeExternalHWM(hwmRecord{TotalGeneration: curGen, AppliedIndex: curIdx}); err != nil {
			return 0, fmt.Errorf("%w: %v", ErrHWMWrite, err)
		}
		return curGen, nil
	}

	hwmGen := max(localGen, ext.TotalGeneration)
	hwmIdx := ext.AppliedIndex

	if !joining {
		if curGen < hwmGen {
			return hwmGen, fmt.Errorf("anti-rollback violation: state generation %d < local high-water mark %d", curGen, hwmGen)
		}
		if curIdx < hwmIdx {
			return hwmGen, fmt.Errorf("anti-rollback violation: applied_index %d < local high-water mark %d", curIdx, hwmIdx)
		}
	}
	if curGen > hwmGen || curIdx > hwmIdx || joining {
		if err := s.writeExternalHWM(hwmRecord{TotalGeneration: curGen, AppliedIndex: curIdx}); err != nil {
			return hwmGen, fmt.Errorf("%w: %v", ErrHWMWrite, err)
		}
		if err := s.Update(func(tx *bolt.Tx) error {
			return putU64(tx.Bucket(BucketLocalMeta), LocalKeyHWMGen, curGen)
		}); err != nil {
			return hwmGen, fmt.Errorf("%w: %v", ErrHWMWrite, err)
		}
		hwmGen = curGen
	}
	return hwmGen, nil
}

// ResetHWM resets both the external HWM file and local_meta HWM to the current
// replicated state (called AFTER Raft commit in crash-safe ResetHWM ordering).
func (s *Store) ResetHWM() (uint64, error) {
	var curGen, curIdx uint64
	err := s.Update(func(tx *bolt.Tx) error {
		mb := tx.Bucket(BucketMeta)
		lb := tx.Bucket(BucketLocalMeta)
		curGen = getU64(mb, KeyMeshGen) + getU64(mb, KeyInventoryGen) + getU64(mb, KeyPSKGen) + getU64(mb, KeyHostPolicyGen)
		curIdx = getU64(mb, KeyAppliedIndex)
		return putU64(lb, LocalKeyHWMGen, curGen)
	})
	if err != nil {
		return 0, err
	}
	if err := s.writeExternalHWM(hwmRecord{TotalGeneration: curGen, AppliedIndex: curIdx}); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrHWMWrite, err)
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

func (s *Store) readExternalHWM() (hwmRecord, bool, error) {
	if _, err := platform.HardenStateFile(s.hwmPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return hwmRecord{}, false, fmt.Errorf("harden external hwm: %w", err)
	}
	raw, err := os.ReadFile(s.hwmPath())
	if errors.Is(err, os.ErrNotExist) {
		return hwmRecord{}, false, nil
	}
	if err != nil {
		return hwmRecord{}, true, fmt.Errorf("read external hwm: %w", err)
	}
	var rec hwmRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return hwmRecord{}, true, fmt.Errorf("parse external hwm: %w", err)
	}
	return rec, true, nil
}

func (s *Store) writeExternalHWM(rec hwmRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dst := s.hwmPath()
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".applied-index.high-water-*.tmp")
	if err != nil {
		return fmt.Errorf("write external hwm: %w", err)
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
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
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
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
	HostPolicy       map[string][]byte `json:"host_policy,omitempty"`
	AuditIntents     map[string][]byte `json:"audit_intents,omitempty"`
	ClusterMembers   map[string][]byte `json:"cluster_members,omitempty"`
	PendingJoins     map[string][]byte `json:"pending_joins,omitempty"`
	KeyCheck         map[string][]byte `json:"key_check,omitempty"`
}

// ExportSnapshot serializes all replicated buckets atomically for Raft snapshots.
func (s *Store) ExportSnapshot() ([]byte, error) {
	snap := ReplicatedSnapshot{
		Meta:             make(map[string][]byte),
		Configs:          make(map[string][]byte),
		InventorySources: make(map[string][]byte),
		PSKs:             make(map[string][]byte),
		AgentRegistry:    make(map[string][]byte),
		HostPolicy:       make(map[string][]byte),
		AuditIntents:     make(map[string][]byte),
		ClusterMembers:   make(map[string][]byte),
		PendingJoins:     make(map[string][]byte),
		KeyCheck:         make(map[string][]byte),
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
		for _, pair := range []struct {
			b []byte
			m map[string][]byte
		}{
			{BucketMeta, snap.Meta},
			{BucketConfigs, snap.Configs},
			{BucketInventorySources, snap.InventorySources},
			{BucketPSKs, snap.PSKs},
			{BucketAgentRegistry, snap.AgentRegistry},
			{BucketHostPolicy, snap.HostPolicy},
			{BucketAuditIntents, snap.AuditIntents},
			{BucketClusterMembers, snap.ClusterMembers},
			{BucketPendingJoins, snap.PendingJoins},
			{BucketKeyCheck, snap.KeyCheck},
		} {
			if err := copyBucket(pair.b, pair.m); err != nil {
				return err
			}
		}
		return nil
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
		for _, pair := range []struct {
			b []byte
			m map[string][]byte
		}{
			{BucketMeta, snap.Meta},
			{BucketConfigs, snap.Configs},
			{BucketInventorySources, snap.InventorySources},
			{BucketPSKs, snap.PSKs},
			{BucketAgentRegistry, snap.AgentRegistry},
			{BucketHostPolicy, snap.HostPolicy},
			{BucketAuditIntents, snap.AuditIntents},
			{BucketClusterMembers, snap.ClusterMembers},
			{BucketPendingJoins, snap.PendingJoins},
			{BucketKeyCheck, snap.KeyCheck},
		} {
			if err := replace(pair.b, pair.m); err != nil {
				return err
			}
		}
		return nil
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

// ApplyRotatePSKTx commits a time-windowed PSK rotation inside an FSM bbolt Update
// transaction (docs/security-spec.md §PSK validity windows and rotation):
//   - Checks idempotency_token against the newest generation to prevent duplicate rotation on retry.
//   - Normal rotation sets outgoing generation's expires_at = K_new.valid_from + overlapWindow.
//   - Emergency rotation tombstones all prior generations (revoked=true, ciphertext scrubbed).
//   - Scrubs ciphertext on generations past expires_at + maxDriftGrace.
func ApplyRotatePSKTx(tx *bolt.Tx, newPSK EncryptedPSK, overlapWindow, maxDriftGrace time.Duration, effectiveNowNS int64) (uint64, EncryptedPSK, bool, error) {
	mb := tx.Bucket(BucketMeta)
	pb := tx.Bucket(BucketPSKs)

	if overlapWindow <= 0 {
		overlapWindow = 24 * time.Hour
	}
	if maxDriftGrace <= 0 {
		maxDriftGrace = 60 * time.Second
	}
	if effectiveNowNS <= 0 {
		effectiveNowNS = time.Now().UnixNano()
	}
	if curMax := int64(getU64(mb, KeyMaxLeaderTimeNS)); effectiveNowNS < curMax {
		effectiveNowNS = curMax
	}
	_ = putU64(mb, KeyMaxLeaderTimeNS, uint64(effectiveNowNS))

	// Check idempotency against the latest existing generation.
	var existing []EncryptedPSK
	if err := pb.ForEach(func(_, v []byte) error {
		var cur EncryptedPSK
		if err := json.Unmarshal(v, &cur); err != nil {
			return err
		}
		existing = append(existing, cur)
		return nil
	}); err != nil {
		return 0, EncryptedPSK{}, false, err
	}
	slices.SortFunc(existing, func(a, b EncryptedPSK) int {
		if a.KeyID < b.KeyID {
			return -1
		}
		if a.KeyID > b.KeyID {
			return 1
		}
		return 0
	})
	if newPSK.IdempotencyToken != "" && len(existing) > 0 {
		newest := existing[len(existing)-1]
		if newest.IdempotencyToken == newPSK.IdempotencyToken {
			return getU64(mb, KeyPSKGen), newest, false, nil
		}
	}

	expectedNext := uint32(getU64(mb, KeyNextPSKID))
	if expectedNext == 0 {
		expectedNext = 1
	}
	if newPSK.KeyID != expectedNext {
		return 0, EncryptedPSK{}, false, fmt.Errorf("psk key_id conflict: got %d, expected next_psk_id %d", newPSK.KeyID, expectedNext)
	}

	gen := getU64(mb, KeyPSKGen) + 1
	newPSK.CreatedGeneration = gen
	newPSK.Generation = gen
	if newPSK.ValidFromNS <= 0 {
		newPSK.ValidFromNS = effectiveNowNS
	}
	newPSK.State = "active"
	if newPSK.ValidFromNS > effectiveNowNS {
		newPSK.State = "pending"
	}

	for _, cur := range existing {
		changed := false
		if newPSK.Emergency {
			if !cur.Revoked {
				cur.Revoked = true
				cur.State = "revoked"
				if cur.ExpiresAtNS == 0 || cur.ExpiresAtNS > effectiveNowNS {
					cur.ExpiresAtNS = effectiveNowNS
				}
				cur.Ciphertext = nil
				changed = true
			}
		} else {
			if !cur.Revoked && cur.ExpiresAtNS == 0 {
				cur.ExpiresAtNS = newPSK.ValidFromNS + overlapWindow.Nanoseconds()
				changed = true
			}
			// Scrub ciphertext of already-revoked or past-grace generations.
			if cur.Revoked || (cur.ExpiresAtNS > 0 && effectiveNowNS >= cur.ExpiresAtNS+maxDriftGrace.Nanoseconds()) {
				if len(cur.Ciphertext) > 0 {
					cur.Ciphertext = nil
					cur.State = "expired"
					if cur.Revoked {
						cur.State = "revoked"
					}
					changed = true
				}
			}
		}
		if changed {
			b, err := json.Marshal(cur)
			if err != nil {
				return 0, EncryptedPSK{}, false, err
			}
			if err := pb.Put(u32Key(cur.KeyID), b); err != nil {
				return 0, EncryptedPSK{}, false, err
			}
		}
	}

	b, err := json.Marshal(newPSK)
	if err != nil {
		return 0, EncryptedPSK{}, false, err
	}
	if err := pb.Put(u32Key(newPSK.KeyID), b); err != nil {
		return 0, EncryptedPSK{}, false, err
	}
	if err := putU64(mb, KeyPSKGen, gen); err != nil {
		return 0, EncryptedPSK{}, false, err
	}
	if err := putU64(mb, KeyNextPSKID, uint64(newPSK.KeyID)+1); err != nil {
		return 0, EncryptedPSK{}, false, err
	}
	return gen, newPSK, true, nil
}

// ApplyEmergencyRevokePSKTx verifies revokedKeyID exists (when non-zero), tombstones
// all prior PSKs immediately (scrubbing ciphertext), and activates replacement immediately.
func ApplyEmergencyRevokePSKTx(tx *bolt.Tx, revokedKeyID uint32, replacement EncryptedPSK, effectiveNowNS int64) (uint64, EncryptedPSK, bool, error) {
	pb := tx.Bucket(BucketPSKs)
	if revokedKeyID != 0 {
		if pb.Get(u32Key(revokedKeyID)) == nil {
			return 0, EncryptedPSK{}, false, fmt.Errorf("psk key_id %d not found", revokedKeyID)
		}
	}
	replacement.Emergency = true
	if effectiveNowNS <= 0 {
		effectiveNowNS = time.Now().UnixNano()
	}
	replacement.ValidFromNS = effectiveNowNS
	return ApplyRotatePSKTx(tx, replacement, 0, 0, effectiveNowNS)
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

// MoveAside atomically replaces any prior .aside backup with state.db, raft.db,
// and snapshots/ in stateDir (keeping at most one moved-aside copy per security-spec.md §785).
func MoveAside(stateDir string) ([]string, error) {
	var moved []string
	for _, name := range []string{"state.db", "raft.db", "snapshots"} {
		src := filepath.Join(stateDir, name)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		dst := src + ".aside"
		_ = os.RemoveAll(dst)
		if err := os.Rename(src, dst); err != nil {
			return moved, err
		}
		moved = append(moved, dst)
	}
	return moved, nil
}

// CleanupAside removes any leftover *.aside files/directories in stateDir once a
// rejoined node is promoted to voter or a PSK is deleted (security-spec.md §785).
func CleanupAside(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if len(e.Name()) > 6 && (e.Name()[len(e.Name())-6:] == ".aside" || bytes.Contains([]byte(e.Name()), []byte(".aside-"))) {
			_ = os.RemoveAll(filepath.Join(stateDir, e.Name()))
		}
	}
	return nil
}

// RestoreFile copies a validated JSON snapshot or bbolt backup into stateDir/state.db
// using streaming I/O + exclusive temp file (0600), removes stale raft.db/snapshots/,
// and sets replicated recovery_hold + host_policy_required flags.
func RestoreFile(backupPath, stateDir string) error {
	in, err := os.Open(backupPath)
	if err != nil {
		return err
	}
	defer in.Close()

	// Peek first 64 bytes to detect JSON snapshot vs binary bbolt file.
	var peek [64]byte
	n, perr := io.ReadFull(in, peek[:])
	if perr != nil && !errors.Is(perr, io.EOF) && !errors.Is(perr, io.ErrUnexpectedEOF) {
		return perr
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}

	// Remove stale raft.db and snapshots/ so Raft cannot replay mismatched old logs over restored state.
	_ = os.Remove(filepath.Join(stateDir, "raft.db"))
	_ = os.RemoveAll(filepath.Join(stateDir, "snapshots"))

	if bytes.HasPrefix(bytes.TrimSpace(peek[:n]), []byte("{")) {
		raw, err := io.ReadAll(io.LimitReader(in, 256<<20))
		if err != nil {
			return err
		}
		st, err := Open(filepath.Join(stateDir, "state.db"))
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		if err := st.RestoreSnapshot(raw); err != nil {
			return err
		}
		return st.Update(func(tx *bolt.Tx) error {
			mb := tx.Bucket(BucketMeta)
			_ = putU64(mb, KeyRecoveryHold, 1)
			return putU64(mb, KeyHostPolicyRequired, 1)
		})
	}

	dst := filepath.Join(stateDir, "state.db")
	f, err := os.CreateTemp(stateDir, ".state.db.restore-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := io.Copy(f, in); err != nil {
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
	checkDB, err := bolt.Open(tmp, 0o600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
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
	if ext, exists, err := s.readExternalHWM(); err == nil && exists {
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
		{BucketHostPolicy, true},
		{BucketAuditIntents, true},
		{BucketClusterMembers, true},
		{BucketPendingJoins, true},
		{BucketKeyCheck, true},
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
					case string(BucketConfigs), string(BucketInventorySources), string(BucketHostPolicy):
						ent.ValueKind = "yaml"
						ent.ValueText = string(v)
					case string(BucketAuditIntents), string(BucketClusterMembers), string(BucketPendingJoins):
						ent.ValueKind = "json"
						ent.ValueText = string(v)
					case string(BucketKeyCheck):
						var kc KeyCheckRecord
						if err := json.Unmarshal(v, &kc); err == nil {
							redactedView := map[string]any{
								"fingerprint":      kc.Fingerprint,
								"ciphertext_bytes": len(kc.Ciphertext),
								"ciphertext":       "[REDACTED]",
							}
							bJSON, _ := json.MarshalIndent(redactedView, "", "  ")
							ent.ValueKind = "redacted"
							ent.ValueText = string(bJSON)
							ent.Redacted = true
						} else {
							ent.ValueKind = "redacted"
							ent.ValueText = "[REDACTED]"
							ent.Redacted = true
						}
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
