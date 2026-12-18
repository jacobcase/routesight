package store_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/cp/store"
	bolt "go.etcd.io/bbolt"
)

func TestHWMDetectsMissingFileAndRollback(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Fresh DB with totalGen==0 initializes HWM cleanly.
	if _, err := st.CheckAndUpdateHWM(); err != nil {
		t.Fatalf("initial CheckAndUpdateHWM: %v", err)
	}
	// Advance mesh generation to 5.
	if err := st.Update(func(tx *bolt.Tx) error {
		return store.PutU64(tx.Bucket(store.BucketMeta), store.KeyMeshGen, 5)
	}); err != nil {
		t.Fatal(err)
	}
	if gen, err := st.CheckAndUpdateHWM(); err != nil || gen != 5 {
		t.Fatalf("CheckAndUpdateHWM after gen=5: gen=%d err=%v", gen, err)
	}

	// Deleting external HWM file while totalGen > 0 MUST fail closed as rollback!
	hwmPath := filepath.Join(dir, "applied-index.high-water")
	if err := os.Remove(hwmPath); err != nil {
		t.Fatalf("remove applied-index.high-water: %v", err)
	}
	if _, err := st.CheckAndUpdateHWM(); err == nil || !strings.Contains(err.Error(), "anti-rollback violation") {
		t.Fatalf("expected anti-rollback violation when applied-index.high-water missing with totalGen>0, got %v", err)
	}

	// ResetHWM re-anchors cleanly.
	if gen, err := st.ResetHWM(); err != nil || gen != 5 {
		t.Fatalf("ResetHWM: gen=%d err=%v", gen, err)
	}
	if _, err := st.CheckAndUpdateHWM(); err != nil {
		t.Fatalf("CheckAndUpdateHWM after ResetHWM: %v", err)
	}

	// Simulate rollback of state.db below external HWM (5 -> 2).
	if err := st.Update(func(tx *bolt.Tx) error {
		return store.PutU64(tx.Bucket(store.BucketMeta), store.KeyMeshGen, 2)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CheckAndUpdateHWM(); err == nil || !strings.Contains(err.Error(), "anti-rollback violation") {
		t.Fatalf("expected anti-rollback violation on gen regression, got %v", err)
	}
}

func TestTimeWindowedPSKRotationIdempotencyAndEmergencyRevoke(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Seed key_id=1.
	var gen uint64
	if err := st.Update(func(tx *bolt.Tx) error {
		var rerr error
		gen, _, _, rerr = store.ApplyRotatePSKTx(tx, store.EncryptedPSK{
			KeyID:            1,
			Ciphertext:       []byte("ct-1"),
			ValidFromNS:      t0.UnixNano(),
			IdempotencyToken: "tok-1",
		}, 24*time.Hour, 60*time.Second, t0.UnixNano())
		return rerr
	}); err != nil || gen != 1 {
		t.Fatalf("seed PSK 1: gen=%d err=%v", gen, err)
	}

	// Retry with same idempotency token must be a no-op (changed=false).
	var changed bool
	if err := st.Update(func(tx *bolt.Tx) error {
		var rerr error
		gen, _, changed, rerr = store.ApplyRotatePSKTx(tx, store.EncryptedPSK{
			KeyID:            2,
			Ciphertext:       []byte("ct-dup"),
			ValidFromNS:      t0.Add(time.Minute).UnixNano(),
			IdempotencyToken: "tok-1",
		}, 24*time.Hour, 60*time.Second, t0.Add(time.Minute).UnixNano())
		return rerr
	}); err != nil || changed || gen != 1 {
		t.Fatalf("idempotent retry: gen=%d changed=%v err=%v", gen, changed, err)
	}

	// 2. Normal rotation to key_id=2 sets key_id=1 expires_at = K2.valid_from + 2h overlap.
	t1 := t0.Add(time.Hour)
	if err := st.Update(func(tx *bolt.Tx) error {
		var rerr error
		gen, _, changed, rerr = store.ApplyRotatePSKTx(tx, store.EncryptedPSK{
			KeyID:       2,
			Ciphertext:  []byte("ct-2"),
			ValidFromNS: t1.UnixNano(),
		}, 2*time.Hour, 60*time.Second, t1.UnixNano())
		return rerr
	}); err != nil || !changed || gen != 2 {
		t.Fatalf("rotate PSK 2: gen=%d changed=%v err=%v", gen, changed, err)
	}

	psks, _, err := st.ListPSKs()
	if err != nil || len(psks) != 2 {
		t.Fatalf("ListPSKs: len=%d err=%v", len(psks), err)
	}
	wantExp := t1.Add(2 * time.Hour).UnixNano()
	if psks[0].ExpiresAtNS != wantExp {
		t.Fatalf("key 1 ExpiresAtNS=%d want %d", psks[0].ExpiresAtNS, wantExp)
	}

	// 3. Emergency revoke key 2 replaces with key 3 and scrubs ciphertext of keys 1 & 2.
	t2 := t1.Add(10 * time.Minute)
	if err := st.Update(func(tx *bolt.Tx) error {
		var rerr error
		gen, _, changed, rerr = store.ApplyEmergencyRevokePSKTx(tx, 2, store.EncryptedPSK{
			KeyID:      3,
			Ciphertext: []byte("ct-3"),
		}, t2.UnixNano())
		return rerr
	}); err != nil || !changed || gen != 3 {
		t.Fatalf("emergency revoke: gen=%d changed=%v err=%v", gen, changed, err)
	}

	psks, _, err = st.ListPSKs()
	if err != nil || len(psks) != 3 {
		t.Fatalf("ListPSKs after revoke: len=%d err=%v", len(psks), err)
	}
	for _, k := range psks[:2] {
		if !k.Revoked || len(k.Ciphertext) != 0 {
			t.Fatalf("expected prior key %d revoked with scrubbed ciphertext, got %+v", k.KeyID, k)
		}
	}
	if psks[2].Revoked || string(psks[2].Ciphertext) != "ct-3" {
		t.Fatalf("unexpected active replacement key 3: %+v", psks[2])
	}
}

func TestSnapshotRoundTripAndMoveAsideRestore(t *testing.T) {
	dir1 := t.TempDir()
	st1, err := store.Open(filepath.Join(dir1, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.Update(func(tx *bolt.Tx) error {
		if err := store.PutU64(tx.Bucket(store.BucketMeta), store.KeyMeshGen, 4); err != nil {
			return err
		}
		return tx.Bucket(store.BucketConfigs).Put([]byte("mesh_yaml"), []byte("kind: MeshConfig\n"))
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := st1.ExportSnapshot()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	_ = st1.Close()

	dir2 := t.TempDir()
	st2, err := store.Open(filepath.Join(dir2, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.RestoreSnapshot(snap); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	meshYAML, meshGen, _, _, err := st2.GetConfigs()
	if err != nil || meshGen != 4 || string(meshYAML) != "kind: MeshConfig\n" {
		t.Fatalf("restored mismatch: gen=%d yaml=%q err=%v", meshGen, string(meshYAML), err)
	}
	_ = st2.Close()

	moved, err := store.MoveAside(dir2)
	if err != nil || len(moved) == 0 {
		t.Fatalf("MoveAside: moved=%v err=%v", moved, err)
	}
	if err := store.RestoreFile(filepath.Join(dir1, "state.db"), dir2); err != nil {
		t.Fatalf("RestoreFile: %v", err)
	}
	if err := store.CleanupAside(dir2); err != nil {
		t.Fatalf("CleanupAside: %v", err)
	}
}
