package keys_test

import (
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/jacobcase/routesight/go/internal/cp/keys"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	bolt "go.etcd.io/bbolt"
)

func randMasterKey(t *testing.T) crypto.MasterKey {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	mk, err := crypto.NewMasterKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

func TestVerifyMasterKeyFailsClosedWithZeroPSKsViaKeyCheckRecord(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk1 := randMasterKey(t)
	mk2 := randMasterKey(t)

	km1 := keys.NewManager(mk1, st)
	kc, err := km1.GenerateKeyCheckRecord("epoch-1")
	if err != nil {
		t.Fatalf("GenerateKeyCheckRecord: %v", err)
	}
	// Persist KeyCheckRecord with ZERO PSKs in store.
	if err := st.Update(func(tx *bolt.Tx) error {
		b, err := json.Marshal(kc)
		if err != nil {
			return err
		}
		if err := tx.Bucket(store.BucketKeyCheck).Put([]byte(store.KeyKeyCheckRecord), b); err != nil {
			return err
		}
		return tx.Bucket(store.BucketMeta).Put([]byte(store.KeyClusterEpoch), []byte("epoch-1"))
	}); err != nil {
		t.Fatal(err)
	}

	// Correct master key succeeds.
	if err := km1.VerifyMasterKey(); err != nil {
		t.Fatalf("VerifyMasterKey(correct): %v", err)
	}
	fp, err := km1.KeyCheckFingerprint()
	if err != nil || fp == "" {
		t.Fatalf("KeyCheckFingerprint: fp=%q err=%v", fp, err)
	}

	// Wrong master key MUST fail closed even with zero PSKs!
	km2 := keys.NewManager(mk2, st)
	if err := km2.VerifyMasterKey(); err == nil {
		t.Fatal("expected VerifyMasterKey to fail closed with wrong master key and zero PSKs")
	}
}

func TestActiveKeysAtTimeWindowsAndPairKeyDerivation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk := randMasterKey(t)
	km := keys.NewManager(mk, st)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	enc1, err := km.GenerateEncryptedPSK(1, "epoch-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	enc1.ValidFromNS = t0.UnixNano()
	enc2, err := km.GenerateEncryptedPSK(2, "epoch-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	enc2.ValidFromNS = t0.Add(30 * time.Minute).UnixNano()

	if err := st.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(store.BucketMeta).Put([]byte(store.KeyClusterEpoch), []byte("epoch-1")); err != nil {
			return err
		}
		if _, _, _, err := store.ApplyRotatePSKTx(tx, enc1, 1*time.Hour, 60*time.Second, t0.UnixNano()); err != nil {
			return err
		}
		_, _, _, err := store.ApplyRotatePSKTx(tx, enc2, 1*time.Hour, 60*time.Second, t0.Add(10*time.Minute).UnixNano())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// At t0+15m: key 1 is active, key 2 is pending (valid_from = t0+30m) — both returned.
	act, gen, err := km.ActiveKeysAt(t0.Add(15*time.Minute), 60*time.Second)
	if err != nil || gen != 2 || len(act) != 2 {
		t.Fatalf("ActiveKeysAt(t0+15m): len=%d gen=%d err=%v", len(act), gen, err)
	}
	if !act[0].Primary || act[1].Primary {
		t.Fatalf("expected key 1 as Primary before key 2 valid_from; got key1.Primary=%v key2.Primary=%v", act[0].Primary, act[1].Primary)
	}

	// At t0+40m: both valid, key 2 is newest valid_from <= now -> key 2 is Primary.
	act, _, err = km.ActiveKeysAt(t0.Add(40*time.Minute), 60*time.Second)
	if err != nil || len(act) != 2 {
		t.Fatalf("ActiveKeysAt(t0+40m): len=%d err=%v", len(act), err)
	}
	if act[0].Primary || !act[1].Primary {
		t.Fatalf("expected key 2 as Primary at t0+40m; got key1.Primary=%v key2.Primary=%v", act[0].Primary, act[1].Primary)
	}

	// At t0+2h (past key 1 expires_at=t0+1h30m + 60s grace): only key 2 active.
	act, _, err = km.ActiveKeysAt(t0.Add(2*time.Hour), 60*time.Second)
	if err != nil || len(act) != 1 || act[0].KeyID != 2 {
		t.Fatalf("ActiveKeysAt(t0+2h): got %+v err=%v", act, err)
	}

	// Pair-key derivation deterministic and distinct by direction/protocol.
	kSend, err := km.DerivePairKey(2, crypto.ProtocolUDP, crypto.DirectionRequest, 10, 20, 1, 1)
	if err != nil {
		t.Fatalf("DerivePairKey send: %v", err)
	}
	kReply, err := km.DerivePairKey(2, crypto.ProtocolUDP, crypto.DirectionReply, 10, 20, 1, 1)
	if err != nil {
		t.Fatalf("DerivePairKey reply: %v", err)
	}
	if kSend == kReply {
		t.Fatal("send and reply pair keys must differ")
	}
}
