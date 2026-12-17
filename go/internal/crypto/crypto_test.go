package crypto

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMasterKeyGenerateAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	if err := GenerateMasterKey(path, -1, -1); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	// Second generate must fail with ErrExist
	if err := GenerateMasterKey(path, -1, -1); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second GenerateMasterKey = %v, want os.ErrExist", err)
	}
	mk, err := LoadMasterKey(path)
	if err != nil {
		t.Fatalf("LoadMasterKey: %v", err)
	}
	if mk.String() != "[REDACTED]" {
		t.Fatalf("MasterKey.String leaked: %q", mk.String())
	}

	// Bad mode (0604) must fail with bad_mode and frozen stderr template
	if err := os.Chmod(path, 0o604); err != nil {
		t.Fatal(err)
	}
	_, err = LoadMasterKey(path)
	var le *MasterKeyLoadError
	if !errors.As(err, &le) || le.Reason != ReasonBadMode {
		t.Fatalf("LoadMasterKey bad mode = %v, want ReasonBadMode", err)
	}
	if !strings.Contains(le.Error(), "see docs/runbook.md#master-key-load") {
		t.Fatalf("frozen stderr contract missing: %s", le.Error())
	}
}

func TestPairKeyDerivationAndEpochSeparation(t *testing.T) {
	mk, _ := NewMasterKey(bytes.Repeat([]byte{0x11}, 32))
	psk := SecretBytes(bytes.Repeat([]byte{0x22}, 32))

	kReq, err := DerivePairKey(mk, psk, ProtocolUDP, DirectionRequest, 1, 2, 10, 20)
	if err != nil {
		t.Fatal(err)
	}
	kRep, _ := DerivePairKey(mk, psk, ProtocolUDP, DirectionReply, 1, 2, 10, 20)
	kTCP, _ := DerivePairKey(mk, psk, ProtocolTCPAppPing, DirectionRequest, 1, 2, 10, 20)
	kSwap, _ := DerivePairKey(mk, psk, ProtocolUDP, DirectionRequest, 2, 1, 10, 20)
	kEpoch, _ := DerivePairKey(mk, psk, ProtocolUDP, DirectionRequest, 1, 2, 10, 21)

	if kReq == kRep || kReq == kTCP || kReq == kSwap || kReq == kEpoch {
		t.Fatal("pair keys must differ across direction, protocol, agent swap, and key_epoch")
	}
	if _, err := DerivePairKey(mk, psk, ProtocolUDP, DirectionRequest, 0, 2, 1, 1); err == nil {
		t.Fatal("agentID 0 must fail")
	}
}

func TestAtRestEncryptDecryptAndFingerprint(t *testing.T) {
	mk1, _ := NewMasterKey(bytes.Repeat([]byte{0x33}, 32))
	mk2, _ := NewMasterKey(bytes.Repeat([]byte{0x44}, 32))
	psk := SecretBytes(bytes.Repeat([]byte{0x55}, 32))

	fp1a, err := FingerprintPSK(mk1, psk)
	if err != nil {
		t.Fatal(err)
	}
	fp1b, _ := FingerprintPSK(mk1, psk)
	fp2, _ := FingerprintPSK(mk2, psk)
	if !strings.HasPrefix(fp1a, "psk:") || len(fp1a) != 20 {
		t.Fatalf("bad fingerprint format: %q", fp1a)
	}
	if !EqualFingerprints(fp1a, fp1b) || EqualFingerprints(fp1a, fp2) {
		t.Fatal("fingerprint equality check failed")
	}

	ct, err := EncryptAtRest(mk1, []byte("psks"), []byte("mesh/1"), psk)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptAtRest(mk1, []byte("psks"), []byte("mesh/1"), ct)
	if err != nil || !bytes.Equal(plain, psk) {
		t.Fatalf("DecryptAtRest mismatch: err=%v", err)
	}
	// Wrong key or wrong AAD must fail
	if _, err := DecryptAtRest(mk2, []byte("psks"), []byte("mesh/1"), ct); err == nil {
		t.Fatal("wrong master key should fail decryption")
	}
	if _, err := DecryptAtRest(mk1, []byte("psks"), []byte("mesh/2"), ct); err == nil {
		t.Fatal("wrong AAD should fail decryption")
	}
}
