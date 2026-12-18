// Package crypto owns all routesight cryptographic primitives: master-key
// handling, HKDF-SHA256 key derivation, AES-256-GCM at-rest encryption, and
// PSK fingerprinting (docs/security-spec.md §Cryptography and key lifecycle).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/render"
)

const (
	// MinMasterKeySize is the minimum valid raw master key size in bytes.
	MinMasterKeySize = 32
	// MaxMasterKeySize is the maximum valid raw master key size in bytes (1 KiB).
	MaxMasterKeySize = 1024
	// PSKSize is the frozen v1 PSK generation byte length.
	PSKSize = 32
	// NonceSize is the mandatory AES-256-GCM 12-byte nonce length.
	NonceSize = 12

	staticSalt          = "routesight/v1/static-salt"
	infoAtRestAEAD      = "routesight/v1/at-rest-aead"
	infoPSKFingerprint  = "routesight/v1/psk-fingerprint"
	infoUDPReq          = "routesight/v1/udp-mac-request"
	infoUDPReply        = "routesight/v1/udp-mac-reply"
	infoTCPAppPingReq   = "routesight/v1/tcp-app-ping-mac-request"
	infoTCPAppPingReply = "routesight/v1/tcp-app-ping-mac-reply"
)

// Protocol identifies the wire protocol for pair-key derivation.
type Protocol uint8

const (
	// ProtocolUDP is Probe 2 (UDP two-way).
	ProtocolUDP Protocol = iota + 1
	// ProtocolTCPAppPing is Probe 3 (TCP app-ping).
	ProtocolTCPAppPing
)

// Direction identifies request vs. reply wire MAC direction.
type Direction uint8

const (
	// DirectionRequest is prober -> listener.
	DirectionRequest Direction = iota + 1
	// DirectionReply is listener -> prober.
	DirectionReply
)

// SecretBytes wraps sensitive key material and redacts all textual/log output.
type SecretBytes []byte

// String implements fmt.Stringer with redaction.
func (SecretBytes) String() string { return "[REDACTED]" }

// MarshalText implements encoding.TextMarshaler with redaction.
func (SecretBytes) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// LogValue implements slog.LogValuer with redaction.
func (SecretBytes) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MasterKey holds raw master-key bytes (32..1024 bytes).
type MasterKey struct {
	raw SecretBytes
}

// String redacts master key material.
func (MasterKey) String() string { return "[REDACTED]" }

// MarshalText redacts master key material.
func (MasterKey) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// LogValue redacts master key material.
func (MasterKey) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// NewMasterKey constructs a MasterKey from raw bytes (copied).
func NewMasterKey(raw []byte) (MasterKey, error) {
	if len(raw) < MinMasterKeySize || len(raw) > MaxMasterKeySize {
		return MasterKey{}, fmt.Errorf("master key length must be %d..%d bytes", MinMasterKeySize, MaxMasterKeySize)
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return MasterKey{raw: cp}, nil
}

// MasterKeyLoadReason matches routesight_master_key_load_failures_total{reason}.
type MasterKeyLoadReason string

const (
	ReasonMissing     MasterKeyLoadReason = "missing"
	ReasonUnreadable  MasterKeyLoadReason = "unreadable"
	ReasonBadMode     MasterKeyLoadReason = "bad_mode"
	ReasonBadOwner    MasterKeyLoadReason = "bad_owner"
	ReasonShort       MasterKeyLoadReason = "short"
	ReasonDecodeError MasterKeyLoadReason = "decode_error"
	ReasonKeyMismatch MasterKeyLoadReason = "key_mismatch"
)

// MasterKeyLoadError carries the structured reason and frozen ASCII stderr message.
type MasterKeyLoadError struct {
	Reason MasterKeyLoadReason
	Path   string
	Err    error
}

func (e *MasterKeyLoadError) Error() string {
	if e.Reason == ReasonKeyMismatch {
		return "routesight-cp: master key load failed: key_mismatch (see docs/runbook.md#cp-rebuild)"
	}
	safePath := render.Untrusted(e.Path)
	return fmt.Sprintf(
		"routesight-cp: master key load failed: %s\n"+
			"  (1) verify file grants no permission to other users: chmod o-rwx %s\n"+
			"  (2) verify owner is the daemon UID or root: chown <daemon_uid> %s\n"+
			"  (3) verify file is at least 32 bytes: wc -c %s\n"+
			"see docs/runbook.md#master-key-load",
		e.Reason, safePath, safePath, safePath,
	)
}

func (e *MasterKeyLoadError) Unwrap() error { return e.Err }

// LoadMasterKey opens and validates a master-key file per docs/security-spec.md §Master key.
func LoadMasterKey(path string) (MasterKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MasterKey{}, &MasterKeyLoadError{Reason: ReasonMissing, Path: path, Err: err}
		}
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonUnreadable, Path: path, Err: err}
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonUnreadable, Path: path, Err: err}
	}
	if !st.Mode().IsRegular() {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonDecodeError, Path: path}
	}
	if st.Mode().Perm()&0o007 != 0 {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonBadMode, Path: path}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if sys.Uid != 0 && sys.Uid != euid {
			return MasterKey{}, &MasterKeyLoadError{Reason: ReasonBadOwner, Path: path}
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxMasterKeySize+1))
	if err != nil {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonUnreadable, Path: path, Err: err}
	}
	if len(data) > MaxMasterKeySize {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonDecodeError, Path: path}
	}
	if len(data) < MinMasterKeySize {
		return MasterKey{}, &MasterKeyLoadError{Reason: ReasonShort, Path: path}
	}
	return NewMasterKey(data)
}

// GenerateMasterKey creates a new 32-byte raw master key with O_EXCL mode 0600.
// Returns os.ErrExist (wrapped) if the file already exists.
func GenerateMasterKey(path string, ownerUID, ownerGID int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}
	var raw [MinMasterKeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("rand: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if ownerUID >= 0 || ownerGID >= 0 {
		if err := f.Chown(ownerUID, ownerGID); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// GenerateRandomBytes returns n cryptographically random bytes wrapped as SecretBytes.
func GenerateRandomBytes(n int) (SecretBytes, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// DerivePairKey derives a 32-byte wire-MAC pair key K(s->d) for one PSK generation,
// protocol, direction, agent IDs, and assignment key_epochs (docs/security-spec.md §Key derivation).
// Wire-MAC keys intentionally set salt = pskBytes and IKM = masterKey (Krawczyk 2010 §6).
func DerivePairKey(mk MasterKey, pskBytes SecretBytes, proto Protocol, dir Direction, senderID, targetID uint32, epSender, epTarget uint64) (wirehmac.Key, error) {
	var zero wirehmac.Key
	if len(mk.raw) < MinMasterKeySize {
		return zero, errors.New("master key uninitialized")
	}
	if len(pskBytes) != PSKSize {
		return zero, fmt.Errorf("psk must be %d bytes", PSKSize)
	}
	if senderID == 0 || senderID > 0xffffff || targetID == 0 || targetID > 0xffffff {
		return zero, errors.New("agent IDs must be in 1..16777215")
	}
	var prefix string
	switch {
	case proto == ProtocolUDP && dir == DirectionRequest:
		prefix = infoUDPReq
	case proto == ProtocolUDP && dir == DirectionReply:
		prefix = infoUDPReply
	case proto == ProtocolTCPAppPing && dir == DirectionRequest:
		prefix = infoTCPAppPingReq
	case proto == ProtocolTCPAppPing && dir == DirectionReply:
		prefix = infoTCPAppPingReply
	default:
		return zero, errors.New("invalid protocol or direction")
	}

	info := make([]byte, len(prefix)+3+3+8+8)
	n := copy(info, prefix)
	info[n] = byte(senderID >> 16)
	info[n+1] = byte(senderID >> 8)
	info[n+2] = byte(senderID)
	n += 3
	info[n] = byte(targetID >> 16)
	info[n+1] = byte(targetID >> 8)
	info[n+2] = byte(targetID)
	n += 3
	binary.BigEndian.PutUint64(info[n:n+8], epSender)
	n += 8
	binary.BigEndian.PutUint64(info[n:n+8], epTarget)

	derived, err := hkdf.Key(sha256.New, mk.raw, pskBytes, string(info), 32)
	if err != nil {
		return zero, err
	}
	var out wirehmac.Key
	copy(out[:], derived)
	return out, nil
}

func deriveStaticSubkey(mk MasterKey, info string) ([]byte, error) {
	if len(mk.raw) < MinMasterKeySize {
		return nil, errors.New("master key uninitialized")
	}
	return hkdf.Key(sha256.New, mk.raw, []byte(staticSalt), info, 32)
}

// FingerprintPSK returns "psk:<16 lowercase hex>" using HMAC-SHA256(fingerprint_key, pskBytes)[:8].
func FingerprintPSK(mk MasterKey, pskBytes SecretBytes) (string, error) {
	fpKey, err := deriveStaticSubkey(mk, infoPSKFingerprint)
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, fpKey)
	_, _ = h.Write(pskBytes)
	sum := h.Sum(nil)
	return "psk:" + hex.EncodeToString(sum[:8]), nil
}

// EqualFingerprints compares two PSK fingerprints in constant time.
func EqualFingerprints(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// EncodeAAD builds the frozen length-prefixed AAD: uint16(len(bucket)) || bucket || uint16(len(key)) || key.
func EncodeAAD(bucket, key []byte) ([]byte, error) {
	if len(bucket) > 0xffff || len(key) > 0xffff {
		return nil, errors.New("AAD component exceeds uint16")
	}
	aad := make([]byte, 2+len(bucket)+2+len(key))
	binary.BigEndian.PutUint16(aad[0:2], uint16(len(bucket)))
	copy(aad[2:2+len(bucket)], bucket)
	off := 2 + len(bucket)
	binary.BigEndian.PutUint16(aad[off:off+2], uint16(len(key)))
	copy(aad[off+2:], key)
	return aad, nil
}

// EncryptAtRest encrypts plaintext with AES-256-GCM under the master key's at-rest AEAD subkey.
// Output format: nonce(12) || ciphertext || tag(16).
func EncryptAtRest(mk MasterKey, bucket, key, plaintext []byte) ([]byte, error) {
	aeadKey, err := deriveStaticSubkey(mk, infoAtRestAEAD)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad, err := EncodeAAD(bucket, key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// DecryptAtRest decrypts a nonce(12) || ciphertext || tag(16) record encrypted with EncryptAtRest.
func DecryptAtRest(mk MasterKey, bucket, key, record []byte) (SecretBytes, error) {
	aeadKey, err := deriveStaticSubkey(mk, infoAtRestAEAD)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(record) < NonceSize+gcm.Overhead() {
		return nil, errors.New("ciphertext record too short")
	}
	aad, err := EncodeAAD(bucket, key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, record[:NonceSize], record[NonceSize:], aad)
	if err != nil {
		return nil, err
	}
	return SecretBytes(plain), nil
}
