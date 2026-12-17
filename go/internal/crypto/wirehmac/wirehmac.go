// Package wirehmac confines all HMAC-SHA256 wire authentication primitives
// per docs/security-spec.md §Cryptography and key lifecycle.
package wirehmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"log/slog"
	"sync"
)

// TagSize is the frozen v1 16-byte truncated HMAC-SHA256 tag length.
const TagSize = 16

// Key is a 32-byte derived pair key. Its formatting methods redact bytes.
type Key [32]byte

// String redacts key bytes.
func (Key) String() string { return "[REDACTED]" }

// MarshalText redacts key bytes.
func (Key) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// LogValue redacts key bytes in slog records.
func (Key) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Signer computes and verifies 16-byte truncated HMAC-SHA256 tags with zero
// heap allocations on the steady-state hot path.
type Signer struct {
	key  Key
	pool sync.Pool
}

type pooledMAC struct {
	h   hash.Hash
	buf [sha256.Size]byte
}

// NewSigner creates a pooled HMAC-SHA256 signer for key.
func NewSigner(key Key) *Signer {
	s := &Signer{key: key}
	s.pool.New = func() any {
		return &pooledMAC{h: hmac.New(sha256.New, s.key[:])}
	}
	return s
}

// Sign16 writes the 16-byte truncated HMAC-SHA256 of msg and returns the 16-byte tag.
func (s *Signer) Sign16(msg []byte) [TagSize]byte {
	pm := s.pool.Get().(*pooledMAC)
	pm.h.Reset()
	_, _ = pm.h.Write(msg)
	sum := pm.h.Sum(pm.buf[:0])
	var tag [TagSize]byte
	copy(tag[:], sum[:TagSize])
	s.pool.Put(pm)
	return tag
}

// Verify16 checks tag against msg in constant time.
func (s *Signer) Verify16(msg []byte, tag [TagSize]byte) bool {
	expected := s.Sign16(msg)
	return hmac.Equal(expected[:], tag[:])
}

// Sign16 computes a one-shot 16-byte truncated HMAC-SHA256 tag.
func Sign16(key Key, msg []byte) [TagSize]byte {
	h := hmac.New(sha256.New, key[:])
	_, _ = h.Write(msg)
	var full [sha256.Size]byte
	h.Sum(full[:0])
	var tag [TagSize]byte
	copy(tag[:], full[:TagSize])
	return tag
}

// Verify16 verifies a one-shot 16-byte truncated HMAC-SHA256 tag in constant time.
func Verify16(key Key, msg []byte, tag [TagSize]byte) bool {
	expected := Sign16(key, msg)
	return hmac.Equal(expected[:], tag[:])
}

// Equal performs constant-time byte comparison.
func Equal(a, b []byte) bool {
	return hmac.Equal(a, b)
}
