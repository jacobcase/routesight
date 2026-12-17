// Package canonical provides deterministic protobuf encoding, SHA-256 request
// hashing, and allowlist diff redaction for CP audit logs
// (docs/security-spec.md §Audit log).
package canonical

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"
)

// MarshalProto encodes m deterministically for audit_request_hash computation.
func MarshalProto(m proto.Message) ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(m)
}

// RequestHashHex computes the lowercase hex SHA-256 of the canonical protobuf
// serialization of req (matching audit_request_hash).
func RequestHashHex(m proto.Message) (string, error) {
	raw, err := MarshalProto(m)
	if err != nil {
		return "", fmt.Errorf("canonical marshal: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// HashBytesHex computes SHA-256 hex over arbitrary canonical payload bytes.
func HashBytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// allowedDiffKeys is the explicit allowlist of non-secret metadata keys permitted
// inside audit record diff summaries. Any key outside this list or matching a
// sensitive name is replaced with "[REDACTED]".
var allowedDiffKeys = map[string]bool{
	"kind":             true,
	"schema_version":   true,
	"generation":       true,
	"serial":           true,
	"agent_id":         true,
	"node_id":          true,
	"probe_count":      true,
	"listener_count":   true,
	"test_set_count":   true,
	"trigger_count":    true,
	"target_count":     true,
	"agent_count":      true,
	"key_id":           true,
	"key_epoch":        true,
	"psk_fingerprint":  true,
	"added":            true,
	"removed":          true,
	"changed":          true,
	"reason":           true,
	"feature_level":    true,
	"cert_serial":      true,
	"dry_run":          true,
}

// RedactDiff returns a sanitized copy of summary keeping only allowlisted keys
// and stripping secret-looking nested values.
func RedactDiff(summary map[string]any) map[string]any {
	if len(summary) == 0 {
		return nil
	}
	out := make(map[string]any, len(summary))
	for k, v := range summary {
		lk := strings.ToLower(k)
		if !allowedDiffKeys[lk] || containsSecretKeyword(lk) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return RedactDiff(x)
	case []string:
		cp := make([]string, len(x))
		copy(cp, x)
		return cp
	case string, bool, int, int64, uint64, float64:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return "[REDACTED]"
		}
		return string(b)
	}
}

func containsSecretKeyword(k string) bool {
	for _, kw := range []string{"secret", "key_material", "private", "password", "token", "ciphertext", "master_key", "raw_psk"} {
		if strings.Contains(k, kw) {
			return true
		}
	}
	return false
}
