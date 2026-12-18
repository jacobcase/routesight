// Package exitcode implements the closed CLI exit-code table and gRPC
// ErrorInfo -> exit-code mapping (docs/design.md §CLI exit codes).
package exitcode

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Closed v1 exit code constants matching docs/design.md §CLI contract.
const (
	OK                 = 0
	GeneralError       = 1
	Usage              = 2   // usage or argument-parse error
	DiffFound          = 3   // --detailed-exitcode: pending changes detected
	SerialNotRaised    = 4   // --detailed-exitcode: host-policy serial not raised (silent exit)
	AmbiguousRetry     = 4   // mutating RPC timed out / transport dropped (outcome unknown; prints error)
	ValidationErr      = 64  // file or request validation failure (InvalidArgument)
	AuthzDenied        = 65  // PermissionDenied / SOURCE_NOT_OWNED
	PreconditionFailed = 66  // FailedPrecondition (non-cap, non-gen) / NotFound / SAFE_MODE / existing master.key
	GenerationConflict = 67  // optimistic-concurrency generation conflict
	Unavailable        = 69  // CP unreachable / NOT_LEADER / audit sink failed / missing socket
	Internal           = 70  // internal server error / AUDIT_WRITE_FAILED / unmapped
	CapExceeded        = 73  // capacity ceiling violation (CAPACITY_EXCEEDED)
	RolloutNotClean    = 76  // committed, rollout not clean
	AuthFailed         = 78  // Unauthenticated / EACCES / cert lifetime or revocation error
	SigInt             = 130 // SIGINT
	SigPipe            = 141 // SIGPIPE
	SigTerm            = 143 // SIGTERM
)

// Error wraps an error with an explicit closed exit code and structured reason.
type Error struct {
	Code   int
	Reason string
	Err    error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Reason
}

func (e *Error) Unwrap() error { return e.Err }

// Wrap attaches a closed exit code to err.
func Wrap(code int, reason string, err error) error {
	return &Error{Code: code, Reason: reason, Err: err}
}

// FromMutationError maps a mutating RPC error, treating DeadlineExceeded as AmbiguousRetry (4).
func FromMutationError(err error) error {
	if err == nil {
		return nil
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.DeadlineExceeded {
		return Wrap(AmbiguousRetry, "AMBIGUOUS_RETRY", err)
	}
	return err
}

// IsSilentExit reports whether (code, reason) is an intentional signal/status
// exit code that should NOT print an "error (...):" line on stderr.
func IsSilentExit(code int, reason string) bool {
	if code == DiffFound || code == SigInt || code == SigTerm {
		return true
	}
	return code == SerialNotRaised && reason == "SERIAL_NOT_RAISED"
}

// FromError maps any Go or gRPC status error (inspecting google.rpc.ErrorInfo
// and google.rpc.PreconditionFailure) to one of the closed exit codes.
func FromError(err error) (int, string) {
	if err == nil {
		return OK, ""
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Code, ce.Reason
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
		return AuthFailed, "EACCES"
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return Unavailable, "ENOENT"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return Unavailable, "ECONNREFUSED"
	}
	st, ok := status.FromError(err)
	if !ok {
		return GeneralError, "ERROR"
	}

	var reason string
	var hasCapPrecond bool
	for _, d := range st.Details() {
		switch det := d.(type) {
		case *errdetails.ErrorInfo:
			if reason == "" {
				reason = det.GetReason()
			}
		case *errdetails.PreconditionFailure:
			for _, v := range det.GetViolations() {
				if strings.EqualFold(v.GetType(), "CAPACITY_EXCEEDED") {
					hasCapPrecond = true
				}
			}
		}
	}
	if hasCapPrecond {
		if reason == "" {
			reason = "CAPACITY_EXCEEDED"
		}
		return CapExceeded, reason
	}

	switch strings.ToUpper(reason) {
	case "INVALID_CONFIG", "INVALID_INVENTORY", "INVALID_HOST_POLICY", "MESH_VALIDATION_FAILED",
		"INVALID_ARGUMENT", "INVALID_SERIAL", "UNSUPPORTED_FEATURE_LEVEL":
		return ValidationErr, reason
	case "SOURCE_NOT_OWNED", "ACTION_FORBIDDEN", "AGENT_IDENTITY_MISMATCH", "SERVICE_NOT_ALLOWED",
		"POLICY_CHANGED", "NOT_PENDING_JOIN", "FORWARDER_NOT_VOTER":
		return AuthzDenied, reason
	case "GENERATION_CONFLICT":
		return GenerationConflict, reason
	case "CAPACITY_EXCEEDED":
		return CapExceeded, reason
	case "AUDIT_WRITE_FAILED":
		return Internal, reason
	case "SAFE_MODE", "CONFIRM_REQUIRED", "REFERENCED_BY_MESH", "AGENT_NOT_REGISTERED",
		"AGENT_NOT_FOUND", "SOURCE_NOT_FOUND", "BUNDLE_ERROR", "BOOTSTRAP_FAILED",
		"JOIN_FAILED", "REMOVE_FAILED", "TRANSFER_FAILED", "UPGRADE_FAILED", "REVOKE_FAILED",
		"ROTATE_FAILED", "PRECONDITION_FAILED", "HMAC_ADHOC_FORBIDDEN", "EGRESS_DENIED",
		"NO_ENDPOINT", "TLS_OPTION_NOT_FOUND", "HOST_POLICY_REQUIRED", "MULTI_NODE_FORBIDDEN",
		"CLONE_GUARD_ACTIVE", "MASTER_KEY_MISMATCH", "PROMOTE_FAILED", "RECOVERY_FAILED":
		return PreconditionFailed, reason
	case "NOT_LEADER", "RAFT_APPLY_FAILED", "SERVER_STOPPING", "AUDIT_SINK_FAILED",
		"AUDIT_BUDGET_EXHAUSTED", "APPLY_QUEUE_TIMEOUT", "DIFF_CONCURRENCY_EXCEEDED":
		return Unavailable, reason
	case "UNAUTHENTICATED", "MTLS_REQUIRED", "CERT_EXPIRED", "CERT_REVOKED", "CERT_REVOKED_OR_UNTRUSTED",
		"PRINCIPAL_DENIED", "UID_NOT_AUTHORIZED", "WRITER_CERT_LIFETIME_EXCEEDED", "POLICY_UNAVAILABLE":
		return AuthFailed, reason
	}

	switch st.Code() {
	case codes.InvalidArgument:
		return ValidationErr, st.Code().String()
	case codes.PermissionDenied:
		return AuthzDenied, st.Code().String()
	case codes.FailedPrecondition, codes.NotFound:
		return PreconditionFailed, st.Code().String()
	case codes.ResourceExhausted:
		return CapExceeded, st.Code().String()
	case codes.Unauthenticated:
		return AuthFailed, st.Code().String()
	case codes.Unavailable, codes.DeadlineExceeded:
		return Unavailable, st.Code().String()
	default:
		return Internal, st.Code().String()
	}
}
