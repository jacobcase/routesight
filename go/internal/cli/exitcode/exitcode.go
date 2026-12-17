// Package exitcode implements the closed CLI exit-code table and gRPC
// ErrorInfo -> exit-code mapping (docs/design.md §CLI exit codes).
package exitcode

import (
	"errors"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Closed v1 exit code constants (sysexits + standard POSIX signal codes).
const (
	OK              = 0
	GeneralError    = 1
	DiffFound       = 2   // diff / validate semantic findings
	PartialFailure  = 3   // partial multi-target failure
	AmbiguousRetry  = 4   // write RPC timed out / transport dropped (mutation outcome unknown)
	Usage           = 64  // EX_USAGE
	DataErr         = 65  // EX_DATAERR (invalid YAML / validation error)
	NoInput         = 66  // EX_NOINPUT (missing file / not found)
	NoUser          = 67  // EX_NOUSER (auth / principal unknown)
	Unavailable     = 69  // EX_UNAVAILABLE (CP unreachable / safe mode / not leader)
	Software        = 70  // EX_SOFTWARE (internal server error)
	CantCreat       = 73  // EX_CANTCREAT (cannot write file / state dir)
	Protocol        = 76  // EX_PROTOCOL (schema/version mismatch)
	Config          = 78  // EX_CONFIG (misconfigured CLI/host policy)
	SigInt          = 130
	SigPipe         = 141
	SigTerm         = 143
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

// FromError maps any Go or gRPC status error (inspecting google.rpc.ErrorInfo)
// to one of the closed exit codes.
func FromError(err error) (int, string) {
	if err == nil {
		return OK, ""
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Code, ce.Reason
	}
	st, ok := status.FromError(err)
	if !ok {
		return GeneralError, "ERROR"
	}

	var reason string
	for _, d := range st.Details() {
		if ei, ok := d.(*errdetails.ErrorInfo); ok {
			reason = ei.GetReason()
			break
		}
	}

	switch reason {
	case "INVALID_CONFIG", "INVALID_INVENTORY", "INVALID_HOST_POLICY", "MESH_VALIDATION_FAILED", "SOURCE_NOT_OWNED":
		return DataErr, reason
	case "CAPACITY_EXCEEDED":
		return CantCreat, reason
	case "SAFE_MODE", "NOT_LEADER", "RAFT_APPLY_FAILED":
		return Unavailable, reason
	case "GENERATION_CONFLICT", "CONFIRM_REQUIRED", "REFERENCED_BY_MESH":
		return DataErr, reason
	case "UNAUTHENTICATED", "MTLS_REQUIRED", "CERT_EXPIRED", "CERT_REVOKED_OR_UNTRUSTED",
		"PRINCIPAL_DENIED", "ACTION_FORBIDDEN", "UID_NOT_AUTHORIZED", "WRITER_CERT_LIFETIME_EXCEEDED":
		return NoUser, reason
	}

	switch st.Code() {
	case codes.InvalidArgument:
		return DataErr, st.Code().String()
	case codes.NotFound:
		return NoInput, st.Code().String()
	case codes.Unauthenticated, codes.PermissionDenied:
		return NoUser, st.Code().String()
	case codes.Unavailable:
		return Unavailable, st.Code().String()
	case codes.DeadlineExceeded:
		return AmbiguousRetry, st.Code().String()
	case codes.FailedPrecondition:
		return DataErr, st.Code().String()
	case codes.ResourceExhausted:
		return CantCreat, st.Code().String()
	case codes.Unimplemented:
		return Protocol, st.Code().String()
	default:
		return Software, st.Code().String()
	}
}
