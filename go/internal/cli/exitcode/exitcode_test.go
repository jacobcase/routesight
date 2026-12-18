package exitcode_test

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func statusWithReason(c codes.Code, reason string) error {
	st := status.New(c, reason)
	st2, err := st.WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: "routesight.v1"})
	if err != nil {
		return st.Err()
	}
	return st2.Err()
}

func TestClosedExitCodeMapping(t *testing.T) {
	capSt, _ := status.New(codes.FailedPrecondition, "cap").WithDetails(&errdetails.PreconditionFailure{
		Violations: []*errdetails.PreconditionFailure_Violation{
			{Type: "CAPACITY_EXCEEDED", Subject: "edge-1", Description: "too many probes"},
		},
	})

	cases := []struct {
		name     string
		err      error
		wantCode int
	}{
		{"nil", nil, exitcode.OK},
		{"wrapped_usage", exitcode.Wrap(exitcode.Usage, "NO_ENDPOINT", errors.New("missing")), exitcode.Usage},
		{"eacces", os.ErrPermission, exitcode.AuthFailed},
		{"enoent", os.ErrNotExist, exitcode.Unavailable},
		{"econnrefused", syscall.ECONNREFUSED, exitcode.Unavailable},
		{"source_not_owned_lower", statusWithReason(codes.PermissionDenied, "source_not_owned"), exitcode.AuthzDenied},
		{"source_not_owned_upper", statusWithReason(codes.PermissionDenied, "SOURCE_NOT_OWNED"), exitcode.AuthzDenied},
		{"gen_conflict", statusWithReason(codes.FailedPrecondition, "GENERATION_CONFLICT"), exitcode.GenerationConflict},
		{"cap_errorinfo", statusWithReason(codes.ResourceExhausted, "CAPACITY_EXCEEDED"), exitcode.CapExceeded},
		{"cap_precond_failure", capSt.Err(), exitcode.CapExceeded},
		{"audit_write_failed", statusWithReason(codes.Internal, "AUDIT_WRITE_FAILED"), exitcode.Internal},
		{"not_leader", statusWithReason(codes.Unavailable, "NOT_LEADER"), exitcode.Unavailable},
		{"writer_cert_lifetime", statusWithReason(codes.Unauthenticated, "WRITER_CERT_LIFETIME_EXCEEDED"), exitcode.AuthFailed},
		{"safe_mode", statusWithReason(codes.FailedPrecondition, "SAFE_MODE"), exitcode.PreconditionFailed},
		{"mutation_timeout", exitcode.FromMutationError(status.Error(codes.DeadlineExceeded, "timeout")), exitcode.AmbiguousRetry},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := exitcode.FromError(tc.err)
			if got != tc.wantCode {
				t.Fatalf("FromError(%v) = %d, want %d", tc.err, got, tc.wantCode)
			}
		})
	}
}

func TestIsSilentExitDistinguishesExit4(t *testing.T) {
	if !exitcode.IsSilentExit(exitcode.DiffFound, "DIFF_FOUND") {
		t.Fatal("DiffFound (3) must be silent")
	}
	if !exitcode.IsSilentExit(exitcode.SerialNotRaised, "SERIAL_NOT_RAISED") {
		t.Fatal("SerialNotRaised (4, SERIAL_NOT_RAISED) must be silent")
	}
	if exitcode.IsSilentExit(exitcode.AmbiguousRetry, "AMBIGUOUS_RETRY") {
		t.Fatal("AmbiguousRetry (4, AMBIGUOUS_RETRY) MUST print error, not be silent")
	}
	if exitcode.IsSilentExit(exitcode.Unavailable, "NOT_LEADER") {
		t.Fatal("Unavailable (69) must not be silent")
	}
}
