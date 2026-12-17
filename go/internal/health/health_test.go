package health_test

import (
	"testing"

	"github.com/jacobcase/routesight/go/internal/health"
)

func TestHealthStateTransitions(t *testing.T) {
	s := health.New()
	if s.Serving() {
		t.Fatal("new state must not be serving yet")
	}
	s.SetServing(true)
	if !s.Serving() {
		t.Fatal("expected serving=true")
	}
	s.SetSafeMode("hwm_violation", "generation went backwards")
	if !s.InSafeMode() || s.SafeModeReasons()["hwm_violation"] == "" {
		t.Fatalf("expected safe mode with reason, got safe=%v reasons=%v", s.InSafeMode(), s.SafeModeReasons())
	}
	s.ClearSafeMode("hwm_violation")
	if s.InSafeMode() {
		t.Fatal("expected safe mode cleared")
	}
}
