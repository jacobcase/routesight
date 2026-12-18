//go:build !race

package wirehmac

import "testing"

func TestSignerZeroAllocs(t *testing.T) {
	s := NewSigner(testKey(0x33))
	msg := []byte("steady-state-hot-path-packet-64-bytes-0123456789abcdef0123456789")

	// Warm up pool.
	tag := s.Sign16(msg)
	if !s.Verify16(msg, tag) {
		t.Fatal("warmup verify failed")
	}

	allocs := testing.AllocsPerRun(1000, func() {
		tg := s.Sign16(msg)
		if !s.Verify16(msg, tg) {
			t.Fatal("verify failed")
		}
	})
	if allocs != 0 {
		t.Fatalf("Sign16+Verify16 allocated %.2f allocs/run, want 0", allocs)
	}
}
