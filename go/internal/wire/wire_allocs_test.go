//go:build !race

package wire

import (
	"testing"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
)

func TestHotPathZeroAllocs(t *testing.T) {
	var key wirehmac.Key
	signer := wirehmac.NewSigner(key)
	buf := make([]byte, 64)
	f := Probe2Frame{Version: Probe2VersionV1, Seq: 1, SenderAgentID: 1, TargetAgentID: 2}
	allocs := testing.AllocsPerRun(1000, func() {
		_, _ = EncodeProbe2(buf, f, 64, signer)
		got, _ := DecodeProbe2(buf, true)
		_ = signer.Verify16(Probe2MACInput(buf), got.HMACTag)
	})
	if allocs != 0 {
		t.Fatalf("Probe2 hot path allocated %.1f allocs/op, want 0", allocs)
	}
}
