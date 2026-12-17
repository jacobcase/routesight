package wire

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
)

func TestDeriveInstanceIDAndEchoID(t *testing.T) {
	var salt1, salt2 [32]byte
	salt1[0] = 1
	salt2[0] = 2

	id1 := DeriveInstanceID(salt1, 42, "icmp_echo/hub-a/ipv4")
	id1Again := DeriveInstanceID(salt1, 42, "icmp_echo/hub-a/ipv4")
	id2 := DeriveInstanceID(salt2, 42, "icmp_echo/hub-a/ipv4")
	idOtherAgent := DeriveInstanceID(salt1, 43, "icmp_echo/hub-a/ipv4")

	if id1 != id1Again {
		t.Fatal("instance ID derivation must be deterministic")
	}
	if id1 == id2 || id1 == idOtherAgent {
		t.Fatal("different salt or agentID must yield different wire instance ID")
	}
	if id1.EchoID() != uint16(id1.Lo32()&0xffff) {
		t.Fatal("EchoID must be lower 16 bits of Lo32")
	}
	if id1.String() != "[wire-instance-id]" {
		t.Fatalf("InstanceID.String must redact, got %q", id1.String())
	}
}

func TestProbe2RoundTripAndPreVerifyDrops(t *testing.T) {
	var key wirehmac.Key
	key[0] = 0xab
	signer := wirehmac.NewSigner(key)

	var salt [32]byte
	id := DeriveInstanceID(salt, 7, "udp_twoway/hub/ipv4")
	in := Probe2Frame{
		Version:       Probe2VersionV1,
		InstanceID:    id,
		Seq:           123456789,
		TimestampNS:   1700000000123456789,
		SenderAgentID: 7,
		TargetAgentID: 9,
	}
	buf := make([]byte, 64)
	n, err := EncodeProbe2(buf, in, 64, signer)
	if err != nil || n != 64 {
		t.Fatalf("EncodeProbe2: n=%d err=%v", n, err)
	}

	got, err := DecodeProbe2(buf, true)
	if err != nil {
		t.Fatalf("DecodeProbe2: %v", err)
	}
	if !signer.Verify16(Probe2MACInput(buf), got.HMACTag) {
		t.Fatal("MAC verification failed")
	}
	if got.Seq != in.Seq || got.SenderAgentID != 7 || got.TargetAgentID != 9 || got.InstanceID != id {
		t.Fatalf("mismatch: %+v", got)
	}

	// Reply in place keeps exact length and verifies under reply key
	var replyKey wirehmac.Key
	replyKey[0] = 0xcd
	replySigner := wirehmac.NewSigner(replyKey)
	WriteProbe2ReplyInPlace(buf, 1111, 2222, 9, replySigner)
	gotRep, err := DecodeProbe2(buf, true)
	if err != nil {
		t.Fatalf("DecodeProbe2 reply: %v", err)
	}
	if !replySigner.Verify16(Probe2MACInput(buf), gotRep.HMACTag) {
		t.Fatal("reply MAC verification failed")
	}
	if gotRep.SenderAgentID != 9 || gotRep.TargetAgentID != 9 || gotRep.RecvTimestamp100 != 1111 || gotRep.ReflectDelay100 != 2222 {
		t.Fatalf("reply fields wrong: %+v", gotRep)
	}

	// Pre-verify drop cases
	cases := []struct {
		name   string
		mutate func([]byte) []byte
		want   DropReason
	}{
		{"oversize", func(_ []byte) []byte { return make([]byte, Probe2MaxSize+1) }, DropOversize},
		{"runt", func(b []byte) []byte { return b[:61] }, DropRunt},
		{"bad_magic", func(b []byte) []byte { c := bytes.Clone(b); c[0] = 0xff; return c }, DropBadMagic},
		{"unsupported_version", func(b []byte) []byte { c := bytes.Clone(b); c[4] = 0x02; return c }, DropUnsupportedVersion},
		{"flags_bit0", func(b []byte) []byte { c := bytes.Clone(b); c[37] = 0x01; return c }, DropUnsupportedVersion},
		{"reserved_flags", func(b []byte) []byte { c := bytes.Clone(b); c[37] = 0x02; return c }, DropReservedFlags},
		{"reserved_nonzero", func(b []byte) []byte { c := bytes.Clone(b); c[39] = 0x01; return c }, DropReservedNonzero},
	}
	for _, tc := range cases {
		_, err := DecodeProbe2(tc.mutate(buf), true)
		var de *DropError
		if !errors.As(err, &de) || de.Reason != tc.want {
			t.Errorf("%s: got %v, want DropError(%s)", tc.name, err, tc.want)
		}
	}
}

func TestProbe3RoundTripAndDrops(t *testing.T) {
	var key wirehmac.Key
	key[1] = 0x33
	signer := wirehmac.NewSigner(key)

	var salt [32]byte
	id := DeriveInstanceID(salt, 3, "tcp/hub/ipv4")
	buf := make([]byte, 64)
	n, err := EncodeProbe3(buf, Probe3Frame{
		SenderAgentID:   3,
		TargetAgentID:   4,
		InstanceID:      id,
		Seq:             99,
		SendTimestampNS: 1700000000000,
	}, 64, signer)
	if err != nil || n != 64 {
		t.Fatalf("EncodeProbe3: n=%d err=%v", n, err)
	}
	if err := ValidateProbe3Len(62, true); err != nil {
		t.Fatalf("ValidateProbe3Len: %v", err)
	}
	got, err := DecodeProbe3Body(buf[2:], true)
	if err != nil {
		t.Fatalf("DecodeProbe3Body: %v", err)
	}
	if !signer.Verify16(Probe3MACInput(buf[2:]), got.HMACTag) {
		t.Fatal("probe3 MAC failed")
	}
	WriteProbe3ReplyBodyInPlace(buf[2:], 4, 1700000000555, signer)
	got2, err := DecodeProbe3Body(buf[2:], true)
	if err != nil || got2.SenderAgentID != 4 || got2.ReplyTimestampNS != 1700000000555 {
		t.Fatalf("reply decode failed: %+v err=%v", got2, err)
	}
	if !signer.Verify16(Probe3MACInput(buf[2:]), got2.HMACTag) {
		t.Fatal("probe3 reply MAC failed")
	}
}

func FuzzICMPBody(f *testing.F) {
	buf := make([]byte, 64)
	_, _ = EncodeICMPBody(buf, ICMPBody{InstanceIDLo: 1, Seq: 2, TimestampNS: 3}, 64)
	f.Add(buf)
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := DecodeICMPBody(data)
		if err != nil {
			return
		}
		out := make([]byte, len(data))
		if _, err := EncodeICMPBody(out, b, len(data)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, data) {
			t.Fatal("round-trip mismatch")
		}
	})
}

func FuzzUDPProbe2Frame(f *testing.F) {
	buf := make([]byte, 64)
	_, _ = EncodeProbe2(buf, Probe2Frame{Version: 1, Seq: 5, SenderAgentID: 1, TargetAgentID: 2}, 64, nil)
	f.Add(buf)
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := DecodeProbe2(data, false)
		if err != nil {
			return
		}
		out := make([]byte, len(data))
		if _, err := EncodeProbe2(out, fr, len(data), nil); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, data) {
			t.Fatal("round-trip mismatch")
		}
	})
}

func FuzzTCPAppPing(f *testing.F) {
	buf := make([]byte, 64)
	_, _ = EncodeProbe3(buf, Probe3Frame{SenderAgentID: 1, TargetAgentID: 2, Seq: 9}, 64, nil)
	f.Add(buf[2:])
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := DecodeProbe3Body(data, false)
		if err != nil {
			return
		}
		out := make([]byte, len(data)+2)
		if _, err := EncodeProbe3(out, fr, len(data)+2, nil); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out[2:], data) {
			t.Fatal("round-trip mismatch")
		}
	})
}

func FuzzPathAnalysisICMP(f *testing.F) {
	buf := make([]byte, 20)
	_, _ = EncodeICMPBody(buf, ICMPBody{InstanceIDLo: 7, Seq: 1, TimestampNS: 9}, 20)
	f.Add(buf)
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = DecodeICMPBody(data)
	})
}

func FuzzPathAnalysisUDPParis(f *testing.F) {
	f.Add([]byte{0x12, 0x34, 0x82, 0x9a, 0x00, 0x10, 0xab, 0xcd})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = DecodeUDPParisQuote(data)
	})
}

func FuzzPathAnalysisTCPSYN(f *testing.F) {
	f.Add([]byte{0x12, 0x34, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = DecodeTCPSYNQuote(data)
	})
}
