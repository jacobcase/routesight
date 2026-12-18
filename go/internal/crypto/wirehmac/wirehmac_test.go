package wirehmac

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func testKey(seed byte) Key {
	var k Key
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func TestKeyRedaction(t *testing.T) {
	k := testKey(0x41) // ASCII 'A'...

	if got := k.String(); got != "[REDACTED]" {
		t.Fatalf("String() = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprint(k); got != "[REDACTED]" {
		t.Fatalf("fmt.Sprint(k) = %q, want [REDACTED]", got)
	}
	txt, err := k.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText error: %v", err)
	}
	if string(txt) != "[REDACTED]" {
		t.Fatalf("MarshalText = %q, want [REDACTED]", txt)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("key_test", "pair_key", k)
	if !strings.Contains(buf.String(), "[REDACTED]") || strings.Contains(buf.String(), "ABCD") {
		t.Fatalf("slog output leaked or missed redaction: %s", buf.String())
	}
}

func TestSignerAndOneShotParity(t *testing.T) {
	k1 := testKey(0x10)
	k2 := testKey(0x90)
	msg := []byte("routesight-v1-probe-frame-header-and-payload")

	s := NewSigner(k1)
	tagPooled := s.Sign16(msg)
	tagOneShot := Sign16(k1, msg)
	if !Equal(tagPooled[:], tagOneShot[:]) {
		t.Fatalf("pooled tag %x != one-shot tag %x", tagPooled, tagOneShot)
	}
	if !s.Verify16(msg, tagPooled) {
		t.Fatal("pooled Verify16 rejected valid tag")
	}
	if !Verify16(k1, msg, tagOneShot) {
		t.Fatal("one-shot Verify16 rejected valid tag")
	}

	// Mutated message must fail verification.
	badMsg := append([]byte(nil), msg...)
	badMsg[len(badMsg)-1] ^= 0x01
	if s.Verify16(badMsg, tagPooled) || Verify16(k1, badMsg, tagOneShot) {
		t.Fatal("Verify16 accepted mutated message")
	}

	// Mutated tag must fail verification.
	badTag := tagPooled
	badTag[0] ^= 0x80
	if s.Verify16(msg, badTag) || Verify16(k1, msg, badTag) {
		t.Fatal("Verify16 accepted mutated tag")
	}

	// Different key must fail verification.
	if Verify16(k2, msg, tagPooled) {
		t.Fatal("Verify16 accepted tag signed with different key")
	}

	if Equal([]byte{1, 2}, []byte{1, 2, 3}) {
		t.Fatal("Equal returned true for mismatched lengths")
	}
}

func TestSignerConcurrent(t *testing.T) {
	s := NewSigner(testKey(0x33))
	msg := []byte("steady-state-hot-path-packet-64-bytes-0123456789abcdef0123456789")

	// Warm up pool.
	tag := s.Sign16(msg)
	if !s.Verify16(msg, tag) {
		t.Fatal("warmup verify failed")
	}

	// Concurrent safety under -race.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			local := append([]byte{byte(id)}, msg...)
			for range 200 {
				tg := s.Sign16(local)
				if !s.Verify16(local, tg) {
					t.Errorf("goroutine %d failed Verify16", id)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
