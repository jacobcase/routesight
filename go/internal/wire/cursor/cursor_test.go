package cursor_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jacobcase/routesight/go/internal/wire/cursor"
)

func TestRoundTripAndBounds(t *testing.T) {
	buf := make([]byte, 1+2+3+4+8+5)
	w := cursor.NewWriter(buf)

	if err := w.WriteUint8(0xAB); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteUint16(0x1234); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteUint24(0x56789A); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteUint32(0xDEADBEEF); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteUint64(0x0102030405060708); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteBytes([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if w.Offset() != len(buf) {
		t.Fatalf("offset=%d want %d", w.Offset(), len(buf))
	}
	// Further writes must fail with ErrShortBuffer.
	if err := w.WriteUint8(1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("expected ErrShortBuffer on overflow write, got %v", err)
	}

	r := cursor.NewReader(w.Bytes())
	if r.Remaining() != len(buf) {
		t.Fatalf("remaining=%d want %d", r.Remaining(), len(buf))
	}
	v8, err := r.ReadUint8()
	if err != nil || v8 != 0xAB {
		t.Fatalf("ReadUint8: %x %v", v8, err)
	}
	v16, err := r.ReadUint16()
	if err != nil || v16 != 0x1234 {
		t.Fatalf("ReadUint16: %x %v", v16, err)
	}
	v24, err := r.ReadUint24()
	if err != nil || v24 != 0x56789A {
		t.Fatalf("ReadUint24: %x %v", v24, err)
	}
	v32, err := r.ReadUint32()
	if err != nil || v32 != 0xDEADBEEF {
		t.Fatalf("ReadUint32: %x %v", v32, err)
	}
	v64, err := r.ReadUint64()
	if err != nil || v64 != 0x0102030405060708 {
		t.Fatalf("ReadUint64: %x %v", v64, err)
	}
	bs, err := r.ReadBytes(5)
	if err != nil || !bytes.Equal(bs, []byte("hello")) {
		t.Fatalf("ReadBytes: %q %v", bs, err)
	}
	if r.Remaining() != 0 || r.Offset() != len(buf) {
		t.Fatalf("unexpected end state: rem=%d off=%d", r.Remaining(), r.Offset())
	}
	if _, err := r.ReadUint8(); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("expected ErrShortBuffer on empty reader, got %v", err)
	}
	if _, err := r.ReadBytes(-1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("expected ErrShortBuffer on negative ReadBytes, got %v", err)
	}
}

func TestShortBufferEveryWidth(t *testing.T) {
	short := make([]byte, 1)
	r := cursor.NewReader(short)
	if _, err := r.ReadUint16(); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("ReadUint16: %v", err)
	}
	if _, err := r.ReadUint24(); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("ReadUint24: %v", err)
	}
	if _, err := r.ReadUint32(); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("ReadUint32: %v", err)
	}
	if _, err := r.ReadUint64(); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("ReadUint64: %v", err)
	}
	w := cursor.NewWriter(short)
	if err := w.WriteUint16(1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("WriteUint16: %v", err)
	}
	if err := w.WriteUint24(1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("WriteUint24: %v", err)
	}
	if err := w.WriteUint32(1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("WriteUint32: %v", err)
	}
	if err := w.WriteUint64(1); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("WriteUint64: %v", err)
	}
	if err := w.WriteBytes([]byte{1, 2}); !errors.Is(err, cursor.ErrShortBuffer) {
		t.Fatalf("WriteBytes: %v", err)
	}
}
