// Package cursor provides the sole bounds-checked big-endian binary reader
// and writer permitted outside tests (docs/security-spec.md §Parsing rules).
package cursor

import (
	"encoding/binary"
	"errors"
)

// ErrShortBuffer indicates the underlying byte slice lacks enough bytes.
var ErrShortBuffer = errors.New("wire cursor: short buffer")

// Reader reads big-endian integers and slices sequentially from a fixed byte slice.
type Reader struct {
	b   []byte
	off int
}

// NewReader returns a Reader over b.
func NewReader(b []byte) Reader { return Reader{b: b} }

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int { return len(r.b) - r.off }

// Offset returns the current cursor offset.
func (r *Reader) Offset() int { return r.off }

// ReadUint8 reads one byte.
func (r *Reader) ReadUint8() (uint8, error) {
	if r.off+1 > len(r.b) {
		return 0, ErrShortBuffer
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}

// ReadUint16 reads a big-endian uint16.
func (r *Reader) ReadUint16() (uint16, error) {
	if r.off+2 > len(r.b) {
		return 0, ErrShortBuffer
	}
	v := binary.BigEndian.Uint16(r.b[r.off : r.off+2])
	r.off += 2
	return v, nil
}

// ReadUint24 reads a big-endian 24-bit unsigned integer into uint32.
func (r *Reader) ReadUint24() (uint32, error) {
	if r.off+3 > len(r.b) {
		return 0, ErrShortBuffer
	}
	v := uint32(r.b[r.off])<<16 | uint32(r.b[r.off+1])<<8 | uint32(r.b[r.off+2])
	r.off += 3
	return v, nil
}

// ReadUint32 reads a big-endian uint32.
func (r *Reader) ReadUint32() (uint32, error) {
	if r.off+4 > len(r.b) {
		return 0, ErrShortBuffer
	}
	v := binary.BigEndian.Uint32(r.b[r.off : r.off+4])
	r.off += 4
	return v, nil
}

// ReadUint64 reads a big-endian uint64.
func (r *Reader) ReadUint64() (uint64, error) {
	if r.off+8 > len(r.b) {
		return 0, ErrShortBuffer
	}
	v := binary.BigEndian.Uint64(r.b[r.off : r.off+8])
	r.off += 8
	return v, nil
}

// ReadBytes returns a zero-copy subslice of n bytes.
func (r *Reader) ReadBytes(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.b) {
		return nil, ErrShortBuffer
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

// Writer writes big-endian integers and slices into a caller-owned byte buffer.
type Writer struct {
	b   []byte
	off int
}

// NewWriter returns a Writer over b.
func NewWriter(b []byte) Writer { return Writer{b: b} }

// Offset returns bytes written so far.
func (w *Writer) Offset() int { return w.off }

// Bytes returns the written prefix.
func (w *Writer) Bytes() []byte { return w.b[:w.off] }

// WriteUint8 writes one byte.
func (w *Writer) WriteUint8(v uint8) error {
	if w.off+1 > len(w.b) {
		return ErrShortBuffer
	}
	w.b[w.off] = v
	w.off++
	return nil
}

// WriteUint16 writes a big-endian uint16.
func (w *Writer) WriteUint16(v uint16) error {
	if w.off+2 > len(w.b) {
		return ErrShortBuffer
	}
	binary.BigEndian.PutUint16(w.b[w.off:w.off+2], v)
	w.off += 2
	return nil
}

// WriteUint24 writes the low 24 bits of v in big-endian order.
func (w *Writer) WriteUint24(v uint32) error {
	if w.off+3 > len(w.b) {
		return ErrShortBuffer
	}
	w.b[w.off] = byte(v >> 16)
	w.b[w.off+1] = byte(v >> 8)
	w.b[w.off+2] = byte(v)
	w.off += 3
	return nil
}

// WriteUint32 writes a big-endian uint32.
func (w *Writer) WriteUint32(v uint32) error {
	if w.off+4 > len(w.b) {
		return ErrShortBuffer
	}
	binary.BigEndian.PutUint32(w.b[w.off:w.off+4], v)
	w.off += 4
	return nil
}

// WriteUint64 writes a big-endian uint64.
func (w *Writer) WriteUint64(v uint64) error {
	if w.off+8 > len(w.b) {
		return ErrShortBuffer
	}
	binary.BigEndian.PutUint64(w.b[w.off:w.off+8], v)
	w.off += 8
	return nil
}

// WriteBytes copies src into the buffer.
func (w *Writer) WriteBytes(src []byte) error {
	if w.off+len(src) > len(w.b) {
		return ErrShortBuffer
	}
	copy(w.b[w.off:w.off+len(src)], src)
	w.off += len(src)
	return nil
}
