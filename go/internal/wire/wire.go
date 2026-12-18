// Package wire implements all routesight v1 probe wire formats using
// internal/wire/cursor and internal/crypto/wirehmac
// (docs/security-spec.md §Wire formats).
package wire

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jacobcase/routesight/go/internal/crypto/wirehmac"
	"github.com/jacobcase/routesight/go/internal/wire/cursor"
)

const (
	// Magic is the 4-byte ASCII prefix "rsgt" (0x72736774) carried on wire frames.
	Magic uint32 = 0x72736774

	// Probe2VersionV1 is the frozen v1 Probe 2 wire version byte.
	Probe2VersionV1 uint8 = 0x01

	// ICMPBodyMinSize is the minimum ICMP Echo payload length (magic + id_lo + seq + ts).
	ICMPBodyMinSize = 20

	// Probe2HeaderSize is the fixed 46-byte Probe 2 header size.
	Probe2HeaderSize = 46
	// Probe2MinSizeAuthHMAC is the minimum Probe 2 datagram at an auth: hmac listener (46 + 16).
	Probe2MinSizeAuthHMAC = Probe2HeaderSize + wirehmac.TagSize
	// Probe2MaxSize is the largest legal Probe 2 UDP payload (1472 B).
	Probe2MaxSize = 1472

	// Probe3MinLenNoHMAC is the minimum TCP app-ping `len` field value without HMAC (43 B).
	Probe3MinLenNoHMAC = 43
	// Probe3MinLenHMAC is the minimum TCP app-ping `len` field value with HMAC (59 B).
	Probe3MinLenHMAC = 43 + wirehmac.TagSize
	// Probe3MaxLen is the frozen v1 maximum TCP app-ping `len` field value (256 B; frame <= 258 B).
	Probe3MaxLen = 256

	// Probe2QuoteMinBytes is the minimum UDP payload quote length for Probe 2 ICMP errors (29 B).
	Probe2QuoteMinBytes = 29

	wireInstanceIDDomain = "routesight/v1/wire-instance-id"
)

// DropReason matches routesight_wire_drop_total{reason}.
type DropReason string

const (
	DropRunt               DropReason = "runt"
	DropOversize           DropReason = "oversize"
	DropBadMagic           DropReason = "bad_magic"
	DropUnsupportedVersion DropReason = "unsupported_version"
	DropReservedFlags      DropReason = "reserved_flags"
	DropReservedNonzero    DropReason = "reserved_nonzero"
	DropACLDenied          DropReason = "acl_denied"
	DropNotUnicast         DropReason = "not_unicast"
)

// DropError carries the classified wire drop reason.
type DropError struct {
	Reason DropReason
	Detail string
}

func (e *DropError) Error() string {
	if e.Detail == "" {
		return "wire drop: " + string(e.Reason)
	}
	return fmt.Sprintf("wire drop (%s): %s", e.Reason, e.Detail)
}

// InstanceID is the opaque 8-byte salted wire instance identifier.
// It intentionally prevents accidental leakage into metric labels, events, or logs.
type InstanceID [8]byte

// String redacts the wire instance ID.
func (InstanceID) String() string { return "[wire-instance-id]" }

// LogValue redacts the wire instance ID in slog records.
func (InstanceID) LogValue() slog.Value { return slog.StringValue("[wire-instance-id]") }

// Lo32 returns the lower 4 bytes (offsets 4..7) used in ICMP Echo bodies.
func (id InstanceID) Lo32() uint32 {
	r := cursor.NewReader(id[4:8])
	v, _ := r.ReadUint32()
	return v
}

// EchoID returns the lower 16 bits of Lo32() for the ICMP header Identifier field.
func (id InstanceID) EchoID() uint16 {
	return uint16(id.Lo32() & 0xffff)
}

// DeriveInstanceID computes SHA-256("routesight/v1/wire-instance-id" || salt || agentID(3B BE) || instanceName)[:8].
func DeriveInstanceID(salt [32]byte, agentID uint32, instanceName string) InstanceID {
	h := sha256.New()
	_, _ = h.Write([]byte(wireInstanceIDDomain))
	_, _ = h.Write(salt[:])
	var id3 [3]byte
	id3[0] = byte(agentID >> 16)
	id3[1] = byte(agentID >> 8)
	id3[2] = byte(agentID)
	_, _ = h.Write(id3[:])
	_, _ = h.Write([]byte(instanceName))
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	var out InstanceID
	copy(out[:], sum[:8])
	return out
}

// ICMPBody represents the Echo data payload of Probes 1, 6 (ICMP), and 7.
type ICMPBody struct {
	InstanceIDLo uint32
	Seq          uint32
	TimestampNS  int64
	Padding      []byte
}

// EncodeICMPBody writes an ICMP Echo body of exact size packetSize (>= 20) into dst.
// Caller supplies random padding bytes in dst[20:packetSize] (or body.Padding).
func EncodeICMPBody(dst []byte, body ICMPBody, packetSize int) (int, error) {
	if packetSize < ICMPBodyMinSize || len(dst) < packetSize {
		return 0, errors.New("icmp body buffer too small")
	}
	w := cursor.NewWriter(dst[:packetSize])
	_ = w.WriteUint32(Magic)
	_ = w.WriteUint32(body.InstanceIDLo)
	_ = w.WriteUint32(body.Seq)
	_ = w.WriteUint64(uint64(body.TimestampNS))
	written := 0
	if len(body.Padding) > 0 {
		n := packetSize - ICMPBodyMinSize
		if len(body.Padding) < n {
			n = len(body.Padding)
		}
		_ = w.WriteBytes(body.Padding[:n])
		written = n
	}
	// Zero any unwritten padding bytes so pooled/reused buffers never leak prior packet contents.
	clear(dst[ICMPBodyMinSize+written : packetSize])
	return packetSize, nil
}

// DecodeICMPBody parses an ICMP Echo payload (zero-alloc).
func DecodeICMPBody(b []byte) (ICMPBody, error) {
	if len(b) < ICMPBodyMinSize {
		return ICMPBody{}, &DropError{Reason: DropRunt, Detail: "icmp body < 20B"}
	}
	r := cursor.NewReader(b)
	magic, _ := r.ReadUint32()
	if magic != Magic {
		return ICMPBody{}, &DropError{Reason: DropBadMagic}
	}
	idLo, _ := r.ReadUint32()
	seq, _ := r.ReadUint32()
	ts, _ := r.ReadUint64()
	return ICMPBody{
		InstanceIDLo: idLo,
		Seq:          seq,
		TimestampNS:  int64(ts),
		Padding:      b[ICMPBodyMinSize:],
	}, nil
}

// Probe2Frame represents a Probe 2 UDP two-way datagram.
type Probe2Frame struct {
	Version          uint8
	InstanceID       InstanceID
	Seq              uint64
	TimestampNS      int64
	RecvTimestamp100 uint32
	ReflectDelay100  uint32
	Flags            uint8
	Reserved         uint16
	SenderAgentID    uint32
	TargetAgentID    uint32
	Body             []byte
	HasHMAC          bool
	HMACTag          [wirehmac.TagSize]byte
}

// EncodeProbe2 writes a Probe 2 frame of total length packetSize into dst.
// When signer != nil, computes and appends the 16-byte HMAC tag over header||body.
func EncodeProbe2(dst []byte, f Probe2Frame, packetSize int, signer *wirehmac.Signer) (int, error) {
	minSize := Probe2HeaderSize
	if signer != nil {
		minSize = Probe2MinSizeAuthHMAC
	}
	if packetSize < minSize || packetSize > Probe2MaxSize || len(dst) < packetSize {
		return 0, fmt.Errorf("probe2 packet size %d out of range [%d..%d]", packetSize, minSize, Probe2MaxSize)
	}
	ver := f.Version
	if ver == 0 {
		ver = Probe2VersionV1
	}
	w := cursor.NewWriter(dst[:packetSize])
	_ = w.WriteUint32(Magic)
	_ = w.WriteUint8(ver)
	_ = w.WriteBytes(f.InstanceID[:])
	_ = w.WriteUint64(f.Seq)
	_ = w.WriteUint64(uint64(f.TimestampNS))
	_ = w.WriteUint32(f.RecvTimestamp100)
	_ = w.WriteUint32(f.ReflectDelay100)
	_ = w.WriteUint8(f.Flags)
	_ = w.WriteUint16(f.Reserved)
	_ = w.WriteUint24(f.SenderAgentID)
	_ = w.WriteUint24(f.TargetAgentID)

	bodyEnd := packetSize
	if signer != nil {
		bodyEnd -= wirehmac.TagSize
	}
	bodyLen := bodyEnd - Probe2HeaderSize
	written := 0
	if len(f.Body) > 0 {
		n := bodyLen
		if len(f.Body) < n {
			n = len(f.Body)
		}
		copy(dst[Probe2HeaderSize:Probe2HeaderSize+n], f.Body[:n])
		written = n
	}
	// Zero any unwritten body bytes so pooled/reused buffers never leak prior packet contents.
	clear(dst[Probe2HeaderSize+written : bodyEnd])
	if signer != nil {
		tag := signer.Sign16(dst[:bodyEnd])
		copy(dst[bodyEnd:packetSize], tag[:])
	}
	return packetSize, nil
}

// DecodeProbe2 parses and validates Probe 2 header invariants before MAC verify
// (zero-alloc, strict check order per docs/security-spec.md §UDP two-way datagram — Probe 2).
func DecodeProbe2(b []byte, requireHMAC bool) (Probe2Frame, error) {
	if len(b) > Probe2MaxSize {
		return Probe2Frame{}, &DropError{Reason: DropOversize}
	}
	minSize := Probe2HeaderSize
	if requireHMAC {
		minSize = Probe2MinSizeAuthHMAC
	}
	if len(b) < minSize {
		return Probe2Frame{}, &DropError{Reason: DropRunt}
	}
	r := cursor.NewReader(b)
	magic, _ := r.ReadUint32()
	if magic != Magic {
		return Probe2Frame{}, &DropError{Reason: DropBadMagic}
	}
	ver, _ := r.ReadUint8()
	if ver != Probe2VersionV1 {
		return Probe2Frame{}, &DropError{Reason: DropUnsupportedVersion}
	}
	idBytes, _ := r.ReadBytes(8)
	var id InstanceID
	copy(id[:], idBytes)
	seq, _ := r.ReadUint64()
	ts, _ := r.ReadUint64()
	recv100, _ := r.ReadUint32()
	refl100, _ := r.ReadUint32()
	flags, _ := r.ReadUint8()
	if flags&0x01 != 0 {
		return Probe2Frame{}, &DropError{Reason: DropUnsupportedVersion}
	}
	if flags&0xfe != 0 {
		return Probe2Frame{}, &DropError{Reason: DropReservedFlags}
	}
	reserved, _ := r.ReadUint16()
	if reserved != 0 {
		return Probe2Frame{}, &DropError{Reason: DropReservedNonzero}
	}
	senderID, _ := r.ReadUint24()
	targetID, _ := r.ReadUint24()

	f := Probe2Frame{
		Version:          ver,
		InstanceID:       id,
		Seq:              seq,
		TimestampNS:      int64(ts),
		RecvTimestamp100: recv100,
		ReflectDelay100:  refl100,
		Flags:            flags,
		Reserved:         reserved,
		SenderAgentID:    senderID,
		TargetAgentID:    targetID,
	}
	if requireHMAC {
		bodyEnd := len(b) - wirehmac.TagSize
		f.Body = b[Probe2HeaderSize:bodyEnd]
		f.HasHMAC = true
		copy(f.HMACTag[:], b[bodyEnd:])
	} else {
		f.Body = b[Probe2HeaderSize:]
	}
	return f, nil
}

// Probe2MACInput returns the exact MAC-covered slice (header || body) of a raw Probe 2 frame.
func Probe2MACInput(raw []byte) []byte {
	if len(raw) < wirehmac.TagSize {
		return nil
	}
	return raw[:len(raw)-wirehmac.TagSize]
}

// WriteProbe2ReplyInPlace mutates a verified Probe 2 request buffer into its reply
// (preserving exact length and body) and re-MACs when signer != nil.
func WriteProbe2ReplyInPlace(buf []byte, recv100, reflect100 uint32, responderAgentID uint32, signer *wirehmac.Signer) {
	if len(buf) < Probe2HeaderSize {
		return
	}
	w := cursor.NewWriter(buf[29:37])
	_ = w.WriteUint32(recv100)
	_ = w.WriteUint32(reflect100)
	ws := cursor.NewWriter(buf[40:43])
	_ = ws.WriteUint24(responderAgentID)
	if signer != nil && len(buf) >= Probe2MinSizeAuthHMAC {
		bodyEnd := len(buf) - wirehmac.TagSize
		tag := signer.Sign16(buf[:bodyEnd])
		copy(buf[bodyEnd:], tag[:])
	}
}

// Probe3Frame represents a Probe 3 TCP app-ping frame (length-prefixed).
type Probe3Frame struct {
	Flags            uint8
	SenderAgentID    uint32
	TargetAgentID    uint32
	InstanceID       InstanceID
	Seq              uint64
	SendTimestampNS  int64
	ReplyTimestampNS int64
	Payload          []byte
	HasHMAC          bool
	HMACTag          [wirehmac.TagSize]byte
}

// EncodeProbe3 writes a length-prefixed Probe 3 frame of total length packetSize (len+2) into dst.
func EncodeProbe3(dst []byte, f Probe3Frame, packetSize int, signer *wirehmac.Signer) (int, error) {
	if packetSize < 2 {
		return 0, errors.New("probe3 packet size too small")
	}
	frameLen := packetSize - 2
	minLen := Probe3MinLenNoHMAC
	if signer != nil {
		minLen = Probe3MinLenHMAC
	}
	if frameLen < minLen || frameLen > Probe3MaxLen || len(dst) < packetSize {
		return 0, fmt.Errorf("probe3 len %d out of range [%d..%d]", frameLen, minLen, Probe3MaxLen)
	}
	w := cursor.NewWriter(dst[:packetSize])
	_ = w.WriteUint16(uint16(frameLen))
	_ = w.WriteUint32(Magic)
	_ = w.WriteUint8(f.Flags)
	_ = w.WriteUint24(f.SenderAgentID)
	_ = w.WriteUint24(f.TargetAgentID)
	_ = w.WriteBytes(f.InstanceID[:])
	_ = w.WriteUint64(f.Seq)
	_ = w.WriteUint64(uint64(f.SendTimestampNS))
	_ = w.WriteUint64(uint64(f.ReplyTimestampNS))

	payloadEnd := packetSize
	if signer != nil {
		payloadEnd -= wirehmac.TagSize
	}
	const hdrEnd = 2 + Probe3MinLenNoHMAC // 45
	copied := 0
	if len(f.Payload) > 0 && payloadEnd > hdrEnd {
		copied = payloadEnd - hdrEnd
		if len(f.Payload) < copied {
			copied = len(f.Payload)
		}
		copy(dst[hdrEnd:hdrEnd+copied], f.Payload[:copied])
	}
	if hdrEnd+copied < payloadEnd {
		clear(dst[hdrEnd+copied : payloadEnd])
	}
	if signer != nil {
		// HMAC covers every byte after `len` and before `hmac_tag`.
		tag := signer.Sign16(dst[2:payloadEnd])
		copy(dst[payloadEnd:packetSize], tag[:])
	}
	return packetSize, nil
}

// ValidateProbe3Len checks the 2-byte length prefix BEFORE allocating any read buffer.
func ValidateProbe3Len(frameLen uint16, requireHMAC bool) error {
	if frameLen > Probe3MaxLen {
		return &DropError{Reason: DropOversize}
	}
	minLen := uint16(Probe3MinLenNoHMAC)
	if requireHMAC {
		minLen = uint16(Probe3MinLenHMAC)
	}
	if frameLen < minLen {
		return &DropError{Reason: DropRunt}
	}
	return nil
}

// DecodeProbe3Body parses the body bytes (after the 2-byte `len` prefix) of a Probe 3 frame.
func DecodeProbe3Body(body []byte, requireHMAC bool) (Probe3Frame, error) {
	if len(body) > Probe3MaxLen {
		return Probe3Frame{}, &DropError{Reason: DropOversize}
	}
	minLen := Probe3MinLenNoHMAC
	if requireHMAC {
		minLen = Probe3MinLenHMAC
	}
	if len(body) < minLen {
		return Probe3Frame{}, &DropError{Reason: DropRunt}
	}
	r := cursor.NewReader(body)
	magic, _ := r.ReadUint32()
	if magic != Magic {
		return Probe3Frame{}, &DropError{Reason: DropBadMagic}
	}
	flags, _ := r.ReadUint8()
	if flags&0x01 != 0 {
		return Probe3Frame{}, &DropError{Reason: DropUnsupportedVersion}
	}
	if flags&0xfe != 0 {
		return Probe3Frame{}, &DropError{Reason: DropReservedFlags}
	}
	senderID, _ := r.ReadUint24()
	targetID, _ := r.ReadUint24()
	idBytes, _ := r.ReadBytes(8)
	var id InstanceID
	copy(id[:], idBytes)
	seq, _ := r.ReadUint64()
	sendTS, _ := r.ReadUint64()
	replyTS, _ := r.ReadUint64()

	f := Probe3Frame{
		Flags:            flags,
		SenderAgentID:    senderID,
		TargetAgentID:    targetID,
		InstanceID:       id,
		Seq:              seq,
		SendTimestampNS:  int64(sendTS),
		ReplyTimestampNS: int64(replyTS),
	}
	if requireHMAC {
		end := len(body) - wirehmac.TagSize
		f.Payload = body[Probe3MinLenNoHMAC:end]
		f.HasHMAC = true
		copy(f.HMACTag[:], body[end:])
	} else {
		f.Payload = body[Probe3MinLenNoHMAC:]
	}
	return f, nil
}

// Probe3MACInput returns the MAC-covered slice of a Probe 3 body (after `len`, before `hmac_tag`).
func Probe3MACInput(body []byte) []byte {
	if len(body) < wirehmac.TagSize {
		return nil
	}
	return body[:len(body)-wirehmac.TagSize]
}

// WriteProbe3ReplyBodyInPlace updates a Probe 3 frame body (after `len`) in place for a reply.
func WriteProbe3ReplyBodyInPlace(body []byte, responderAgentID uint32, replyTS int64, signer *wirehmac.Signer) {
	if len(body) < Probe3MinLenNoHMAC {
		return
	}
	ws := cursor.NewWriter(body[5:8])
	_ = ws.WriteUint24(responderAgentID)
	wt := cursor.NewWriter(body[35:43])
	_ = wt.WriteUint64(uint64(replyTS))
	if signer != nil && len(body) >= Probe3MinLenHMAC {
		end := len(body) - wirehmac.TagSize
		tag := signer.Sign16(body[:end])
		copy(body[end:], tag[:])
	}
}

// Probe2ErrorQuote holds the attributed fields extracted from a quoted Probe 2 UDP payload
// inside an ICMP error (>= 29 bytes after the quoted UDP header).
type Probe2ErrorQuote struct {
	InstanceID  InstanceID
	Seq         uint64
	TimestampNS int64
}

// DecodeProbe2ErrorQuote parses a quoted Probe 2 UDP payload (>= 29 bytes).
func DecodeProbe2ErrorQuote(udpPayload []byte) (Probe2ErrorQuote, error) {
	if len(udpPayload) < Probe2QuoteMinBytes {
		return Probe2ErrorQuote{}, &DropError{Reason: DropRunt, Detail: "probe2 quote < 29B"}
	}
	r := cursor.NewReader(udpPayload)
	magic, _ := r.ReadUint32()
	if magic != Magic {
		return Probe2ErrorQuote{}, &DropError{Reason: DropBadMagic}
	}
	ver, _ := r.ReadUint8()
	if ver != Probe2VersionV1 {
		return Probe2ErrorQuote{}, &DropError{Reason: DropUnsupportedVersion}
	}
	idBytes, _ := r.ReadBytes(8)
	var id InstanceID
	copy(id[:], idBytes)
	seq, _ := r.ReadUint64()
	ts, _ := r.ReadUint64()
	return Probe2ErrorQuote{
		InstanceID:  id,
		Seq:         seq,
		TimestampNS: int64(ts),
	}, nil
}

// UDPParisQuote holds the 8-byte UDP header fields extracted from a Probe 6 UDP-Paris ICMP error.
type UDPParisQuote struct {
	SrcPort  uint16
	DstPort  uint16
	Length   uint16
	Checksum uint16
	HasMagic bool
	IDLo     uint32
}

// DecodeUDPParisQuote parses an ICMP-quoted UDP header (minimum 8 bytes) for Probe 6 UDP-Paris.
func DecodeUDPParisQuote(udpBytes []byte) (UDPParisQuote, error) {
	if len(udpBytes) < 8 {
		return UDPParisQuote{}, &DropError{Reason: DropRunt, Detail: "udp quote < 8B"}
	}
	r := cursor.NewReader(udpBytes)
	sp, _ := r.ReadUint16()
	dp, _ := r.ReadUint16()
	ln, _ := r.ReadUint16()
	cs, _ := r.ReadUint16()
	q := UDPParisQuote{SrcPort: sp, DstPort: dp, Length: ln, Checksum: cs}
	if len(udpBytes) >= 16 {
		magic, _ := r.ReadUint32()
		idLo, _ := r.ReadUint32()
		if magic != Magic {
			return UDPParisQuote{}, &DropError{Reason: DropBadMagic}
		}
		q.HasMagic = true
		q.IDLo = idLo
	}
	return q, nil
}

// TCPSYNQuote holds the 8-byte TCP header fields extracted from a Probe 6 TCP-SYN ICMP error.
type TCPSYNQuote struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
}

// DecodeTCPSYNQuote parses an ICMP-quoted TCP header (minimum 8 bytes) for Probe 6 TCP-SYN.
func DecodeTCPSYNQuote(tcpBytes []byte) (TCPSYNQuote, error) {
	if len(tcpBytes) < 8 {
		return TCPSYNQuote{}, &DropError{Reason: DropRunt, Detail: "tcp quote < 8B"}
	}
	r := cursor.NewReader(tcpBytes)
	sp, _ := r.ReadUint16()
	dp, _ := r.ReadUint16()
	seq, _ := r.ReadUint32()
	return TCPSYNQuote{SrcPort: sp, DstPort: dp, Seq: seq}, nil
}

// ComputeUDPParisCompensation computes the 2-byte payload compensation word so that
// a UDP datagram sent with (srcIP, dstIP, srcPort, dstPort, payload) has a UDP header
// checksum equal to desiredChecksum (preserving flow-stable 5-tuple ECMP hashing per
// docs/design.md §6. Path analysis). The last 2 bytes of payload are overwritten.
func ComputeUDPParisCompensation(srcIP, dstIP []byte, srcPort, dstPort uint16, payload []byte, desiredChecksum uint16) error {
	if len(payload) < 2 {
		return errors.New("udp-paris payload must be at least 2 bytes")
	}
	if desiredChecksum == 0 {
		desiredChecksum = 0xffff
	}
	// Clear compensation slot at the end of payload.
	compOff := len(payload) - 2
	payload[compOff] = 0
	payload[compOff+1] = 0

	udpLen := uint32(8 + len(payload))
	var sum uint32
	// Pseudo-header
	for i := 0; i+1 < len(srcIP); i += 2 {
		sum += uint32(srcIP[i])<<8 | uint32(srcIP[i+1])
	}
	for i := 0; i+1 < len(dstIP); i += 2 {
		sum += uint32(dstIP[i])<<8 | uint32(dstIP[i+1])
	}
	if len(srcIP) == 16 {
		sum += udpLen >> 16
		sum += udpLen & 0xffff
		sum += 17 // IPPROTO_UDP
	} else {
		sum += 17
		sum += udpLen
	}
	// UDP header (checksum field = 0)
	sum += uint32(srcPort)
	sum += uint32(dstPort)
	sum += udpLen
	// Payload bytes
	for i := 0; i+1 < len(payload); i += 2 {
		sum += uint32(payload[i])<<8 | uint32(payload[i+1])
	}
	if len(payload)%2 == 1 {
		sum += uint32(payload[len(payload)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	// We want ^fold(sum + comp) == desiredChecksum => fold(sum + comp) == ^desiredChecksum.
	wantSum := uint32(^desiredChecksum)
	var diff uint32
	if wantSum >= sum {
		diff = wantSum - sum
	} else {
		diff = 0xffff - (sum - wantSum)
	}
	w := cursor.NewWriter(payload[compOff : compOff+2])
	_ = w.WriteUint16(uint16(diff))
	return nil
}
