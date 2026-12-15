package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	MaxVarint                 uint64 = 1<<62 - 1
	CapsuleMDNS               uint64 = 0x47534d
	CapsuleDatagram           uint64 = 0
	CapsuleAddressAssign      uint64 = 1
	CapsuleAddressRequest     uint64 = 2
	CapsuleRouteAdvertisement uint64 = 3
	MaxCapsuleSize                   = MaxPacketSize + 8
)

// AppendVarint uses QUIC's shortest permitted integer encoding. Decoders accept
// all legal widths, including non-minimal encodings as required by RFC 9000.
func AppendVarint(dst []byte, value uint64) ([]byte, error) {
	switch {
	case value < 1<<6:
		return append(dst, byte(value)), nil
	case value < 1<<14:
		return binary.BigEndian.AppendUint16(dst, uint16(value)|0x4000), nil
	case value < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(value)|0x80000000), nil
	case value <= MaxVarint:
		return binary.BigEndian.AppendUint64(dst, value|0xc000000000000000), nil
	default:
		return nil, fmt.Errorf("%w: QUIC integer overflow", ErrMalformed)
	}
}

func ConsumeVarint(data []byte) (uint64, int, error) {
	if len(data) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	width := 1 << (data[0] >> 6)
	if len(data) < width {
		return 0, 0, io.ErrUnexpectedEOF
	}
	value := uint64(data[0] & 0x3f)
	for _, b := range data[1:width] {
		value = value<<8 | uint64(b)
	}
	return value, width, nil
}

func readVarint(r io.Reader) (uint64, error) {
	var encoded [8]byte
	if _, err := io.ReadFull(r, encoded[:1]); err != nil {
		return 0, err
	}
	width := 1 << (encoded[0] >> 6)
	if _, err := io.ReadFull(r, encoded[1:width]); err != nil {
		return 0, err
	}
	value, _, err := ConsumeVarint(encoded[:width])
	return value, err
}

// EncodeDatagram adds only the association context. For HTTP/3 the HTTP stack
// must supply the Quarter Stream ID; it is deliberately absent from this API.
func EncodeDatagram(contextID uint64, payload []byte) ([]byte, error) {
	if len(payload) > MaxPacketSize {
		return nil, ErrFrameTooLarge
	}
	encoded, err := AppendVarint(make([]byte, 0, len(payload)+8), contextID)
	if err != nil {
		return nil, err
	}
	return append(encoded, payload...), nil
}

// DecodeDatagram returns a payload view into data, valid until data is reused.
// Zero-length UDP payloads are valid; IP callers additionally validate packets.
func DecodeDatagram(data []byte) (uint64, []byte, error) {
	contextID, n, err := ConsumeVarint(data)
	if err != nil {
		return 0, nil, err
	}
	if len(data)-n > MaxPacketSize {
		return 0, nil, ErrFrameTooLarge
	}
	return contextID, data[n:], nil
}

type Capsule struct {
	Type uint64
	Data []byte
}

func WriteCapsule(w io.Writer, capsuleType uint64, payload []byte) error {
	if len(payload) > MaxCapsuleSize {
		return ErrFrameTooLarge
	}
	header, err := AppendVarint(nil, capsuleType)
	if err != nil {
		return err
	}
	header, err = AppendVarint(header, uint64(len(payload)))
	if err != nil {
		return err
	}
	if err := writeAll(w, header); err != nil {
		return err
	}
	return writeAll(w, payload)
}

// ReadCapsule bounds allocation before reading its payload. Unknown types are
// returned unchanged; callers must ignore unsupported capsules, not interpret
// them as DATAGRAM data.
func ReadCapsule(r io.Reader) (Capsule, error) {
	kind, err := readVarint(r)
	if err != nil {
		return Capsule{}, err
	}
	length, err := readVarint(r)
	if err != nil {
		return Capsule{}, err
	}
	if length > MaxCapsuleSize {
		return Capsule{}, ErrFrameTooLarge
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		return Capsule{}, err
	}
	return Capsule{Type: kind, Data: payload}, nil
}
