package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

var ErrUnsupportedNAT = errors.New("IP packet cannot be safely address-mapped")

type IPPacket struct {
	Version        uint8
	SrcIP          netip.Addr
	DstIP          netip.Addr
	Protocol       uint8
	SrcPort        uint16
	DstPort        uint16
	Network        string
	HeaderLength   int
	Fragmented     bool
	FragmentOffset uint16
	Payload        []byte
	// These headers change checksum/authentication semantics. They remain
	// valid tunnel payloads, but the address-mapping helper rejects them.
	HasRoutingHeader bool
	HasAuthHeader    bool
}

// ParseIPPacket validates framing and bounds before exposing packet metadata.
// It neither rewrites nor verifies transport checksums (TUN offload can expose
// incomplete checksums). IPv6 jumbograms are outside this bounded profile.
func ParseIPPacket(packet []byte) (IPPacket, error) {
	var parsed IPPacket
	if len(packet) == 0 || len(packet) > MaxPacketSize {
		return parsed, fmt.Errorf("%w: invalid IP packet size", ErrMalformed)
	}
	parsed.Version = packet[0] >> 4
	switch parsed.Version {
	case 4:
		if len(packet) < 20 {
			return parsed, ErrMalformed
		}
		parsed.HeaderLength = int(packet[0]&15) * 4
		if parsed.HeaderLength < 20 || parsed.HeaderLength > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return parsed, fmt.Errorf("%w: IPv4 length", ErrMalformed)
		}
		parsed.SrcIP = netip.AddrFrom4([4]byte(packet[12:16]))
		parsed.DstIP = netip.AddrFrom4([4]byte(packet[16:20]))
		parsed.Protocol = packet[9]
		fragment := binary.BigEndian.Uint16(packet[6:8])
		parsed.FragmentOffset = fragment & 0x1fff
		parsed.Fragmented = fragment&0x3fff != 0
		// Source-routing options require different pseudo-header treatment.
		for option := 20; option < parsed.HeaderLength; {
			kind := packet[option]
			if kind == 0 {
				break
			}
			if kind == 1 {
				option++
				continue
			}
			if option+2 > parsed.HeaderLength || packet[option+1] < 2 || option+int(packet[option+1]) > parsed.HeaderLength {
				return parsed, fmt.Errorf("%w: IPv4 options", ErrMalformed)
			}
			if kind == 131 || kind == 137 {
				parsed.HasRoutingHeader = true
			}
			option += int(packet[option+1])
		}
	case 6:
		if len(packet) < 40 || int(binary.BigEndian.Uint16(packet[4:6]))+40 != len(packet) {
			return parsed, fmt.Errorf("%w: IPv6 length", ErrMalformed)
		}
		parsed.SrcIP = netip.AddrFrom16([16]byte(packet[8:24]))
		parsed.DstIP = netip.AddrFrom16([16]byte(packet[24:40]))
		parsed.Protocol = packet[6]
		parsed.HeaderLength = 40
		for extensions := 0; ; extensions++ {
			if extensions > 16 {
				return parsed, fmt.Errorf("%w: excessive IPv6 extension chain", ErrMalformed)
			}
			offset := parsed.HeaderLength
			length := 0
			switch parsed.Protocol {
			case 0, 43, 60:
				if offset+2 > len(packet) {
					return parsed, ErrMalformed
				}
				length = (int(packet[offset+1]) + 1) * 8
				if parsed.Protocol == 43 {
					parsed.HasRoutingHeader = true
				}
			case 44:
				length = 8
				if offset+length > len(packet) {
					return parsed, ErrMalformed
				}
				field := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
				parsed.FragmentOffset = field >> 3
				parsed.Fragmented = true
			case 51:
				if offset+2 > len(packet) {
					return parsed, ErrMalformed
				}
				length = (int(packet[offset+1]) + 2) * 4
				parsed.HasAuthHeader = true
			default:
				goto extensionsDone
			}
			if length < 8 || offset+length > len(packet) {
				return parsed, fmt.Errorf("%w: truncated IPv6 extension", ErrMalformed)
			}
			parsed.Protocol = packet[offset]
			parsed.HeaderLength += length
			if parsed.FragmentOffset != 0 {
				// Later fragments need not contain the next extension header.
				break
			}
		}
	default:
		return parsed, fmt.Errorf("%w: unsupported IP version", ErrMalformed)
	}
extensionsDone:
	parsed.Payload = packet[parsed.HeaderLength:]
	switch parsed.Protocol {
	case 6:
		parsed.Network = "tcp"
	case 17:
		parsed.Network = "udp"
	case 1:
		parsed.Network = "icmp"
	case 58:
		parsed.Network = "icmpv6"
	default:
		parsed.Network = "ip"
	}
	if parsed.FragmentOffset == 0 && (parsed.Protocol == 6 || parsed.Protocol == 17) {
		if len(parsed.Payload) < 4 {
			return parsed, fmt.Errorf("%w: transport ports truncated", ErrMalformed)
		}
		parsed.SrcPort = binary.BigEndian.Uint16(parsed.Payload[:2])
		parsed.DstPort = binary.BigEndian.Uint16(parsed.Payload[2:4])
	}
	return parsed, nil
}

func ValidateIPPacket(packet []byte) (IPPacket, error) { return ParseIPPacket(packet) }

// ICMPQuotedPacket extracts the original flow from supported ICMP errors. ICMP
// quotations are commonly truncated: the embedded packet's original length may
// exceed the quotation. The IP header and TCP/UDP ports must still be present.
// The boolean distinguishes an ICMP error from an unrelated packet even when
// that error contains a malformed quotation.
func ICMPQuotedPacket(packet []byte) (IPPacket, bool, error) {
	outer, err := ParseIPPacket(packet)
	if err != nil {
		return IPPacket{}, false, err
	}
	if !isICMPError(outer) {
		return IPPacket{}, false, nil
	}
	if outer.Fragmented || len(outer.Payload) < 8 {
		return IPPacket{}, true, fmt.Errorf("%w: incomplete ICMP error", ErrMalformed)
	}
	quoted, _, err := parseQuotedIP(outer.Payload[8:])
	if err == nil && quoted.Version != outer.Version {
		err = fmt.Errorf("%w: ICMP quote address family mismatch", ErrMalformed)
	}
	return quoted, true, err
}

func isICMPError(packet IPPacket) bool {
	if len(packet.Payload) == 0 || packet.FragmentOffset != 0 {
		return false
	}
	if packet.Version == 4 && packet.Protocol == 1 {
		return packet.Payload[0] == 3 || packet.Payload[0] == 11 || packet.Payload[0] == 12
	}
	return packet.Version == 6 && packet.Protocol == 58 && packet.Payload[0] >= 1 && packet.Payload[0] <= 4
}

func parseQuotedIP(quote []byte) (IPPacket, int, error) {
	if len(quote) == 0 {
		return IPPacket{}, 0, ErrMalformed
	}
	length := 0
	switch quote[0] >> 4 {
	case 4:
		if len(quote) < 20 {
			return IPPacket{}, 0, ErrMalformed
		}
		length = int(binary.BigEndian.Uint16(quote[2:4]))
		if length < 20 {
			return IPPacket{}, 0, ErrMalformed
		}
	case 6:
		if len(quote) < 40 {
			return IPPacket{}, 0, ErrMalformed
		}
		length = 40 + int(binary.BigEndian.Uint16(quote[4:6]))
	default:
		return IPPacket{}, 0, ErrMalformed
	}
	length = min(length, len(quote))
	// Only this parsing copy is length-adjusted. The actual quoted IP length
	// remains the original on the wire, including after address translation.
	parsingCopy := append([]byte(nil), quote[:length]...)
	if parsingCopy[0]>>4 == 4 {
		binary.BigEndian.PutUint16(parsingCopy[2:4], uint16(length))
	} else {
		binary.BigEndian.PutUint16(parsingCopy[4:6], uint16(length-40))
	}
	parsed, err := ParseIPPacket(parsingCopy)
	if err != nil {
		return IPPacket{}, 0, err
	}
	parsed.Payload = quote[parsed.HeaderLength:length]
	return parsed, length, nil
}

// UpdateIPAddresses copies a packet and updates IP and pseudo-header checksums.
// An invalid src or dst means retain the existing address. Supported ICMP error
// quotations are translated too, including truncated quotations. Rewriting
// fragmented, authenticated or source-routed outer packets requires state that
// this stateless helper deliberately rejects instead of corrupting traffic.
func UpdateIPAddresses(packet []byte, src, dst netip.Addr) ([]byte, error) {
	parsed, err := ParseIPPacket(packet)
	if err != nil {
		return nil, err
	}
	if !src.IsValid() {
		src = parsed.SrcIP
	}
	if !dst.IsValid() {
		dst = parsed.DstIP
	}
	if src.BitLen() != parsed.SrcIP.BitLen() || dst.BitLen() != parsed.DstIP.BitLen() || src.Zone() != "" || dst.Zone() != "" {
		return nil, fmt.Errorf("%w: address family mismatch", ErrUnsupportedNAT)
	}
	result := append([]byte(nil), packet...)
	if src == parsed.SrcIP && dst == parsed.DstIP {
		return result, nil
	}
	if parsed.Fragmented || parsed.HasRoutingHeader || parsed.HasAuthHeader {
		return nil, ErrUnsupportedNAT
	}
	icmpError := isICMPError(parsed)
	if icmpError {
		if len(parsed.Payload) < 8 {
			return nil, ErrMalformed
		}
		if err := rewriteQuotedAddresses(result[parsed.HeaderLength+8:], parsed.Version, parsed.SrcIP, src, parsed.DstIP, dst); err != nil {
			return nil, err
		}
	}
	checksumOffset := -1
	switch parsed.Protocol {
	case 6:
		if len(parsed.Payload) < 20 || int(parsed.Payload[12]>>4)*4 < 20 || int(parsed.Payload[12]>>4)*4 > len(parsed.Payload) {
			return nil, ErrMalformed
		}
		checksumOffset = 16
	case 17:
		if len(parsed.Payload) < 8 || int(binary.BigEndian.Uint16(parsed.Payload[4:6])) != len(parsed.Payload) {
			return nil, ErrMalformed
		}
		checksumOffset = 6
	case 1:
		if parsed.Version != 4 || len(parsed.Payload) < 8 || (!icmpError && parsed.Payload[0] != 0 && parsed.Payload[0] != 8) {
			return nil, ErrUnsupportedNAT
		}
	case 58:
		if parsed.Version != 6 || len(parsed.Payload) < 8 || (!icmpError && parsed.Payload[0] != 128 && parsed.Payload[0] != 129) {
			return nil, ErrUnsupportedNAT
		}
		if !icmpError {
			checksumOffset = 2
		}
	default:
		return nil, ErrUnsupportedNAT
	}
	if checksumOffset >= 0 {
		position := parsed.HeaderLength + checksumOffset
		old := binary.BigEndian.Uint16(result[position : position+2])
		if parsed.Protocol == 17 && old == 0 {
			if parsed.Version == 6 {
				return nil, fmt.Errorf("%w: IPv6 UDP checksum is zero", ErrMalformed)
			}
		} else {
			updated := replaceChecksum(old, parsed.SrcIP.AsSlice(), src.AsSlice())
			updated = replaceChecksum(updated, parsed.DstIP.AsSlice(), dst.AsSlice())
			if parsed.Protocol == 17 && updated == 0 {
				updated = 0xffff
			}
			binary.BigEndian.PutUint16(result[position:position+2], updated)
		}
	}
	if parsed.Version == 4 {
		copy(result[12:16], src.AsSlice())
		copy(result[16:20], dst.AsSlice())
		result[10], result[11] = 0, 0
		binary.BigEndian.PutUint16(result[10:12], InternetChecksum(result[:parsed.HeaderLength]))
	} else {
		copy(result[8:24], src.AsSlice())
		copy(result[24:40], dst.AsSlice())
	}
	if icmpError {
		payload := result[parsed.HeaderLength:]
		payload[2], payload[3] = 0, 0
		var checksum uint16
		if parsed.Version == 4 {
			checksum = InternetChecksum(payload)
		} else {
			pseudo := append(append([]byte(nil), src.AsSlice()...), dst.AsSlice()...)
			pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(payload)))
			pseudo = append(pseudo, 0, 0, 0, 58)
			checksum = InternetChecksum(append(pseudo, payload...))
		}
		binary.BigEndian.PutUint16(payload[2:4], checksum)
	}
	return result, nil
}

func rewriteQuotedAddresses(quote []byte, family uint8, oldSrc, src, oldDst, dst netip.Addr) error {
	parsed, length, err := parseQuotedIP(quote)
	if err != nil {
		return err
	}
	if parsed.Version != family {
		return fmt.Errorf("%w: ICMP quote address family mismatch", ErrMalformed)
	}
	if oldSrc == oldDst && src != dst {
		return fmt.Errorf("%w: ambiguous quotation address mapping", ErrUnsupportedNAT)
	}
	translate := func(address netip.Addr) netip.Addr {
		if address == oldSrc {
			return src
		}
		if address == oldDst {
			return dst
		}
		return address
	}
	newSrc, newDst := translate(parsed.SrcIP), translate(parsed.DstIP)
	if newSrc == parsed.SrcIP && newDst == parsed.DstIP {
		return nil
	}
	if parsed.HasAuthHeader || parsed.HasRoutingHeader {
		return ErrUnsupportedNAT
	}
	offset := -1
	if parsed.FragmentOffset == 0 {
		switch parsed.Protocol {
		case 6:
			offset = 16
		case 17:
			offset = 6
		case 58:
			offset = 2
		case 1:
			// ICMPv4 does not include the IP addresses in its checksum.
		default:
			return ErrUnsupportedNAT
		}
	}
	if offset >= 0 {
		position := parsed.HeaderLength + offset
		if length == position+1 {
			return fmt.Errorf("%w: partially quoted checksum", ErrUnsupportedNAT)
		}
		if length >= position+2 {
			old := binary.BigEndian.Uint16(quote[position : position+2])
			if parsed.Protocol == 17 && old == 0 {
				if parsed.Version == 6 {
					return fmt.Errorf("%w: quoted IPv6 UDP checksum is zero", ErrMalformed)
				}
			} else {
				updated := replaceChecksum(old, parsed.SrcIP.AsSlice(), newSrc.AsSlice())
				updated = replaceChecksum(updated, parsed.DstIP.AsSlice(), newDst.AsSlice())
				if parsed.Protocol == 17 && updated == 0 {
					updated = 0xffff
				}
				binary.BigEndian.PutUint16(quote[position:position+2], updated)
			}
		}
	}
	if parsed.Version == 4 {
		copy(quote[12:16], newSrc.AsSlice())
		copy(quote[16:20], newDst.AsSlice())
		quote[10], quote[11] = 0, 0
		binary.BigEndian.PutUint16(quote[10:12], InternetChecksum(quote[:parsed.HeaderLength]))
	} else {
		copy(quote[8:24], newSrc.AsSlice())
		copy(quote[24:40], newDst.AsSlice())
	}
	return nil
}

// InternetChecksum computes the RFC 1071 one's-complement checksum.
func InternetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

func replaceChecksum(checksum uint16, old, replacement []byte) uint16 {
	sum := uint32(^checksum)
	for i := 0; i < len(old); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:i+2])) + uint32(binary.BigEndian.Uint16(replacement[i:i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}
