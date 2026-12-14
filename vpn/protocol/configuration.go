package protocol

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
)

// Address is an RFC 9484 Assigned Address or Requested Address. Host addresses
// use /32 or /128; shorter prefixes must have all host bits clear.
type Address struct {
	RequestID uint64
	Prefix    netip.Prefix
}

func EncodeAddresses(addresses []Address) ([]byte, error) {
	if len(addresses) > 256 {
		return nil, ErrFrameTooLarge
	}
	var result []byte
	for _, address := range addresses {
		if !address.Prefix.IsValid() || address.Prefix != address.Prefix.Masked() || address.Prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("%w: invalid assigned prefix", ErrMalformed)
		}
		var err error
		result, err = AppendVarint(result, address.RequestID)
		if err != nil {
			return nil, err
		}
		result = appendAddress(result, address.Prefix.Addr())
		result = append(result, byte(address.Prefix.Bits()))
	}
	return result, nil
}

func DecodeAddresses(data []byte) ([]Address, error) {
	var result []Address
	for len(data) != 0 {
		if len(result) == 256 {
			return nil, ErrFrameTooLarge
		}
		id, n, err := ConsumeVarint(data)
		if err != nil {
			return nil, err
		}
		data = data[n:]
		addr, n, err := consumeAddress(data)
		if err != nil {
			return nil, err
		}
		data = data[n:]
		if len(data) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		prefix := netip.PrefixFrom(addr, int(data[0]))
		if !prefix.IsValid() || prefix != prefix.Masked() {
			return nil, fmt.Errorf("%w: assigned address host bits or prefix length", ErrMalformed)
		}
		data = data[1:]
		result = append(result, Address{RequestID: id, Prefix: prefix})
	}
	return result, nil
}

// ValidateAddressRequest adds the constraints specific to ADDRESS_REQUEST.
// Callers additionally retain request IDs for the lifetime of the request stream
// to prevent reusing an ID across successive capsules.
func ValidateAddressRequest(addresses []Address) error {
	if len(addresses) == 0 {
		return fmt.Errorf("%w: empty ADDRESS_REQUEST", ErrMalformed)
	}
	if _, err := EncodeAddresses(addresses); err != nil {
		return err
	}
	seen := make(map[uint64]struct{}, len(addresses))
	for _, address := range addresses {
		if address.RequestID == 0 {
			return fmt.Errorf("%w: zero address request ID", ErrMalformed)
		}
		if _, found := seen[address.RequestID]; found {
			return fmt.Errorf("%w: duplicate address request ID", ErrMalformed)
		}
		seen[address.RequestID] = struct{}{}
	}
	return nil
}

// AnswerAddressRequest responds using immutable, statically configured
// assignments. Requested addresses are preferences: the first configured prefix
// of the same family is returned. Missing families are explicitly rejected with
// an all-zero host address and the matching request ID, as RFC 9484 requires.
// The response includes all current assignments, not just the requested family.
func AnswerAddressRequest(requests []Address, assigned []netip.Prefix) ([]Address, error) {
	if err := ValidateAddressRequest(requests); err != nil {
		return nil, err
	}
	if len(assigned)+len(requests) > 256 {
		return nil, ErrFrameTooLarge
	}
	result := make([]Address, 0, len(assigned)+len(requests))
	for _, prefix := range assigned {
		result = append(result, Address{Prefix: prefix})
	}
	if _, err := EncodeAddresses(result); err != nil {
		return nil, err
	}
	for _, request := range requests {
		bits := request.Prefix.Addr().BitLen()
		answer := netip.PrefixFrom(netip.IPv6Unspecified(), 128)
		if bits == 32 {
			answer = netip.PrefixFrom(netip.IPv4Unspecified(), 32)
		}
		for _, prefix := range assigned {
			if prefix.Addr().BitLen() == bits {
				answer = prefix
				break
			}
		}
		result = append(result, Address{RequestID: request.RequestID, Prefix: answer})
	}
	return result, nil
}

type Route struct {
	StartIP    netip.Addr
	EndIP      netip.Addr
	IPProtocol uint8
}

func EncodeRoutes(routes []Route) ([]byte, error) {
	if err := validateRoutes(routes); err != nil {
		return nil, err
	}
	var result []byte
	for _, route := range routes {
		result = appendAddress(result, route.StartIP)
		result = append(result, route.EndIP.AsSlice()...)
		result = append(result, route.IPProtocol)
	}
	return result, nil
}

func DecodeRoutes(data []byte) ([]Route, error) {
	var result []Route
	for len(data) > 0 {
		if len(result) == 256 {
			return nil, ErrFrameTooLarge
		}
		start, n, err := consumeAddress(data)
		if err != nil {
			return nil, err
		}
		data = data[n:]
		length := start.BitLen() / 8
		if len(data) < length+1 {
			return nil, io.ErrUnexpectedEOF
		}
		end, _ := netip.AddrFromSlice(data[:length])
		result = append(result, Route{StartIP: start, EndIP: end, IPProtocol: data[length]})
		data = data[length+1:]
	}
	if err := validateRoutes(result); err != nil {
		return nil, err
	}
	return result, nil
}

// RoutesFromPrefixes emits ordered, coalesced all-protocol ranges. Adjacent or
// overlapping configured CIDRs are merged rather than producing an invalid RFC
// 9484 ROUTE_ADVERTISEMENT capsule.
func RoutesFromPrefixes(prefixes []netip.Prefix) ([]Route, error) {
	if len(prefixes) > 256 {
		return nil, ErrFrameTooLarge
	}
	routes := make([]Route, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("%w: invalid route prefix", ErrMalformed)
		}
		prefix = prefix.Masked()
		first := prefix.Addr()
		lastBytes := append([]byte(nil), first.AsSlice()...)
		for bit := prefix.Bits(); bit < first.BitLen(); bit++ {
			lastBytes[bit/8] |= 1 << (7 - bit%8)
		}
		last, _ := netip.AddrFromSlice(lastBytes)
		routes = append(routes, Route{StartIP: first, EndIP: last})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].StartIP.Compare(routes[j].StartIP) < 0 })
	var merged []Route
	for _, route := range routes {
		if len(merged) == 0 {
			merged = append(merged, route)
			continue
		}
		prev := &merged[len(merged)-1]
		adjacent := prev.EndIP.Next().IsValid() && prev.EndIP.Next() == route.StartIP
		if prev.StartIP.BitLen() == route.StartIP.BitLen() && (prev.EndIP.Compare(route.StartIP) >= 0 || adjacent) {
			if prev.EndIP.Compare(route.EndIP) < 0 {
				prev.EndIP = route.EndIP
			}
		} else {
			merged = append(merged, route)
		}
	}
	return merged, validateRoutes(merged)
}

func validateRoutes(routes []Route) error {
	if len(routes) > 256 {
		return ErrFrameTooLarge
	}
	for i, route := range routes {
		if !route.StartIP.IsValid() || !route.EndIP.IsValid() || route.StartIP.Zone() != "" || route.EndIP.Zone() != "" || route.StartIP.BitLen() != route.EndIP.BitLen() || route.StartIP.Compare(route.EndIP) > 0 {
			return fmt.Errorf("%w: invalid route range", ErrMalformed)
		}
		if i > 0 {
			prev := routes[i-1]
			if prev.StartIP.BitLen() > route.StartIP.BitLen() || (prev.StartIP.BitLen() == route.StartIP.BitLen() && (prev.IPProtocol > route.IPProtocol || (prev.IPProtocol == route.IPProtocol && prev.EndIP.Compare(route.StartIP) >= 0))) {
				return fmt.Errorf("%w: unordered or overlapping routes", ErrMalformed)
			}
		}
		// Protocol zero overlaps every protocol. Such overlaps are prohibited
		// even though the wire ordering groups the different protocols.
		for _, prev := range routes[:i] {
			if prev.StartIP.BitLen() == route.StartIP.BitLen() && (prev.IPProtocol == 0 || route.IPProtocol == 0) && prev.StartIP.Compare(route.EndIP) <= 0 && route.StartIP.Compare(prev.EndIP) <= 0 {
				return fmt.Errorf("%w: all-protocol route overlap", ErrMalformed)
			}
		}
	}
	return nil
}

func appendAddress(dst []byte, addr netip.Addr) []byte {
	version := byte(6)
	if addr.Is4() {
		version = 4
	}
	dst = append(dst, version)
	return append(dst, addr.AsSlice()...)
}

func consumeAddress(data []byte) (netip.Addr, int, error) {
	if len(data) == 0 {
		return netip.Addr{}, 0, io.ErrUnexpectedEOF
	}
	length := 0
	switch data[0] {
	case 4:
		length = 4
	case 6:
		length = 16
	default:
		return netip.Addr{}, 0, fmt.Errorf("%w: invalid address family", ErrMalformed)
	}
	if len(data) < 1+length {
		return netip.Addr{}, 0, io.ErrUnexpectedEOF
	}
	addr, _ := netip.AddrFromSlice(data[1 : 1+length])
	return addr, 1 + length, nil
}
