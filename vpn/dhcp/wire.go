package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

var (
	ErrUnavailable = errors.New("DHCP unavailable")
	ErrNAK         = errors.New("DHCP lease rejected")
	ErrExpired     = errors.New("DHCP lease expired")
	ErrChanged     = errors.New("DHCP lease configuration changed")
)

type binding struct {
	address          netip.Addr
	routes, dns      []string
	duration, t1, t2 time.Duration
	acquired         time.Time
}

func makePacket(typ byte, xid uint32, c Config, cid []byte, mac [6]byte, current, requested netip.Addr) []byte {
	p := make([]byte, 240)
	p[0] = 1
	p[1] = 1
	p[2] = 6
	p[3] = 1
	binary.BigEndian.PutUint32(p[4:8], xid)
	if current.IsValid() {
		copy(p[12:16], current.AsSlice())
	}
	relay := netip.MustParseAddr(c.RelayAddress)
	copy(p[24:28], relay.AsSlice())
	copy(p[28:34], mac[:])
	copy(p[236:240], []byte{99, 130, 83, 99})
	p = append(p, 53, 1, typ, 61, byte(len(cid)))
	p = append(p, cid...)
	if typ != 7 {
		p = append(p, 55, 6, 1, 6, 51, 58, 59, 121)
	}
	if requested.IsValid() {
		p = append(p, 50, 4)
		p = append(p, requested.AsSlice()...)
		p = append(p, 54, 4)
		p = append(p, netip.MustParseAddr(c.Server).AsSlice()...)
	}
	if typ == 7 {
		p = append(p, 54, 4)
		p = append(p, netip.MustParseAddr(c.Server).AsSlice()...)
	}
	p = append(p, 255)
	for len(p) < 300 {
		p = append(p, 0)
	}
	return p
}
func parseOptions(p []byte) (map[byte][]byte, error) {
	out := make(map[byte][]byte)
	for len(p) > 0 {
		code := p[0]
		p = p[1:]
		if code == 0 {
			continue
		}
		if code == 255 {
			return out, nil
		}
		if len(p) == 0 || int(p[0]) > len(p)-1 {
			return nil, errors.New("truncated DHCP option")
		}
		n := int(p[0])
		p = p[1:]
		if _, exists := out[code]; exists {
			return nil, errors.New("duplicate DHCP option")
		}
		out[code] = p[:n]
		p = p[n:]
	}
	return nil, errors.New("DHCP options lack end marker")
}
func parseReply(p []byte, xid uint32, c Config, cid []byte, mac [6]byte, want byte) (binding, error) {
	var out binding
	bad := func(reason string) (binding, error) { return out, fmt.Errorf("invalid DHCP reply: %s", reason) }
	if len(p) < 240 || len(p) > 4096 || p[0] != 2 || p[1] != 1 || p[2] != 6 || binary.BigEndian.Uint32(p[4:8]) != xid || !bytes.Equal(p[28:34], mac[:]) || !bytes.Equal(p[24:28], netip.MustParseAddr(c.RelayAddress).AsSlice()) || !bytes.Equal(p[236:240], []byte{99, 130, 83, 99}) {
		return bad("header, transaction or identity")
	}
	opts, err := parseOptions(p[240:])
	if err != nil {
		return out, err
	}
	if len(opts[54]) != 4 || !bytes.Equal(opts[54], netip.MustParseAddr(c.Server).AsSlice()) {
		return bad("server identifier")
	}
	if echo, ok := opts[61]; ok && !bytes.Equal(echo, cid) {
		return bad("client identifier")
	}
	if len(opts[53]) != 1 {
		return bad("message type")
	}
	if opts[53][0] == 6 {
		return out, ErrNAK
	}
	if opts[53][0] != want {
		return bad("unexpected message type")
	}
	if _, exists := opts[52]; exists {
		return bad("option overload is unsupported")
	}
	out.address = netip.AddrFrom4([4]byte(p[16:20]))
	subnet := netip.MustParsePrefix(c.Subnet)
	if !usableIPv4(out.address) || !subnet.Contains(out.address) || out.address == subnet.Addr() || out.address == broadcast(subnet) || out.address == netip.MustParseAddr(c.RelayAddress) || out.address == netip.MustParseAddr(c.Server) {
		return bad("address outside usable scope")
	}
	local, err := localAddresses()
	if err != nil {
		return out, err
	}
	if local[out.address] {
		return bad("address is already local")
	}
	if mask, ok := opts[1]; ok {
		if len(mask) != 4 {
			return bad("subnet mask")
		}
		want := uint32(0xffffffff) << (32 - subnet.Bits())
		if binary.BigEndian.Uint32(mask) != want {
			return bad("subnet mask differs from configured scope")
		}
	}
	if len(opts[51]) != 4 || binary.BigEndian.Uint32(opts[51]) == 0 {
		return bad("lease lifetime")
	}
	out.duration = time.Duration(binary.BigEndian.Uint32(opts[51])) * time.Second
	out.t1 = out.duration / 2
	out.t2 = out.duration - out.duration/8
	if value, ok := opts[58]; ok {
		if len(value) != 4 {
			return bad("T1")
		}
		out.t1 = time.Duration(binary.BigEndian.Uint32(value)) * time.Second
	}
	if value, ok := opts[59]; ok {
		if len(value) != 4 {
			return bad("T2")
		}
		out.t2 = time.Duration(binary.BigEndian.Uint32(value)) * time.Second
	}
	if out.t1 <= 0 || out.t1 >= out.t2 || out.t2 >= out.duration {
		return bad("invalid renewal timers")
	}
	if values, ok := opts[6]; ok {
		if len(values) == 0 || len(values)%4 != 0 {
			return bad("DNS option")
		}
		for len(values) > 0 {
			ip := netip.AddrFrom4([4]byte(values[:4]))
			values = values[4:]
			if usableIPv4(ip) && slices.Contains(c.AllowedDNS, ip.String()) && !slices.Contains(out.dns, ip.String()) {
				out.dns = append(out.dns, ip.String())
			}
		}
	}
	if data, ok := opts[121]; ok {
		for len(data) > 0 {
			bits := int(data[0])
			data = data[1:]
			n := (bits + 7) / 8
			if bits > 32 || len(data) < n+4 {
				return bad("classless route option")
			}
			var addr [4]byte
			copy(addr[:], data[:n])
			gateway := netip.AddrFrom4([4]byte(data[n : n+4]))
			data = data[n+4:]
			prefix := netip.PrefixFrom(netip.AddrFrom4(addr), bits)
			if prefix != prefix.Masked() {
				return bad("classless route host bits")
			}
			// RFC 3442 represents a destination on the local link with a
			// zero router address. The client installs only the approved
			// destination prefix on its tunnel, so this remains explicit.
			validGateway := gateway.IsUnspecified() || (usableIPv4(gateway) && subnet.Contains(gateway) && gateway != subnet.Addr() && gateway != broadcast(subnet))
			if bits == 0 || !validGateway {
				continue
			}
			for _, raw := range c.AllowedRoutes {
				allow := netip.MustParsePrefix(raw)
				if allow.Bits() <= prefix.Bits() && allow.Contains(prefix.Addr()) && !slices.Contains(out.routes, prefix.String()) {
					out.routes = append(out.routes, prefix.String())
					break
				}
			}
		}
	}
	if len(out.routes) > 256 {
		return bad("too many accepted routes")
	}
	slices.Sort(out.routes)
	slices.Sort(out.dns)
	return out, nil
}
