package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

var errDestinationDenied = errors.New("proxy destination is not allowed")

type portRange struct{ first, last uint16 }

// DestinationPolicy restricts the requested target independently of PAC routing.
type DestinationPolicy struct {
	httpPorts, connectPorts []portRange
	denied                  []netip.Prefix
}

func NewDestinationPolicy(httpPorts, connectPorts, denied []string) (*DestinationPolicy, error) {
	if httpPorts == nil && connectPorts == nil && denied == nil {
		return nil, nil
	}
	p := new(DestinationPolicy)
	var err error
	if p.httpPorts, err = parsePorts(httpPorts); err != nil {
		return nil, fmt.Errorf("allowed_http_ports: %w", err)
	}
	if p.connectPorts, err = parsePorts(connectPorts); err != nil {
		return nil, fmt.Errorf("allowed_connect_ports: %w", err)
	}
	if denied != nil && len(denied) == 0 {
		return nil, errors.New("denied_destination_cidrs requires at least one CIDR")
	}
	for _, raw := range denied {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix != prefix.Masked() {
			return nil, fmt.Errorf("denied_destination_cidrs: invalid network prefix %q", raw)
		}
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		p.denied = append(p.denied, prefix)
	}
	return p, nil
}

func parsePorts(values []string) ([]portRange, error) {
	if values != nil && len(values) == 0 {
		return nil, errors.New("expected at least one port or range")
	}
	var ports []portRange
	for _, value := range values {
		start, end, found := strings.Cut(value, "-")
		if !found {
			end = start
		}
		first, err1 := strconv.ParseUint(start, 10, 16)
		last, err2 := strconv.ParseUint(end, 10, 16)
		if err1 != nil || err2 != nil || first == 0 || last < first {
			return nil, fmt.Errorf("invalid port or range %q", value)
		}
		ports = append(ports, portRange{uint16(first), uint16(last)})
	}
	return ports, nil
}

func (p *DestinationPolicy) allows(req *http.Request) bool {
	ports := p.httpPorts
	host, port := req.URL.Hostname(), req.URL.Port()
	if req.Method == http.MethodConnect {
		ports = p.connectPorts
		target := req.Host
		if target == "" {
			target = req.URL.Host
		}
		var err error
		host, port, err = net.SplitHostPort(target)
		if err != nil {
			return false
		}
	} else {
		// HTTP transports may use Host as the upstream authority.
		if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
			return false
		}
		if port == "" {
			port = "80"
		}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil && p.denies(ip) {
		return false
	}
	for _, r := range ports {
		if r.first <= uint16(number) && uint16(number) <= r.last {
			return true
		}
	}
	return len(ports) == 0
}

func (p *DestinationPolicy) denies(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if matchPrefixSlice(p.denied, ip) {
		return true
	}
	// A TCP connection to an unspecified address can reach a loopback listener.
	if ip.IsUnspecified() {
		if ip.Is4() {
			return matchPrefixSlice(p.denied, netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		}
		return matchPrefixSlice(p.denied, netip.IPv6Loopback())
	}
	return false
}

// Control runs for each resolved address after DNS and before connect(2).
// The same dialer handles direct HTTP and CONNECT, never the upstream socket.
func (p *DestinationPolicy) control(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil || p.denies(target.Addr()) {
		return errDestinationDenied
	}
	return nil
}
