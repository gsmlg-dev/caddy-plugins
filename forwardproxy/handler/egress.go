package handler

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errDestinationDenied = errors.New("proxy destination is not allowed")

// IsGlobalUnicast and IsPrivate do not cover shared, reserved, and
// transition networks that can route to non-public destinations.
var restrictedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

func allowedDestination(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range restrictedNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type egressDialer struct {
	ports  []int
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
}

func newEgressDialer(ports []int) *egressDialer {
	return &egressDialer{
		ports:  slices.Clone(ports),
		lookup: net.DefaultResolver.LookupNetIP,
		dial:   (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
	}
}

func (d *egressDialer) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.Contains(host, "%") {
		return nil, errDestinationDenied
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || !slices.Contains(d.ports, int(number)) {
		return nil, errDestinationDenied
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ips, err := d.lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	// Dial only vetted numeric addresses. Passing the original hostname
	// back to the dialer would allow a second, unchecked DNS response.
	allowed := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if allowedDestination(ip) {
			allowed = append(allowed, ip)
		}
	}
	deadline, _ := ctx.Deadline()
	lastErr := errDestinationDenied
	for i, ip := range allowed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Leave time for the remaining addresses if one silently drops TCP.
		timeout := time.Until(deadline) / time.Duration(len(allowed)-i)
		attempt, stop := context.WithTimeout(ctx, timeout)
		conn, err := d.dial(attempt, network, netip.AddrPortFrom(ip, uint16(number)).String())
		stop()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
