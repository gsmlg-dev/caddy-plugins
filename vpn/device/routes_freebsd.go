//go:build freebsd

package device

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// FreeBSD can replace a static route with a kernel-created connected or
// loopback route when adding an address. Check both before any ifconfig alias.
// Explicit routes are also add-only and must not join an existing multipath.
func checkFreeBSDRoutes(cfg Config) error {
	wanted := make(map[netip.Prefix]bool)
	for _, raw := range cfg.Addresses {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		wanted[p.Masked()] = true
		wanted[netip.PrefixFrom(p.Addr(), p.Addr().BitLen())] = true
	}
	for _, raw := range cfg.Routes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		wanted[p.Masked()] = true
	}
	for p := range wanted {
		// The client splits default routes into /1 pairs on Linux.
		if p.Bits() <= 1 {
			return errors.New("FreeBSD automatic TUN setup requires split routes, not a default route")
		}
	}
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return fmt.Errorf("read FreeBSD routing table: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return fmt.Errorf("parse FreeBSD routing table: %w", err)
	}
	for _, msg := range msgs {
		r, ok := msg.(*route.RouteMessage)
		if !ok {
			continue
		}
		dst := routeIP(r.Addrs[unix.RTAX_DST])
		if !dst.IsValid() {
			continue
		}
		bits := dst.BitLen()
		if mask := routeIP(r.Addrs[unix.RTAX_NETMASK]); mask.IsValid() {
			bits, _ = net.IPMask(mask.AsSlice()).Size()
		}
		if prefix := netip.PrefixFrom(dst, bits).Masked(); wanted[prefix] {
			return fmt.Errorf("FreeBSD TUN prefix %s conflicts with an existing route", prefix)
		}
	}
	return nil
}

func routeIP(addr route.Addr) netip.Addr {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	default:
		return netip.Addr{}
	}
}
