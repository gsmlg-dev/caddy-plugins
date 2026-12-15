// Package dhcp obtains DHCPv4 leases on behalf of authenticated VPN identities.
// It sends relay requests directly to the configured server, never LAN broadcasts.
package dhcp

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

type Config struct {
	Server        string   `json:"server"`
	RelayAddress  string   `json:"relay_address"`
	Subnet        string   `json:"subnet"`
	AllowedRoutes []string `json:"allowed_routes,omitempty"`
	AllowedDNS    []string `json:"allowed_dns,omitempty"`
}

func (c Config) Validate() error {
	server, err := netip.ParseAddr(c.Server)
	if err != nil || !usableIPv4(server) {
		return errors.New("DHCP server must be a unicast IPv4 address")
	}
	relay, err := netip.ParseAddr(c.RelayAddress)
	if err != nil || !usableIPv4(relay) {
		return errors.New("DHCP relay_address must be a unicast IPv4 address")
	}
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !subnet.Addr().Is4() || subnet.Bits() < 1 || subnet.Bits() > 30 || subnet != subnet.Masked() {
		return errors.New("DHCP subnet must be a canonical IPv4 prefix of /1 through /30")
	}
	if !subnet.Contains(relay) || relay == subnet.Addr() || relay == broadcast(subnet) {
		return errors.New("DHCP relay_address must be a host in subnet")
	}
	if len(c.AllowedRoutes) > 256 || len(c.AllowedDNS) > 16 {
		return errors.New("DHCP option allowlists exceed limits")
	}
	for _, raw := range c.AllowedRoutes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() || !usableIPv4(p.Addr()) {
			return fmt.Errorf("invalid DHCP allowed_routes prefix %q", raw)
		}
	}
	for _, raw := range c.AllowedDNS {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !usableIPv4(ip) {
			return fmt.Errorf("invalid DHCP allowed_dns address %q", raw)
		}
	}
	return nil
}

func usableIPv4(a netip.Addr) bool {
	return a.Is4() && !a.IsUnspecified() && !a.IsMulticast() && a != netip.MustParseAddr("255.255.255.255")
}
func broadcast(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n |= uint32(1)<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}
func clientIdentity(serverName, identity string) ([]byte, [6]byte) {
	sum := sha256.Sum256([]byte("gsmlg-vpn-dhcpv4\x00" + serverName + "\x00" + identity))
	// RFC 2132 type zero identifies an opaque, non-hardware client ID.
	cid := append([]byte{0}, sum[:]...)
	var mac [6]byte
	copy(mac[:], sum[:6])
	mac[0] = mac[0]&0xfc | 2
	return cid, mac
}
func localAddresses() (map[netip.Addr]bool, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make(map[netip.Addr]bool)
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			if p, err := netip.ParsePrefix(addr.String()); err == nil {
				out[p.Addr().Unmap()] = true
			}
		}
	}
	return out, nil
}
