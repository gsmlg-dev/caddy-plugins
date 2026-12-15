// Package mdns reflects explicitly negotiated DNS-SD discovery over an
// authenticated IP association. It never changes packet ACLs or host routes.
package mdns

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const CapabilityPrefix = "mdns-v1/"
const MaxDNSSize = 9000

type Config struct {
	Interfaces []string `json:"interfaces"`
	IPv4       bool     `json:"ipv4,omitempty"`
	IPv6       bool     `json:"ipv6,omitempty"`
	Services   []string `json:"services,omitzero"`
}

func (c Config) Validate(tunName string) error {
	if len(c.Interfaces) != 2 || c.Interfaces[0] == c.Interfaces[1] {
		return errors.New("mDNS needs distinct VPN and LAN interfaces")
	}
	for _, name := range c.Interfaces {
		if name == "" || len(name) > 15 || strings.ContainsAny(name, "/ :\t\r\n\x00") {
			return errors.New("invalid mDNS interface name")
		}
	}
	if tunName != "" && c.Interfaces[0] != tunName {
		return errors.New("first mDNS interface must match the local VPN interface")
	}
	if !c.IPv4 && !c.IPv6 {
		return errors.New("mDNS needs ipv4 or ipv6")
	}
	if c.Services != nil && len(c.Services) == 0 {
		return errors.New("mDNS services must be omitted or nonempty")
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if !validService(s) || seen[s] {
			return fmt.Errorf("invalid or duplicate mDNS service %q", s)
		}
		seen[s] = true
	}
	if len(c.Offer()) > 1024 {
		return errors.New("mDNS capability exceeds 1024 bytes")
	}
	return nil
}
func validService(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 2 || len(parts[0]) < 2 || len(parts[0]) > 63 || parts[0][0] != '_' || (parts[1] != "_tcp" && parts[1] != "_udp") {
		return false
	}
	for _, ch := range parts[0][1:] {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
			return false
		}
	}
	return true
}
func (c Config) Offer() string {
	family := ""
	if c.IPv4 {
		family += "4"
	}
	if c.IPv6 {
		family += "6"
	}
	services := "*"
	if c.Services != nil {
		ss := slices.Clone(c.Services)
		slices.Sort(ss)
		services = strings.Join(ss, ",")
	}
	return CapabilityPrefix + family + "/" + services
}
func parseOffer(s string) (*Config, error) {
	if len(s) > 1024 || !strings.HasPrefix(s, CapabilityPrefix) {
		return nil, errors.New("invalid mDNS capability")
	}
	parts := strings.Split(strings.TrimPrefix(s, CapabilityPrefix), "/")
	if len(parts) != 2 {
		return nil, errors.New("invalid mDNS capability")
	}
	c := &Config{Interfaces: []string{"vpn", "lan"}}
	switch parts[0] {
	case "4":
		c.IPv4 = true
	case "6":
		c.IPv6 = true
	case "46":
		c.IPv4 = true
		c.IPv6 = true
	default:
		return nil, errors.New("invalid mDNS families")
	}
	if parts[1] != "*" {
		c.Services = strings.Split(parts[1], ",")
	}
	if err := c.Validate(""); err != nil {
		return nil, err
	}
	return c, nil
}
func offered(caps []string) (string, error) {
	var raw string
	for _, c := range caps {
		if strings.HasPrefix(c, CapabilityPrefix) {
			if raw != "" {
				return "", errors.New("multiple mDNS capabilities")
			}
			raw = c
		}
	}
	return raw, nil
}

// Negotiate returns the intersection, or an empty string for a disabled peer.
func Negotiate(local *Config, caps []string) (string, error) {
	if local == nil {
		return "", nil
	}
	raw, err := offered(caps)
	if err != nil || raw == "" {
		return "", err
	}
	peer, err := parseOffer(raw)
	if err != nil {
		return "", err
	}
	c := *local
	c.IPv4 = c.IPv4 && peer.IPv4
	c.IPv6 = c.IPv6 && peer.IPv6
	if !c.IPv4 && !c.IPv6 {
		return "", nil
	}
	if c.Services == nil {
		c.Services = peer.Services
	} else if peer.Services != nil {
		c.Services = []string{}
		for _, s := range local.Services {
			if slices.Contains(peer.Services, s) {
				c.Services = append(c.Services, s)
			}
		}
		if len(c.Services) == 0 {
			return "", nil
		}
	}
	return c.Offer(), nil
}

// Selected rejects a server selection expanding the client's offered policy.
func Selected(local *Config, caps []string) (string, error) {
	raw, err := offered(caps)
	if err != nil || raw == "" {
		return "", err
	}
	if local == nil {
		return "", errors.New("unsolicited mDNS selection")
	}
	peer, err := parseOffer(raw)
	if err != nil {
		return "", err
	}
	negotiated, err := Negotiate(local, []string{raw})
	if err != nil {
		return "", err
	}
	if negotiated == "" || negotiated != peer.Offer() {
		return "", errors.New("mDNS selection exceeds local offer")
	}
	return negotiated, nil
}
