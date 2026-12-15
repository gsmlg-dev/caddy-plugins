// Package server implements the transport-independent VPN gateway and its QUIC
// and HTTP endpoints. Constructing an Engine never opens a network interface.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

// Identity is an explicit capability grant. There is no anonymous/default
// identity, implicit private-network access, or implicit unrestricted egress.
type Identity struct {
	MDNS         *mdns.Config  `json:"mdns,omitempty"`
	DHCP         *dhcp.Config  `json:"dhcp,omitempty"`
	OnConnect    string        `json:"on_connect,omitempty"`
	OnDisconnect string        `json:"on_disconnect,omitempty"`
	Token        string        `json:"token"`
	Modes        []string      `json:"modes"`
	AllowedCIDRs []string      `json:"allowed_cidrs"`
	AllowedPorts []uint16      `json:"allowed_ports,omitzero"`
	Addresses    []string      `json:"addresses,omitempty"`
	Routes       []string      `json:"routes,omitempty"`
	DNS          []string      `json:"dns,omitempty"`
	Device       device.Config `json:"device,omitempty"`
	MaxFlows     int           `json:"max_flows,omitempty"`
}

type Config struct {
	ServerNames     []string            `json:"server_names"`
	Listen          string              `json:"listen,omitempty"`
	CertificateFile string              `json:"certificate_file,omitempty"`
	KeyFile         string              `json:"key_file,omitempty"`
	MTU             int                 `json:"mtu,omitempty"`
	MaxConnections  int                 `json:"max_connections,omitempty"`
	IdleTimeout     time.Duration       `json:"idle_timeout,omitempty"`
	Identities      map[string]Identity `json:"identities"`
}

type identity struct {
	name     string
	config   Identity
	token    [32]byte
	modes    map[string]bool
	networks []netip.Prefix
	sources  []netip.Addr
	ports    map[uint16]bool
}

type configuration struct {
	config     Config
	identities []*identity
	names      map[string]bool
}

func (c Config) Validate() error { _, err := compile(c); return err }

func compile(c Config) (*configuration, error) {
	if c.MTU == 0 {
		c.MTU = 1280
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return nil, errors.New("VPN MTU must be 576..65535")
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 256
	}
	if c.MaxConnections < 1 || c.MaxConnections > 65536 {
		return nil, errors.New("invalid max_connections")
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 2 * time.Minute
	}
	if c.IdleTimeout < time.Second {
		return nil, errors.New("idle_timeout must be at least one second")
	}
	if (c.CertificateFile == "") != (c.KeyFile == "") {
		return nil, errors.New("certificate_file and key_file must be set together")
	}
	if len(c.ServerNames) == 0 {
		return nil, errors.New("server_names is required")
	}
	r := &configuration{config: c, names: make(map[string]bool)}
	for _, name := range c.ServerNames {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name == "" || strings.ContainsAny(name, "/* :\r\n\t") {
			return nil, fmt.Errorf("invalid server name %q", name)
		}
		r.names[name] = true
	}
	if len(c.Identities) == 0 {
		return nil, errors.New("at least one authenticated identity is required")
	}
	seen := make(map[[32]byte]bool)
	assigned := make(map[netip.Addr]string)
	for name, p := range c.Identities {
		if name == "" || len(p.Token) < 16 || len(p.Token) > 8192 {
			return nil, fmt.Errorf("identity %q needs a token of at least 16 bytes", name)
		}
		i := &identity{name: name, config: p, token: sha256.Sum256([]byte(p.Token)), modes: make(map[string]bool), ports: make(map[uint16]bool)}
		if seen[i.token] {
			return nil, errors.New("identity tokens must be unique")
		}
		seen[i.token] = true
		for _, mode := range p.Modes {
			if mode != "ip" && mode != "tcp" && mode != "udp" {
				return nil, fmt.Errorf("identity %q has invalid mode", name)
			}
			i.modes[mode] = true
		}
		if len(i.modes) == 0 || len(p.AllowedCIDRs) == 0 {
			return nil, fmt.Errorf("identity %q needs explicit modes and allowed_cidrs", name)
		}
		for _, raw := range p.AllowedCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix.Addr().Zone() != "" {
				return nil, fmt.Errorf("invalid allowed_cidrs: %q", raw)
			}
			i.networks = append(i.networks, prefix.Masked())
		}
		if p.AllowedPorts != nil && len(p.AllowedPorts) == 0 {
			return nil, errors.New("allowed_ports must include at least one port when specified")
		}
		for _, port := range p.AllowedPorts {
			if port == 0 {
				return nil, errors.New("allowed_ports may not contain zero")
			}
			i.ports[port] = true
		}
		for _, raw := range p.Addresses {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
				return nil, errors.New("client addresses must be individual /32 or /128 addresses")
			}
			if prefix.Addr().Is6() && c.MTU < 1280 {
				return nil, errors.New("IPv6 needs MTU >= 1280")
			}
			i.sources = append(i.sources, prefix.Addr())
			if previous, exists := assigned[prefix.Addr()]; exists {
				return nil, fmt.Errorf("client address %s is assigned more than once (%s and %s)", prefix.Addr(), previous, name)
			}
			assigned[prefix.Addr()] = name
		}
		if !i.modes["ip"] && (p.OnConnect != "" || p.OnDisconnect != "") {
			return nil, fmt.Errorf("identity %q session hooks require ip mode", name)
		}
		if p.MDNS != nil {
			if !i.modes["ip"] || p.Device.Name == "" {
				return nil, fmt.Errorf("identity %q mdns requires ip mode and a named device", name)
			}
			if err := p.MDNS.Validate(p.Device.Name); err != nil {
				return nil, fmt.Errorf("identity %q: %w", name, err)
			}
		}
		if err := hooks.Validate(p.OnConnect, p.OnDisconnect); err != nil {
			return nil, fmt.Errorf("identity %q: %w", name, err)
		}
		if i.modes["ip"] && len(i.sources) == 0 && p.DHCP == nil {
			return nil, fmt.Errorf("IP identity %q requires assigned addresses", name)
		}
		for _, raw := range p.Routes {
			if _, err := netip.ParsePrefix(raw); err != nil {
				return nil, fmt.Errorf("invalid client route %q", raw)
			}
		}
		for _, raw := range p.DNS {
			if _, err := netip.ParseAddr(raw); err != nil {
				return nil, fmt.Errorf("invalid client DNS address %q", raw)
			}
		}
		if err := p.Device.Validate(); err != nil {
			return nil, fmt.Errorf("identity %q device: %w", name, err)
		}
		if p.MaxFlows == 0 {
			i.config.MaxFlows = 256
		}
		if i.config.MaxFlows < 1 || i.config.MaxFlows > 65536 {
			return nil, errors.New("invalid max_flows")
		}
		r.identities = append(r.identities, i)
	}
	if err := validateDHCP(r); err != nil {
		return nil, err
	}
	return r, nil
}

func (c *configuration) authenticate(token string) (*identity, error) {
	sum := sha256.Sum256([]byte(token))
	var found *identity
	for _, i := range c.identities {
		if subtle.ConstantTimeCompare(sum[:], i.token[:]) == 1 {
			found = i
		}
	}
	if found == nil || token == "" {
		return nil, errors.New("unauthorized")
	}
	return found, nil
}
func (i *identity) allowAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range i.networks {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
func (i *identity) allowPort(port uint16) bool { return len(i.ports) == 0 || i.ports[port] }

// Resolve is performed once, then only the checked numeric address is dialed,
// preventing DNS rebinding between policy evaluation and connection creation.
func (i *identity) resolve(ctx context.Context, resolver *net.Resolver, target string) (string, error) {
	host, port, err := protocol.ParseTarget(target)
	if err != nil {
		return "", err
	}
	if !i.allowPort(port) {
		return "", errors.New("destination port denied")
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return "", err
		}
	}
	for _, ip := range ips {
		if i.allowAddr(ip) {
			return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
		}
	}
	return "", errors.New("destination denied")
}

func (i *identity) checkPacket(p []byte, mtu int) error {
	if len(p) == 0 || len(p) > mtu {
		return errors.New("IP packet exceeds negotiated MTU")
	}
	parsed, err := protocol.ParseIPPacket(p)
	if err != nil {
		return err
	}
	if parsed.HasRoutingHeader {
		return errors.New("source-routed packets are not permitted")
	}
	allowedSource := false
	for _, s := range i.sources {
		if s == parsed.SrcIP {
			allowedSource = true
			break
		}
	}
	if !allowedSource {
		return errors.New("source address denied")
	}
	if !i.allowAddr(parsed.DstIP) {
		return errors.New("destination denied")
	}
	if len(i.ports) > 0 {
		if parsed.Fragmented || (parsed.Protocol != 6 && parsed.Protocol != 17) {
			return errors.New("IP protocol denied by port ACL")
		}
		if !i.allowPort(parsed.DstPort) {
			return errors.New("destination port denied")
		}
	}
	return nil
}
