package client

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func effectiveTUN(cfg device.Config, info protocol.Reply, outer string) (device.Config, error) {
	if cfg.MTU == 0 || cfg.MTU > info.MTU {
		cfg.MTU = info.MTU
	}
	if len(info.Addresses) == 0 {
		return cfg, errors.New("IP server assigned no addresses")
	}
	if len(cfg.Addresses) == 0 {
		cfg.Addresses = slices.Clone(info.Addresses)
	}
	if slices.Contains(info.Capabilities, "dhcpv4") {
		lease, err := netip.ParsePrefix(info.Addresses[0])
		if err != nil || !lease.Addr().Is4() || !lease.IsSingleIP() || !lease.Addr().IsGlobalUnicast() {
			return cfg, errors.New("invalid DHCPv4 address assignment")
		}
		assigned := false
		for _, raw := range cfg.Addresses {
			local, _ := netip.ParsePrefix(raw)
			if local.Addr().Unmap().Is4() {
				if local.Addr() != lease.Addr() {
					return cfg, fmt.Errorf("tun.addresses %q conflicts with DHCPv4 lease %v", raw, lease)
				}
				assigned = true
			}
		}
		if !assigned {
			cfg.Addresses = append([]string{lease.String()}, cfg.Addresses...)
		}
	}
	if len(cfg.Routes) == 0 {
		if slices.Contains(info.Capabilities, "dhcp-routes") {
			host, _, _ := net.SplitHostPort(outer)
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return cfg, errors.New("unknown outer address for DHCP routes")
			}
			for _, raw := range info.Routes {
				p, err := netip.ParsePrefix(raw)
				if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p.Contains(ip.Unmap()) {
					return cfg, fmt.Errorf("unsafe DHCPv4 route %q", raw)
				}
			}
		}
		cfg.Routes = info.Routes
	}
	if len(cfg.DNS) == 0 && !slices.Contains(info.Capabilities, "dhcp-dns") {
		cfg.DNS = slices.Clone(info.DNS)
	}
	cfg.Routes = splitDefaults(cfg.Routes)
	return cfg, cfg.Validate()
}

// Platforms without endpoint host routes must keep all pinned VPN peers
// outside the connected and explicit routes, including after a reconnect.
func (c *Client) checkTUNRoutes(cfg device.Config) error {
	return checkSplitRoutes(cfg, c.splitPeers)
}

func checkSplitRoutes(cfg device.Config, peers []netip.Addr) error {
	if !cfg.Configure || len(peers) == 0 {
		return nil
	}
	for _, prefixes := range [][]string{cfg.Addresses, cfg.Routes} {
		for _, raw := range prefixes {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return err
			}
			for _, endpoint := range peers {
				if p.Contains(endpoint.WithZone("")) {
					return fmt.Errorf("TUN prefix %s would capture VPN endpoint %s", raw, endpoint)
				}
			}
		}
	}
	return nil
}

func (c *Client) primaryTUN(name string, info protocol.Reply) (device.Config, error) {
	remote, err := c.pinnedRemote(name)
	if err != nil {
		return device.Config{}, err
	}
	cfg, err := effectiveTUN(*c.cfg.TUN, info, remote.Address)
	if err != nil {
		return cfg, err
	}
	return cfg, c.checkTUNRoutes(cfg)
}

func (c *Client) replacePrimary(name string, s *tunSession) error {
	if name != c.primary {
		return nil
	}
	next, err := c.primaryTUN(name, s.Info())
	if err != nil {
		return err
	}
	if reflect.DeepEqual(c.applied, next) {
		return nil
	}
	if err = device.Reconfigure(c.ctx, c.device, c.applied, next); err != nil {
		return fmt.Errorf("reconfigure TUN: %w", err)
	}
	c.applied = next
	return nil
}

// Restore the last committed snapshot if the new association cannot
// become ready after reconfiguration. Stop if the device is inconsistent.
func (c *Client) rollbackPrimary(previous device.Config, cause error) error {
	if !reflect.DeepEqual(previous, c.applied) {
		if err := device.Reconfigure(c.ctx, c.device, c.applied, previous); err != nil {
			cause = errors.Join(cause, fmt.Errorf("restore TUN: %w", err))
			c.fail(cause)
			return cause
		}
		c.applied = previous
	}
	return cause
}

// Only one maintenance loop runs per TUN. A lost DHCP lease may have been
// the only source of traffic. Embedders can also keep a static primary up
// while idle. Packet-driven setup uses the same per-outbound worker.
func (f *tunForwarder) maintainPrimary() {
	name := f.client.primary
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.primaryLost:
		}
		for delay := time.Second; ; delay = min(delay*2, 30*time.Second) {
			select {
			case <-f.ctx.Done():
				return
			case <-time.After(delay):
			}
			_, err := f.client.session(name)
			if f.ctx.Err() != nil {
				return
			}
			if err == nil {
				break
			}
			if errors.Is(err, ErrTerminalOpen) {
				slog.Error("VPN primary reconnect stopped after terminal tunnel error", "outbound", name)
				break
			}
			slog.Warn("VPN primary reconnect failed", "outbound", name, "error", err)
		}
	}
}
