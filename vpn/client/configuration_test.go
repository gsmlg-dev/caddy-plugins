package client

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestLeaseConfigurationPrecedenceAndConflicts(t *testing.T) {
	info := protocol.Reply{MTU: 1280, Addresses: []string{"10.77.0.17/32", "fd77::2/128"}, Routes: []string{"192.168.0.0/24"}, DNS: []string{"192.168.0.53"}, Capabilities: []string{"dhcpv4", "dhcp-routes", "dhcp-dns"}}
	cfg := device.Config{Configure: true, Addresses: []string{"fd77::2/64"}}
	got, err := effectiveTUN(cfg, info, "10.0.0.1:443")
	if err != nil || !slices.Equal(got.Addresses, []string{"10.77.0.17/32", "fd77::2/64"}) || len(got.DNS) != 0 || !slices.Equal(got.Routes, info.Routes) {
		t.Fatal(got, err)
	}
	if _, err = effectiveTUN(cfg, info, "192.168.0.1:443"); err == nil {
		t.Fatal("captured VPN transport")
	}
	cfg.Addresses = []string{"10.77.0.18/24"}
	if _, err = effectiveTUN(cfg, info, "10.0.0.1:443"); err == nil {
		t.Fatal("static address conflicts with lease")
	}
	cfg.Addresses = []string{"10.77.0.17/24"}
	cfg.Routes = []string{"192.168.2.0/24"}
	cfg.DNS = []string{"192.168.2.53"}
	got, err = effectiveTUN(cfg, info, "192.168.0.1:443")
	if err != nil || !slices.Equal(got.DNS, cfg.DNS) || !slices.Equal(got.Routes, cfg.Routes) || !slices.Equal(got.Addresses, cfg.Addresses) {
		t.Fatal(got, err)
	}
	info.Addresses[0] = "10.77.0.0/24"
	if _, err = effectiveTUN(cfg, info, "10.0.0.1:443"); err == nil {
		t.Fatal("accepted a DHCP subnet as a lease")
	}
}

type recordingTUN struct {
	device.PacketConn
	addresses []string
}

func (d *recordingTUN) Reconfigure(_ context.Context, _, next device.Config) error {
	d.addresses = slices.Clone(next.Addresses)
	return nil
}

func TestReconnectCommitsOnlyReadyConfiguration(t *testing.T) {
	dev := &recordingTUN{addresses: []string{"10.77.0.17/32"}}
	c := &Client{primary: "edge", ctx: t.Context(), device: dev, applied: device.Config{Configure: true, Addresses: dev.addresses}, cfg: Config{TUN: &device.Config{Configure: true}}}
	s := &tunSession{packetSession: &packetSession{ctx: t.Context(), selection: "mdns-v1/4/*", info: protocol.Reply{MTU: 1280, Addresses: []string{"10.77.0.18/32"}, Capabilities: []string{"dhcpv4"}}}}
	if err := c.readyTunnel("edge", s); err == nil || dev.addresses[0] != "10.77.0.17/32" || c.applied.Addresses[0] != dev.addresses[0] {
		t.Fatal("failed reflector startup changed live configuration", err, dev.addresses)
	}
	s.selection = ""
	if err := c.readyTunnel("edge", s); err != nil || dev.addresses[0] != "10.77.0.18/32" || c.applied.Addresses[0] != dev.addresses[0] {
		t.Fatal("ready session did not replace old address", err, dev.addresses)
	}
}

func TestPendingIPOpenTimeoutDoesNotPromoteDirect(t *testing.T) {
	c := &Client{health: map[string]health{}, cfg: Config{Groups: map[string]Group{"auto": {Type: "fallback", Members: []string{"edge", "direct"}}}}}
	for _, failure := range []error{context.DeadlineExceeded, &protocol.RemoteError{Code: "lease_unavailable"}} {
		c.recordTunnelDial("edge", failure)
		if name, err := c.choose("auto"); err != nil || name != "edge" {
			t.Fatalf("IP association error %v promoted %q: %v", failure, name, err)
		}
	}
	c.recordTunnelDial("edge", &BeforeOpenError{Err: context.DeadlineExceeded})
	if c.health["edge"].healthy || !c.health["edge"].checked {
		t.Fatal("pre-Open transport failure was ignored")
	}
}

func TestSplitTUNProtectsEveryEndpointAcrossReconnect(t *testing.T) {
	cfg := device.Config{Configure: true, MTU: 1280, Addresses: []string{"192.0.2.2/24"}}
	dev := &recordingTUN{addresses: cfg.Addresses}
	c := &Client{
		primary: "edge", ctx: t.Context(), device: dev, applied: cfg,
		splitPeers: []netip.Addr{netip.MustParseAddr("203.0.113.42"), netip.MustParseAddr("2001:db8::2")},
		cfg:        Config{TUN: &cfg, Outbounds: map[string]Remote{"edge": {Address: "203.0.113.42:443"}}},
	}
	info := protocol.Reply{Addresses: []string{"192.0.2.2/32"}, MTU: 1280, Routes: []string{"10.77.0.0/16"}}
	if _, err := c.primaryTUN("edge", info); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"203.0.113.0/24", "2001:db8::2/128", "0.0.0.0/0", "::/0"} {
		info.Routes = []string{route}
		s := &tunSession{packetSession: &packetSession{info: info}}
		if err := c.replacePrimary("edge", s); err == nil || !strings.Contains(err.Error(), "capture VPN endpoint") {
			t.Fatalf("route %s: %v", route, err)
		}
		if len(c.applied.Routes) != 0 {
			t.Fatalf("unsafe routes committed: %v", c.applied.Routes)
		}
	}
	if err := c.checkTUNRoutes(device.Config{Configure: true, Addresses: []string{"203.0.113.1/24"}}); err == nil {
		t.Fatal("accepted connected subnet containing an endpoint")
	}
}
