//go:build freebsd

package client

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
)

func TestFreeBSDPrepareRoutes(t *testing.T) {
	endpoints := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.42")}
	c := &Client{cfg: Config{TUN: &device.Config{Configure: true, Addresses: []string{"192.0.2.2/24"}}}}
	if err := c.prepareRoutes(endpoints); err != nil || c.undoRoutes != nil {
		t.Fatalf("split routing should leave host routes unchanged: %v", err)
	}
	c.cfg.DirectDevice = &device.Config{Configure: true, Routes: []string{"203.0.113.0/24"}}
	if err := c.prepareRoutes(endpoints); err == nil || !strings.Contains(err.Error(), "capture VPN endpoint") {
		t.Fatalf("direct device captured a backup endpoint: %v", err)
	}
	c.cfg.DirectDevice.Configure = false
	if err := c.prepareRoutes(endpoints); err != nil {
		t.Fatalf("operator-managed device: %v", err)
	}
	c.cfg.EgressInterface = "em0"
	if err := c.prepareRoutes(endpoints); err == nil {
		t.Fatal("silently ignored egress_interface")
	}
}

func TestFreeBSDRecoveredEndpointProtectsSplitTunnel(t *testing.T) {
	c := &Client{applied: device.Config{Configure: true, Routes: []string{"192.0.2.0/24"}}}
	if err := c.protectEndpoint(t.Context(), netip.MustParseAddr("192.0.2.9")); err == nil || len(c.splitPeers) != 0 {
		t.Fatal("recovered outer endpoint would recurse through current TUN")
	}
	if err := c.protectEndpoint(t.Context(), netip.MustParseAddr("203.0.113.3")); err != nil {
		t.Fatal(err)
	}
	if err := c.checkTUNRoutes(device.Config{Configure: true, Routes: []string{"203.0.113.0/24"}}); err == nil {
		t.Fatal("new TUN routes could capture recovered endpoint")
	}
}
