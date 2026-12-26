package integration_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
)

// Test a real QUIC primary with an in-memory TUN. No system routes are changed.
func TestAcceptanceTUNBackup(t *testing.T) {
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("test resolver offline")
	}}
	defer func() { net.DefaultResolver = old }()
	for _, mode := range []string{"primary_only", "with_backup", "preferred_unresolved"} {
		t.Run(mode, func(t *testing.T) {
			edge := endpoint(t)
			edge.Protocols = []string{"quic"}
			cfg := client.Config{
				Outbounds:       map[string]client.Remote{"edge": edge},
				Groups:          map[string]client.Group{"auto": {Type: "fallback", Members: []string{"edge"}}},
				DefaultOutbound: "auto",
				TUN:             &device.Config{MTU: 1280},
			}
			if mode != "primary_only" {
				backup := edge
				backup.Address = "backup.invalid:443"
				cfg.Outbounds["backup"] = backup
				members := []string{"edge", "backup"}
				if mode == "preferred_unresolved" {
					members = []string{"backup", "edge"}
				}
				cfg.Groups["auto"] = client.Group{Type: "fallback", Members: members}
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			c.BackendFactory = func(context.Context, device.Config) (device.PacketConn, error) {
				a, b := device.Pipe(8)
				t.Cleanup(func() { b.Close() })
				return a, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			defer c.Close()
			if err := c.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if got := c.Status().Transports["edge"]; got != "quic-datagram" {
				t.Fatalf("healthy VPN was not selected: %q", got)
			}
		})
	}
}
