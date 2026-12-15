//go:build linux

package dhcp

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// TestExternalDNSMasqRelay is deliberately gated by run-live.sh. That script
// creates separate client and DHCP server network namespaces without host LANs.
func TestExternalDNSMasqRelay(t *testing.T) {
	if os.Getenv("VPN_DHCP_ISOLATED") != "1" {
		t.Skip("run ./vpn/dhcp/run-live.sh with dnsmasq installed")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"lo": true, "dhcpc": true, "relay": true}
	for _, iface := range interfaces {
		if !allowed[iface.Name] {
			t.Fatalf("unexpected interface %s in isolated DHCP test", iface.Name)
		}
	}
	cfg := Config{Server: "10.79.0.1", RelayAddress: "10.78.0.1", Subnet: "10.78.0.0/24", AllowedRoutes: []string{"192.168.50.0/24"}, AllowedDNS: []string{"192.168.50.53"}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type result struct {
		lease *Lease
		err   error
	}
	results := make(chan result, 2)
	for _, name := range []string{"laptop", "desktop"} {
		go func(name string) {
			lease, err := Acquire(ctx, cfg, "isolated.gateway", name)
			results <- result{lease, err}
		}(name)
	}
	var leases []*Lease
	defer func() {
		for _, lease := range leases {
			if err := lease.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		leases = append(leases, r.lease)
		if !r.lease.Valid() {
			t.Fatal("invalid acquired lease")
		}
		if len(r.lease.Routes) != 1 || r.lease.Routes[0] != "192.168.50.0/24" || len(r.lease.DNS) != 1 || r.lease.DNS[0] != "192.168.50.53" {
			t.Fatalf("incorrect allowed DHCP options: routes=%v dns=%v", r.lease.Routes, r.lease.DNS)
		}
		t.Logf("accepted lease %s", r.lease.Address)
	}
	if leases[0].Address == leases[1].Address {
		t.Fatal("external DHCP server assigned duplicate addresses")
	}
	initial := make([]time.Time, len(leases))
	for i, lease := range leases {
		lease.mu.Lock()
		initial[i] = lease.state.acquired
		lease.mu.Unlock()
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		renewed := true
		for i, lease := range leases {
			lease.mu.Lock()
			fresh := lease.state.acquired.After(initial[i])
			lease.mu.Unlock()
			renewed = renewed && fresh
			if !lease.Valid() {
				t.Fatalf("renewal failed: %v", lease.Err())
			}
		}
		if renewed {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("external DHCP leases did not renew", ctx.Err())
		}
	}
	t.Log("both DHCP leases renewed through relay UDP port 67")
}
