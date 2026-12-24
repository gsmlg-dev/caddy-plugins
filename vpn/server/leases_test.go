package server

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func leaseConfig() Config {
	cfg := testConfig()
	p := cfg.Identities["alice"]
	p.Addresses = []string{"fd77::2/128"}
	p.Device = device.Config{Name: "vpn0", Addresses: []string{"10.77.0.1/24"}, Configure: true}
	p.DHCP = &dhcp.Config{Server: "192.168.1.1", RelayAddress: "10.77.0.1", Subnet: "10.77.0.0/24"}
	cfg.Identities["alice"] = p
	return cfg
}

func TestLeaseTopologyValidation(t *testing.T) {
	cfg := leaseConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p := cfg.Identities["alice"]
	for _, modify := range []func(*Identity){
		func(p *Identity) { p.Modes = []string{"tcp"} },
		func(p *Identity) { p.Addresses = []string{"10.77.0.17/32"} },
		func(p *Identity) { p.Device.Addresses = []string{"10.77.0.2/24"} },
	} {
		bad := p
		modify(&bad)
		cfg.Identities["alice"] = bad
		if cfg.Validate() == nil {
			t.Fatal("invalid DHCP identity accepted")
		}
	}
	cfg = leaseConfig()
	p.Token = strings.Repeat("b", 32)
	p.Addresses = nil
	p.Device.Name = "vpn1"
	cfg.Identities["bob"] = p
	if cfg.Validate() == nil {
		t.Fatal("duplicate gateways and connected subnets accepted")
	}
}

func TestLearnedLeaseRoutesRequireClientSupport(t *testing.T) {
	b := binding{ip: netip.MustParseAddr("10.77.0.17"), routes: []string{"192.168.3.0/24"}}
	var legacy, current protocol.Reply
	b.assign(&identity{}, &legacy, nil)
	b.assign(&identity{}, &current, []string{"dhcp-options-v1"})
	if len(legacy.Routes) != 0 || slices.Contains(legacy.Capabilities, "dhcp-routes") {
		t.Fatal("legacy client received learned routes", legacy)
	}
	if !slices.Equal(current.Routes, b.routes) || !slices.Contains(current.Capabilities, "dhcp-routes") {
		t.Fatal("missing negotiated routes", current)
	}
}

func TestLeaseTakeoverExpiryAndSourceOwnership(t *testing.T) {
	cfg := leaseConfig()
	e, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(4)
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	var acquired, released atomic.Int32
	var invalidate func()
	e.requestLease = func(ctx context.Context, cfg dhcp.Config, server, id string) (*binding, error) {
		n := acquired.Add(1)
		done := make(chan struct{})
		stop := sync.OnceFunc(func() { close(done) })
		invalidate = stop
		return &binding{ip: netip.AddrFrom4([4]byte{10, 77, 0, byte(16 + n)}), routes: []string{"192.168.3.0/24"}, dns: []string{"192.168.3.53"}, done: done, valid: func() bool {
			select {
			case <-done:
				return false
			default:
				return true
			}
		}, closeLease: func() error { released.Add(1); stop(); return nil }}, nil
	}
	e.addReturnRoute = func(context.Context, string, netip.Addr, bool) (func() error, error) {
		return func() error { return nil }, nil
	}
	if err = e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	bad := protocol.Open{Version: 1, Mode: "ip", Token: "incorrect"}
	if _, err = e.authorize(bad, nil); err == nil || acquired.Load() != 0 {
		t.Fatal("lease requested before authentication")
	}
	legacy := openManagedAssociation(t, e)
	if !slices.Equal(legacy.reply.Addresses, []string{"10.77.0.17/32", "fd77::2/128"}) || !slices.Equal(legacy.reply.Routes, []string{"10.0.0.0/8"}) || len(legacy.reply.DNS) != 0 {
		t.Fatal("legacy configuration", legacy.reply)
	}
	first := openManagedAssociation(t, e, "dhcp-options-v1")
	if !slices.Equal(first.reply.Addresses, []string{"10.77.0.17/32", "fd77::2/128"}) || !slices.Equal(first.reply.Routes, []string{"10.0.0.0/8"}) || !slices.Equal(first.reply.DNS, []string{"192.168.3.53"}) || !slices.Contains(first.reply.Capabilities, "dhcp-dns") {
		t.Fatal(first.reply)
	}
	next := openManagedAssociation(t, e)
	first.Close()
	if !first.closed.Load() || acquired.Load() != 1 || released.Load() != 0 {
		t.Fatal("takeover released live binding")
	}
	ctx := t.Context()
	if err = next.Write(ctx, ipv4Packet([4]byte{10, 77, 0, 16}, [4]byte{10, 1, 1, 1}, 53)); err == nil {
		t.Fatal("entire DHCP scope authorized")
	}
	if err = next.Write(ctx, ipv4Packet([4]byte{10, 77, 0, 17}, [4]byte{10, 1, 1, 1}, 53)); err != nil {
		t.Fatal(err)
	}
	invalidate()
	deadline := time.Now().Add(time.Second)
	for !next.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !next.closed.Load() {
		t.Fatal("lease expiry did not close association")
	}
	fresh := openManagedAssociation(t, e)
	if fresh.reply.Addresses[0] != "10.77.0.18/32" {
		t.Fatal("stale lease", fresh.reply)
	}
	if err = e.StopDevices(); err != nil || released.Load() != 2 {
		t.Fatal("device stop retained a dynamic binding", err)
	}
	if err = e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	restarted := openManagedAssociation(t, e)
	if restarted.reply.Addresses[0] != "10.77.0.19/32" {
		t.Fatal("reused binding without its return route")
	}
	if err = e.Close(); err != nil || released.Load() != 3 {
		t.Fatal("lease cleanup", released.Load(), err)
	}
}

func TestReleaseCannotDeleteReplacementRoute(t *testing.T) {
	e := managedTestEngine(t)
	entered, finish := make(chan struct{}), make(chan struct{})
	b := &binding{closeLease: func() error { close(entered); <-finish; return nil }}
	lock := new(sync.Mutex)
	e.ipLocks["alice"] = lock
	e.leases["alice"] = b
	done := make(chan struct{})
	go func() { e.stopLeases(); close(done) }()
	<-entered
	if lock.TryLock() {
		lock.Unlock()
		t.Error("replacement can race an unfinished DHCPRELEASE")
	}
	close(finish)
	<-done
}

func TestConcurrentDuplicateLeaseDenied(t *testing.T) {
	e := managedTestEngine(t)
	cfg := leaseConfig()
	bob := cfg.Identities["alice"]
	bob.Addresses = nil
	bob.Token = strings.Repeat("b", 32)
	bob.Device = device.Config{Name: "vpn1", Addresses: []string{"10.77.0.2/32"}, Configure: true}
	d := *bob.DHCP
	d.RelayAddress = "10.77.0.2"
	bob.DHCP = &d
	cfg.Identities["bob"] = bob
	alice := cfg.Identities["alice"]
	alice.Device.Addresses = []string{"10.77.0.1/32"}
	cfg.Identities["alice"] = alice
	cc, err := compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var start sync.WaitGroup
	start.Add(2)
	var closed atomic.Int32
	e.requestLease = func(context.Context, dhcp.Config, string, string) (*binding, error) {
		start.Done()
		start.Wait()
		return &binding{ip: netip.MustParseAddr("10.77.0.17"), valid: func() bool { return true }, closeLease: func() error { closed.Add(1); return nil }}, nil
	}
	e.addReturnRoute = func(context.Context, string, netip.Addr, bool) (func() error, error) {
		return func() error { return nil }, nil
	}
	results := make(chan error, 2)
	for _, i := range cc.identities {
		e.ipLocks[i.name] = new(sync.Mutex)
		go func() { _, err := e.leaseFor(t.Context(), i, cc); results <- err }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) || closed.Load() != 1 {
		t.Fatal("duplicate grant accepted or both rejected", first, second)
	}
}

func TestLeaseDuringPolicyReloadCannotClaimNewStaticAddress(t *testing.T) {
	cfg := leaseConfig()
	addStatic := func(c Config, addr string) {
		c.Identities["bob"] = Identity{Token: strings.Repeat("b", 32), Modes: []string{"ip"}, AllowedCIDRs: []string{"10.0.0.0/8"}, Addresses: []string{addr}, Device: device.Config{Name: "vpn1"}}
	}
	addStatic(cfg, "10.77.0.19/32")
	e, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(1)
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	if err = e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	var released atomic.Bool
	e.requestLease = func(context.Context, dhcp.Config, string, string) (*binding, error) {
		close(started)
		<-resume
		return &binding{ip: netip.MustParseAddr("10.77.0.17"), valid: func() bool { return true }, closeLease: func() error { released.Store(true); return nil }}, nil
	}
	e.addReturnRoute = func(context.Context, string, netip.Addr, bool) (func() error, error) {
		return func() error { return nil }, nil
	}
	open := protocol.Open{Version: 1, Mode: "ip", Token: cfg.Identities["alice"].Token}
	who, err := e.authorize(open, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := e.openAssociation(t.Context(), who, open, 1280); result <- err }()
	<-started
	next := leaseConfig()
	addStatic(next, "10.77.0.17/32")
	if err = e.Configure(next, &tls.Config{}); err != nil {
		t.Fatal(err)
	}
	close(resume)
	if err = <-result; err == nil || !released.Load() {
		t.Fatal("published or retained a stale DHCP lease", err)
	}
}

func TestCachedLeaseCannotOverrideNewStaticReservation(t *testing.T) {
	cfg := leaseConfig()
	cfg.Identities["bob"] = Identity{Token: strings.Repeat("b", 32), Modes: []string{"ip"}, AllowedCIDRs: []string{"10.0.0.0/8"}, Addresses: []string{"10.77.0.17/32"}, Device: device.Config{Name: "vpn1"}}
	cc, err := compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := cc.authenticate(cfg.Identities["alice"].Token)
	if err != nil {
		t.Fatal(err)
	}
	e := managedTestEngine(t)
	e.ipLocks["alice"] = new(sync.Mutex)
	released := false
	e.leases["alice"] = &binding{ip: netip.MustParseAddr("10.77.0.17"), config: *alice.config.DHCP, valid: func() bool { return true }, closeLease: func() error { released = true; return nil }}
	if _, err = e.leaseFor(t.Context(), alice, cc); err == nil || !released {
		t.Fatalf("retained cached binding after static reservation: %v, released=%v", err, released)
	}
}
