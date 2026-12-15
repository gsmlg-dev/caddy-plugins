package dhcp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

func testConfig() Config {
	return Config{Server: "127.0.0.1", RelayAddress: "127.0.0.2", Subnet: "127.0.0.0/24", AllowedRoutes: []string{"192.168.50.0/24"}, AllowedDNS: []string{"192.168.50.53"}}
}
func TestConfigRejectsUnsafeCombinations(t *testing.T) {
	for _, change := range []func(*Config){func(c *Config) { c.Server = "example.com" }, func(c *Config) { c.RelayAddress = "0.0.0.0" }, func(c *Config) { c.Subnet = "127.0.0.0/31" }, func(c *Config) { c.Subnet = "10.0.0.0/24" }, func(c *Config) { c.AllowedRoutes = []string{"0.0.0.0/0"} }, func(c *Config) { c.AllowedDNS = []string{"224.0.0.251"} }} {
		c := testConfig()
		change(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted unsafe config %#v", c)
		}
	}
	if err := testConfig().Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestStableIdentityIndependentOfCredential(t *testing.T) {
	a, mac := clientIdentity("gateway.example", "laptop")
	b, mac2 := clientIdentity("gateway.example", "laptop")
	if !reflect.DeepEqual(a, b) || mac != mac2 || len(a) != 33 || a[0] != 0 || mac[0]&3 != 2 {
		t.Fatal("unstable or invalid identity")
	}
	c, _ := clientIdentity("other.example", "laptop")
	d, _ := clientIdentity("gateway.example", "desktop")
	if reflect.DeepEqual(a, c) || reflect.DeepEqual(a, d) {
		t.Fatal("server and identity must distinguish DHCP clients")
	}
}
func replyFor(req []byte, typ byte, ip netip.Addr, seconds uint32) []byte {
	p := append([]byte(nil), req[:240]...)
	p[0] = 2
	copy(p[16:20], ip.AsSlice())
	p = append(p, 53, 1, typ, 54, 4, 127, 0, 0, 1, 51, 4)
	p = binary.BigEndian.AppendUint32(p, seconds)
	return append(p, 255)
}
func TestReplyValidationAndOptionFiltering(t *testing.T) {
	cfg := testConfig()
	cid, mac := clientIdentity("gateway", "laptop")
	request := makePacket(1, 42, cfg, cid, mac, netip.Addr{}, netip.Addr{})
	good := replyFor(request, 5, netip.MustParseAddr("127.0.0.17"), 120)
	good = good[:len(good)-1]
	good = append(good, 6, 8, 192, 168, 50, 53, 8, 8, 8, 8, 121, 21, 24, 192, 168, 50, 127, 0, 0, 1, 0, 127, 0, 0, 1, 24, 10, 0, 0, 127, 0, 0, 1, 255)
	state, err := parseReply(good, 42, cfg, cid, mac, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state.routes, []string{"192.168.50.0/24"}) || !reflect.DeepEqual(state.dns, []string{"192.168.50.53"}) {
		t.Fatalf("options leaked %#v", state)
	}
	cases := map[string]func([]byte) []byte{"wrong xid": func(p []byte) []byte { p[7]++; return p }, "wrong mac": func(p []byte) []byte { p[28]++; return p }, "wrong relay": func(p []byte) []byte { p[24]++; return p }, "wrong server": func(p []byte) []byte { p[248]++; return p }, "broadcast": func(p []byte) []byte { p[19] = 255; return p }, "gateway": func(p []byte) []byte { p[19] = 2; return p }, "network": func(p []byte) []byte { p[19] = 0; return p }, "zero lease": func(p []byte) []byte {
		for i := 251; i < 255; i++ {
			p[i] = 0
		}
		return p
	}, "truncated": func(p []byte) []byte { return p[:len(p)-2] }, "wrong client id": func(p []byte) []byte { return append(p[:len(p)-1], 61, 2, 1, 2, 255) }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseReply(mutate(append([]byte(nil), good...)), 42, cfg, cid, mac, 5); err == nil {
				t.Fatal("accepted invalid reply")
			}
		})
	}
	echoed := append(append([]byte(nil), good[:len(good)-1]...), 61, byte(len(cid)))
	echoed = append(echoed, cid...)
	echoed = append(echoed, 255)
	if _, err := parseReply(echoed, 42, cfg, cid, mac, 5); err != nil {
		t.Fatalf("valid Client Identifier echo: %v", err)
	}
}
func TestAcquisitionAndIdempotentRelease(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kinds := make(chan byte, 64)
	requests := make(chan []byte, 64)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			opts, _ := parseOptions(p[240:])
			typ := opts[53][0]
			kinds <- typ
			requests <- p
			if typ == 7 {
				continue
			}
			out := replyFor(p, 2, netip.MustParseAddr("127.0.0.17"), 120)
			if typ == 3 {
				out = replyFor(p, 5, netip.MustParseAddr("127.0.0.17"), 120)
			}
			_, _ = server.WriteToUDP(out, peer)
		}
	}()
	ports := testPorts{server: server.LocalAddr().(*net.UDPAddr).Port, relay: 0}
	lease, err := acquire(ctx, testConfig(), "gateway", "one", ports)
	if err != nil {
		t.Fatal(err)
	}
	if !lease.Valid() || lease.Address.String() != "127.0.0.17" {
		t.Fatal("lease not active")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if lease.Valid() {
		t.Fatal("closed lease still valid")
	}
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("Close did not invalidate lease")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []byte{1, 3, 7} {
		select {
		case got := <-kinds:
			if got != want {
				t.Fatalf("got message %d want %d", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("missing DHCP exchange")
		}
	}
	_ = requests
}

func TestDelayedACKCannotActivateExpiredLease(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		buf := make([]byte, 4096)
		for {
			n, peer, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			request := append([]byte(nil), buf[:n]...)
			opts, _ := parseOptions(request[240:])
			typ := opts[53][0]
			if typ == 7 {
				return
			}
			replyType := byte(2)
			if typ == 3 {
				time.Sleep(1100 * time.Millisecond)
				replyType = 5
			}
			_, _ = server.WriteToUDP(replyFor(request, replyType, netip.MustParseAddr("127.0.0.17"), 1), peer)
			if typ == 3 {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = server.Close(); <-finished })
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	lease, err := acquire(ctx, testConfig(), "gateway", "delayed", testPorts{server: server.LocalAddr().(*net.UDPAddr).Port})
	if lease != nil {
		_ = lease.Close()
		t.Fatal("delayed ACK activated expired grant")
	}
	if !errors.Is(err, ErrExpired) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unexpected delayed ACK result: %v", err)
	}
}
func TestNAKAndCancellationDoNotCreateLease(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, e := server.ReadFromUDP(buf)
			if e != nil {
				return
			}
			p := replyFor(buf[:n], 6, netip.IPv4Unspecified(), 120)
			_, _ = server.WriteToUDP(p, peer)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if l, err := acquire(ctx, testConfig(), "gateway", "nak", testPorts{server: server.LocalAddr().(*net.UDPAddr).Port}); l != nil || !errors.Is(err, ErrNAK) {
		t.Fatalf("NAK result %v %v", l, err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if l, err := acquire(canceled, testConfig(), "gateway", "canceled", testPorts{server: server.LocalAddr().(*net.UDPAddr).Port}); l != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled result %v %v", l, err)
	}
}

func TestSharedRelayDemultiplexesIdentitiesAndRejectsWrongSource(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	impostor, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer impostor.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		identities := map[string]byte{}
		for {
			n, peer, e := server.ReadFromUDP(buf)
			if e != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			options, _ := parseOptions(p[240:])
			kind := options[53][0]
			if kind == 7 {
				continue
			}
			key := string(options[61])
			host, ok := identities[key]
			if !ok {
				host = byte(17 + len(identities))
				identities[key] = host
			}
			typ := byte(2)
			if kind == 3 {
				typ = 5
			}
			reply := replyFor(p, typ, netip.AddrFrom4([4]byte{127, 0, 0, host}), 120)
			forged := replyFor(p, typ, netip.MustParseAddr("127.0.0.99"), 120)
			_, _ = impostor.WriteToUDP(forged, peer)
			wrongTransaction := append([]byte(nil), forged...)
			wrongTransaction[4]++
			_, _ = server.WriteToUDP(wrongTransaction, peer)
			_, _ = server.WriteToUDP(reply, peer)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	leases := make(chan *Lease, 2)
	errs := make(chan error, 2)
	for _, name := range []string{"one", "two"} {
		go func(name string) {
			l, e := acquire(ctx, testConfig(), "gateway", name, testPorts{server: server.LocalAddr().(*net.UDPAddr).Port})
			leases <- l
			errs <- e
		}(name)
	}
	got := map[netip.Addr]bool{}
	for range 2 {
		l := <-leases
		if e := <-errs; e != nil {
			t.Fatal(e)
		}
		if l == nil {
			t.Fatal("missing lease")
		}
		if l.Address.String() == "127.0.0.99" || got[l.Address] {
			t.Fatalf("wrong association %s", l.Address)
		}
		got[l.Address] = true
		defer l.Close()
	}
	// Both successful leases own references to one actual relay socket.
	relays.Lock()
	if len(relays.m) != 1 {
		t.Errorf("relay sockets=%d want 1", len(relays.m))
	}
	relays.Unlock()
	_ = server.Close()
	wg.Wait()
}

func TestAcquireContextDoesNotOwnSuccessfulLease(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, e := server.ReadFromUDP(buf)
			if e != nil {
				return
			}
			options, _ := parseOptions(buf[240:n])
			typ := options[53][0]
			if typ == 7 {
				continue
			}
			want := byte(2)
			if typ == 3 {
				want = 5
			}
			_, _ = server.WriteToUDP(replyFor(buf[:n], want, netip.MustParseAddr("127.0.0.17"), 120), peer)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease, err := acquire(ctx, testConfig(), "gateway", "survivor", testPorts{server: server.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if !lease.Valid() {
		t.Fatal("original connection canceled the reused lease")
	}
	select {
	case <-lease.Done():
		t.Fatal("original connection invalidated lease")
	default:
	}
	var closes sync.WaitGroup
	for range 8 {
		closes.Add(1)
		go func() {
			defer closes.Done()
			if err := lease.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	closes.Wait()
	relays.Lock()
	remaining := len(relays.m)
	relays.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked %d relay sockets", remaining)
	}
}

func TestLongLeaseAndOnLinkClasslessRoute(t *testing.T) {
	cfg := testConfig()
	cid, mac := clientIdentity("gateway", "laptop")
	request := makePacket(1, 42, cfg, cid, mac, netip.Addr{}, netip.Addr{})
	p := replyFor(request, 5, netip.MustParseAddr("127.0.0.17"), 0xffffffff)
	p = append(p[:len(p)-1], 121, 8, 24, 192, 168, 50, 0, 0, 0, 0, 255)
	state, err := parseReply(p, 42, cfg, cid, mac, 5)
	if err != nil {
		t.Fatal(err)
	}
	if state.t2 <= state.t1 || state.t2 >= state.duration || len(state.routes) != 1 {
		t.Fatalf("invalid lease or on-link route %#v", state)
	}
}
