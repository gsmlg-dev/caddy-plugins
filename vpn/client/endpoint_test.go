package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"golang.org/x/net/dns/dnsmessage"
)

func TestProxyModeDoesNotResolveUnusedVPNNodes(t *testing.T) {
	offline, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer offline.Close()
	var failedHandshakes atomic.Int32
	go func() {
		for {
			conn, err := offline.Accept()
			if err != nil {
				return
			}
			failedHandshakes.Add(1)
			_ = conn.Close()
		}
	}()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "proxy is available")
	}))
	defer target.Close()
	c, err := New(Config{
		Outbounds: map[string]Remote{
			"unused":  {Address: "unused.invalid:443", ServerName: "vpn.test", Token: "test-token-long-enough", Protocols: []string{"h2"}, DialTimeoutMS: 100},
			"offline": {Address: offline.Addr().String(), ServerName: "vpn.test", Token: "test-token-long-enough", Protocols: []string{"h2"}, DialTimeoutMS: 100},
		},
		Groups:     map[string]Group{"available": {Type: "fallback", Members: []string{"offline", "direct"}}},
		HTTPListen: "127.0.0.1:0", DefaultOutbound: "available",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(t.Context()); err != nil {
		t.Fatalf("unused node prevented proxy startup: %v", err)
	}
	defer c.Close()
	proxyURL, _ := url.Parse("http://" + c.resources[0].(net.Listener).Addr().String())
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: time.Second}
	response, err := httpClient.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Groups select a member once for each new flow. A failed establishment
	// updates health for the next flow without replaying this HTTP request.
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("unavailable first member status = %d", response.StatusCode)
	}
	response, err = httpClient.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "proxy is available" {
		t.Fatalf("proxy listener unusable: %q, %v", body, err)
	}
	if failedHandshakes.Load() != 1 {
		t.Fatalf("fallback did not attempt the unavailable member once: %d", failedHandshakes.Load())
	}
}

func TestOperatorManagedTUNStillPinsVPNEndpoints(t *testing.T) {
	c, err := New(Config{
		Outbounds:       map[string]Remote{"edge": {Address: "unresolved.invalid:443", ServerName: "vpn.test", Token: "test-token-long-enough"}},
		DefaultOutbound: "edge", TUN: &device.Config{Configure: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	var backends atomic.Int32
	c.BackendFactory = func(context.Context, device.Config) (device.PacketConn, error) {
		backends.Add(1)
		return nil, errors.New("unexpected backend creation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = c.Start(ctx); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "resolve VPN endpoint edge") {
		t.Fatalf("operator TUN skipped endpoint resolution: %v", err)
	}
	if backends.Load() != 0 {
		t.Fatal("TUN backend was created before endpoint pinning")
	}
}

// An unavailable preferred endpoint must not leak its unresolved hostname to
// either proxy transport or let DIRECT overtake the usable VPN backup.
func TestTUNEndpointRecoversOnPhysicalDNS(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		var buf [4096]byte
		for {
			n, addr, err := upstream.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var reply dnsmessage.Message
			if reply.Unpack(buf[:n]) != nil || len(reply.Questions) != 1 {
				return
			}
			reply.Response = true
			reply.RecursionAvailable = true
			question := reply.Questions[0]
			if question.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 77}},
				}}
			}
			wire, err := reply.Pack()
			if err != nil {
				return
			}
			_, _ = upstream.WriteTo(wire, addr)
		}
	}()
	const hostname = "unavailable.test.:443"
	c := &Client{
		ctx: t.Context(),
		cfg: Config{
			TUN:         &device.Config{},
			DNSUpstream: upstream.LocalAddr().String(),
			Outbounds:   map[string]Remote{"preferred": {Address: hostname, ServerName: "vpn.test"}, "backup": {Address: "192.0.2.1:443"}},
			Groups: map[string]Group{
				"auto":     {Type: "fallback", Members: []string{"preferred", "direct", "backup"}},
				"blocked":  {Type: "fallback", Members: []string{"preferred", "direct"}},
				"selected": {Type: "select", Selected: "preferred"},
			},
		},
		pins: map[string]endpointPin{"preferred": {err: errors.New("unavailable")}, "backup": {address: "192.0.2.1:443"}},
	}
	if name, err := c.choose("auto"); err != nil || name != "backup" {
		t.Fatalf("expected VPN backup, got %q, %v", name, err)
	}
	for _, name := range []string{"blocked", "selected", "preferred"} {
		if got, err := c.choose(name); err == nil || got == "direct" {
			t.Fatalf("unexpected unpinned selection %q = %q,%v", name, got, err)
		}
	}
	if r, err := c.pinnedRemote("preferred"); err == nil || r.Address != "" {
		t.Fatalf("unavailable remote returned %q %v", r.Address, err)
	}
	c.tunForwarder = newTUNForwarder(c)
	defer c.stopTUN()
	done := make(chan struct{})
	c.tunForwarder.launch(func() {
		c.retryEndpoints([]string{"preferred"})
		close(done)
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("preferred endpoint did not recover")
	}
	if name, err := c.choose("auto"); err != nil || name != "preferred" {
		t.Fatalf("preferred VPN did not rejoin: %q %v", name, err)
	}
	r, err := c.pinnedRemote("preferred")
	if err != nil || r.Address != "192.0.2.77:443" || r.ServerName != "vpn.test" || c.cfg.Outbounds["preferred"].Address != hostname {
		t.Fatalf("incorrect pin %q, SNI %q, error %v", r.Address, r.ServerName, err)
	}
}

func TestTUNRetryAvoidsResolverRecursion(t *testing.T) {
	c := &Client{cfg: Config{DNSListen: "127.0.0.1:53"}, applied: device.Config{Configure: true, Routes: []string{"10.70.0.0/16"}}}
	for _, addr := range []string{"127.0.0.1:53", "10.70.0.1:53"} {
		conn, err := c.endpointResolver().Dial(t.Context(), "udp", addr)
		if err == nil {
			conn.Close()
			t.Fatalf("unsafe nameserver selected: %s", addr)
		}
	}
}
