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
