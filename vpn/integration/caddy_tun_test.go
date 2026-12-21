//go:build linux || freebsd

package integration_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

// Run inside an isolated Linux network namespace or FreeBSD VM. Both clients
// use real kernel TUNs. Only the gateways' packet backends are in memory.
func TestCaddyBinaryOfflineTUNRecovery(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires isolated network and permission to create TUNs")
	}
	if os.Getenv("VPN_CADDY_BINARY") == "" {
		t.Fatal("set VPN_CADDY_BINARY for the privileged Caddy test")
	}
	t.Setenv("VPN_TEST_TUN_TOKEN", testToken)
	dir := t.TempDir()
	cert, key, _ := caddyFixtureCertificate(t, dir)
	addresses := unusedTCPAddresses(t, 4)
	site, admin := addresses[0], addresses[1]
	makeClient := func(name, addr, subnet string) client.Config {
		return client.Config{
			Outbounds: map[string]client.Remote{"gateway": {
				Address: addr, ServerName: "vpn.test", CAFile: cert, TokenEnv: "VPN_TEST_TUN_TOKEN",
				Protocols: []string{"h3", "quic", "h2"}, DialTimeoutMS: 150,
			}},
			DefaultOutbound: "gateway",
			TUN: &device.Config{Name: fmt.Sprintf("%s%d", name, os.Getpid()), MTU: 1280,
				Addresses: []string{subnet + ".2/30"}, Configure: true},
		}
	}
	healthy := makeClient("cvh", addresses[2], "10.254.226")
	late := makeClient("cvl", addresses[3], "10.254.227")
	clients := map[string]client.Config{"healthy": healthy, "late": late}
	body := map[string]any{"handler": "static_response", "body": "online"}
	config := map[string]any{
		"admin": map[string]any{"listen": admin},
		"apps": map[string]any{
			"vpn": map[string]any{"clients": clients},
			"http": map[string]any{"servers": map[string]any{"web": map[string]any{
				"listen": []string{site}, "routes": []any{map[string]any{"handle": []any{body}}},
			}}},
		},
	}

	t.Cleanup(func() {
		for _, cfg := range []client.Config{healthy, late} {
			if _, err := net.InterfaceByName(cfg.TUN.Name); err == nil {
				t.Errorf("temporary TUN %s survived shutdown", cfg.TUN.Name)
			}
		}
	})
	startGateway := func(addr, subnet string) {
		t.Helper()
		engine, err := server.New(server.Config{
			ServerNames: []string{"vpn.test"},
			Identities: map[string]server.Identity{"client": {
				Token: testToken, Modes: []string{"ip"}, Addresses: []string{subnet + ".2/32"},
				AllowedCIDRs: []string{subnet + ".1/32"},
			}},
		}, &tls.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = engine.Close() })
		engine.BackendFactory = echoIPBackend
		if err := engine.StartDevices(); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		gateway := &http.Server{Handler: engine}
		done := make(chan error, 1)
		go func() { done <- gateway.ServeTLS(listener, cert, key) }()
		t.Cleanup(func() {
			_ = gateway.Close()
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Error(err)
			}
		})
	}
	waitLog := func(name, message string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			data, err := os.ReadFile(filepath.Join(dir, "caddy.log"))
			if err != nil {
				t.Fatal(err)
			}
			for line := range bytes.Lines(data) {
				var entry struct{ Client, Msg, Error string }
				if json.Unmarshal(line, &entry) == nil && entry.Client == name && entry.Msg == message {
					if message == "VPN client unavailable, retrying" && !strings.Contains(entry.Error, "open primary IP tunnel") {
						t.Fatalf("unexpected start failure: %s", entry.Error)
					}
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("missing log for client %s: %s", name, message)
	}
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer httpClient.CloseIdleConnections()
	checkSite := func(want string) {
		t.Helper()
		resp, err := httpClient.Get("http://" + site + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 || string(got) != want {
			t.Fatalf("site returned %s %q, want 200 %q: %v", resp.Status, got, want, err)
		}
	}
	startGateway(addresses[2], "10.254.226")
	startCaddyProcess(t, dir, config)
	waitLog("late", "VPN client unavailable, retrying")
	waitLog("healthy", "VPN client ready")
	checkSite("online")
	index := checkTUNExchange(t, healthy.TUN.Name, "10.254.226.1")
	if _, err := net.InterfaceByName(late.TUN.Name); err == nil {
		t.Fatal("offline client created its TUN before authentication")
	}

	// Neither a reload nor a local packet should be needed to recover.
	startGateway(addresses[3], "10.254.227")
	waitLog("late", "VPN client ready")
	checkTUNExchange(t, late.TUN.Name, "10.254.227.1")
	checkSite("online")
	delete(clients, "late")
	body["body"] = "reloaded"
	loadCaddyConfig(t, httpClient, admin, config)
	checkSite("reloaded")
	if _, err := net.InterfaceByName(late.TUN.Name); err == nil {
		t.Fatal("removed client's TUN survived unload")
	}
	if checkTUNExchange(t, healthy.TUN.Name, "10.254.226.1") != index {
		t.Fatal("unrelated reload replaced the healthy TUN")
	}
}

func checkTUNExchange(t *testing.T, name, peer string) int {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp4", net.JoinHostPort(peer, "12345"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0x5a}, 1280-20-8)
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 1280)
	n, err := conn.Read(reply)
	if err != nil || !bytes.Equal(reply[:n], payload) {
		t.Fatalf("UDP echo via %s: got %d bytes: %v", name, n, err)
	}
	return iface.Index
}
