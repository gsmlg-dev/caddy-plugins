package integration_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
	"github.com/quic-go/quic-go"
)

func TestCaddyBinaryMTLSSharedPortAndReload(t *testing.T) {
	binary := os.Getenv("VPN_CADDY_BINARY")
	if binary == "" {
		t.Skip("set VPN_CADDY_BINARY to the built Caddy VPN binary")
	}
	modules, err := exec.Command(binary, "list-modules").Output()
	if err != nil {
		t.Fatal(err)
	}
	proxy := strings.Contains(string(modules), "http.handlers.forward_proxy\n")
	tun := runtime.GOOS == "linux" && os.Getenv("VPN_PRIVILEGED_TUN") == "1"
	p := newMTLSPKI(t)
	dir := t.TempDir()
	addresses := unusedTCPAddresses(t, 5)
	address, admin := addresses[0], addresses[1]
	if os.Getenv("VPN_TEST_PORT_443") == "1" {
		address = "127.0.0.1:443"
	}
	t.Logf("Shared TCP/UDP %s, Linux TUN=%t, forward_proxy=%t, Go CLI=%t", address, tun, proxy, os.Getenv("VPN_GO_CLIENT") != "")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "embedded VPN")
	}))
	defer origin.Close()
	targets := [2]string{udpEcho(t), udpEcho(t)}
	gateway := &server.Config{
		ServerNames: []string{"vpn.test"}, AuthMode: "mtls", ClientCAFile: p.CAFile,
		CertificateFile: p.Server.CertFile, KeyFile: p.Server.KeyFile, Identities: map[string]server.Identity{},
	}
	names := []string{"alice", "bob"}
	for n, name := range names {
		id := server.Identity{ClientDNSName: name + ".nodes.test", Modes: []string{"tcp", "udp"},
			AllowedCIDRs: []string{"127.0.0.1/32"}, AllowedPorts: []uint16{netip.MustParseAddrPort(targets[n]).Port()}}
		if n == 0 {
			id.AllowedPorts = append(id.AllowedPorts, netip.MustParseAddrPort(origin.Listener.Addr().String()).Port())
		}
		if tun {
			subnet := fmt.Sprintf("10.254.%d", 220+n)
			id.Modes = append(id.Modes, "ip")
			id.Addresses = []string{subnet + ".2/32"}
			id.Device = device.Config{Name: "vmtls" + name, Configure: true, Addresses: []string{subnet + ".1/30"}}
			id.AllowedCIDRs = append(id.AllowedCIDRs, subnet+".1/32")
		}
		gateway.Identities[name] = id
	}
	profiles := []string{"h2", "h3", "quic"}
	embedded := map[string]client.Config{}
	for n, profile := range profiles {
		embedded[profile] = client.Config{HTTPListen: addresses[n+2], DefaultOutbound: "edge",
			Outbounds: map[string]client.Remote{"edge": mtlsRemote(address, p, p.Alice, profile)}}
	}
	routes := []any{
		map[string]any{"match": []any{map[string]any{"host": []string{"vpn.test"}}}, "handle": []any{map[string]any{"handler": "vpn", "server": "gateway"}}},
		map[string]any{"match": []any{map[string]any{"host": []string{"site.test"}}}, "handle": []any{map[string]any{"handler": "static_response", "body": "ordinary HTTPS"}}},
	}
	shared := map[string]any{
		"listen": []string{address}, "protocols": []string{"h1", "h2", "h3"},
		"automatic_https": map[string]any{"disable": true},
		"tls_connection_policies": []any{
			map[string]any{"match": map[string]any{"sni": []string{"vpn.test"}}, "client_authentication": map[string]any{
				"mode": "verify_if_given", "ca": map[string]any{"provider": "file", "pem_files": []string{p.CAFile}},
			}}, map[string]any{},
		},
		"packet_conn_wrappers": []any{map[string]any{"wrapper": "vpn", "server": "gateway"}},
	}
	if proxy {
		// This independent forward proxy selects its own SNI and needs a
		// destination authority. The plugin must still enforce VPN authority.
		shared["strict_sni_host"] = false
		t.Setenv("VPN_TEST_PROXY_PASSWORD", rand.Text())
		routes = append([]any{map[string]any{"handle": []any{map[string]any{
			"handler": "forward_proxy", "domain": "proxy.test", "username": "user", "password": "{env.VPN_TEST_PROXY_PASSWORD}",
		}}}}, routes...)
	}
	shared["routes"] = routes
	config := map[string]any{
		"admin": map[string]any{"listen": admin},
		"apps": map[string]any{
			"tls":  map[string]any{"certificates": map[string]any{"load_files": []any{map[string]any{"certificate": p.Server.CertFile, "key": p.Server.KeyFile}}}},
			"vpn":  map[string]any{"servers": map[string]*server.Config{"gateway": gateway}, "clients": embedded},
			"http": map[string]any{"servers": map[string]any{"shared": shared}},
		},
	}
	startCaddyProcess(t, dir, config)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	adminHTTP := waitCaddyAdmin(t, ctx, admin)
	if tun {
		for n, name := range names {
			id := gateway.Identities[name]
			udpEchoAt(t, fmt.Sprintf("10.254.%d.1:%d", 220+n, id.AllowedPorts[0]))
		}
	}
	checkHTTP := func(profile string) {
		t.Helper()
		cfg := p.clientTLS(nil)
		cfg.ServerName = "site.test"
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return nil, errors.New("ordinary site requested a VPN certificate")
		}
		res, err := vpnHTTPRequest(ctx, profile, address, cfg, "GET", "/", "site.test", "", http.Header{})
		if err != nil || res.status != 200 || res.body != "ordinary HTTPS" {
			t.Fatalf("%s ordinary site: %+v, %v", profile, res, err)
		}
		if proxy {
			cfg.ServerName = "proxy.test"
			h := http.Header{"Proxy-Target-Scheme": {"http"}}
			for _, want := range []int{407, 403} {
				// The correct account advances to the independent destination
				// policy, which forbids loopback even after authentication.
				res, err := vpnHTTPRequest(ctx, profile, address, cfg, "GET", "/", "127.0.0.1:80", "", h)
				if err != nil || res.status != want || (want == 407 && !strings.HasPrefix(res.header.Get("Proxy-Authenticate"), "Basic ")) {
					t.Fatalf("%s proxy: want %d, got %+v, %v", profile, want, res, err)
				}
				h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:"+os.Getenv("VPN_TEST_PROXY_PASSWORD"))))
			}
		}
		res, err = vpnHTTPRequest(ctx, profile, address, p.clientTLS(nil), "GET", "/.well-known/vpn", "vpn.test", "", http.Header{})
		requirePlainHTTP400(t, res, err)
		res, err = vpnHTTPRequest(ctx, profile, address, p.clientTLS(&p.Alice), "GET", "/.well-known/vpn", "vpn.test", "", http.Header{})
		if err != nil || res.status != 200 || !strings.Contains(res.body, `"version":1`) {
			t.Fatalf("%s authenticated discovery: %+v, %v", profile, res, err)
		}
	}
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			packets := dialMTLSNodePair(t, ctx, address, p, profile, "udp", targets)
			var ips [2]client.PacketSession
			if tun {
				ips = dialMTLSNodePair(t, ctx, address, p, profile, "ip", [2]string{})
			}
			// Attempt a third connection before checking that both sessions still work.
			unmapped := mtlsRemote(address, p, p.Unknown, profile)
			if bad, err := client.DialPacket(ctx, unmapped, "ip", "", 1280); err == nil {
				bad.Close()
				t.Fatal("unmapped node received an IP association")
			}
			if profile != "quic" {
				checkHTTP(profile)
			}
			for n, s := range packets {
				checkMTLSUDP(t, ctx, s, names[n])
				if tun {
					subnet := fmt.Sprintf("10.254.%d", 220+n)
					if got := ips[n].Info().Addresses; len(got) != 1 || got[0] != subnet+".2/32" {
						t.Fatalf("wrong address grant: %v", got)
					}
					mtlsCheckIP(t, ctx, ips[n], subnet+".2", subnet+".1", gateway.Identities[names[n]].AllowedPorts[0], byte(n))
				}
			}
			checkMTLSEmbedded(t, embedded[profile].HTTPListen, origin.URL)
			if binary := os.Getenv("VPN_GO_CLIENT"); binary != "" {
				checkMTLSCLI(t, ctx, binary, embedded[profile], targets[0])
			}
		})
	}
	// Revoke one mapping without removing its managed TUN. The remaining
	// identity can reconnect with no change to the port or ordinary routes.
	bob := gateway.Identities["bob"]
	bob.Disabled = true
	gateway.Identities["bob"] = bob
	loadCaddyConfig(t, adminHTTP, admin, config)
	for _, profile := range profiles {
		if profile != "quic" {
			checkHTTP(profile)
			result, err := vpnHTTPRequest(ctx, profile, address, p.clientTLS(&p.Bob), "GET", "/.well-known/vpn", "vpn.test", "", http.Header{})
			requirePlainHTTP400(t, result, err)
		}
		bad, err := client.DialPacket(ctx, mtlsRemote(address, p, p.Bob, profile), "udp", targets[1], 1280)
		var appErr *quic.ApplicationError
		var remoteErr *protocol.RemoteError
		if bad != nil || (profile == "quic" && (!errors.As(err, &appErr) || appErr.ErrorCode != protocol.NativeAuthenticationFailed)) ||
			(profile != "quic" && (!errors.As(err, &remoteErr) || remoteErr.Code != "http_400")) {
			t.Fatalf("%s revoked identity: expected admission failure, got %v", profile, err)
		}
		s, err := client.DialPacket(ctx, mtlsRemote(address, p, p.Alice, profile), "udp", targets[0], 1280)
		if err != nil {
			t.Fatal(err)
		}
		checkMTLSUDP(t, ctx, s, "still enabled")
		s.Close()
	}
}

func checkMTLSUDP(t *testing.T, ctx context.Context, s client.PacketSession, want string) {
	t.Helper()
	if err := s.WritePacket(ctx, []byte(want)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadPacket(ctx); err != nil || string(got) != want {
		t.Fatalf("%s UDP echo: %q, %v", s.Protocol(), got, err)
	}
}

func checkMTLSEmbedded(t *testing.T, listener, origin string) {
	t.Helper()
	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: listener}),
	}}
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Get(origin)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "embedded VPN" {
		t.Fatalf("embedded proxy: %s %q, %v", resp.Status, got, err)
	}
}

func checkMTLSCLI(t *testing.T, ctx context.Context, binary string, cfg client.Config, target string) {
	t.Helper()
	cfg.HTTPListen = ""
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "node.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(ctx, binary, "--config", path, "packet-probe", "--mode", "udp", "--target", target, "--packet", "010203").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"packet_hex":"010203"`) {
		t.Fatalf("standalone Go proxy: %s %v", out, err)
	}
}

// Exercise Caddy's GetConfigForClient selector (no certificate_file/key_file)
// on a dedicated VPN UDP socket. Use only the test process's private PKI.
func TestCaddyBinaryMTLSManagedCertificate(t *testing.T) {
	dir := t.TempDir()
	p := newMTLSPKI(t)
	addresses := unusedTCPAddresses(t, 2)
	address, admin := addresses[0], addresses[1]
	cfg := map[string]any{
		"admin":   map[string]any{"listen": admin},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "DEBUG"}}},
		"apps": map[string]any{
			"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}},
			"tls": map[string]any{"automation": map[string]any{"policies": []any{
				map[string]any{"issuers": []any{map[string]any{"module": "internal"}}},
			}}},
			"vpn": map[string]any{"servers": map[string]server.Config{"local": {
				ServerNames: []string{"vpn.test"}, Listen: address, AuthMode: "mtls", ClientCAFile: p.CAFile,
				Identities: map[string]server.Identity{"alice": {
					ClientDNSName: "alice.nodes.test", Modes: []string{"udp"}, AllowedCIDRs: []string{"127.0.0.1/32"},
				}},
			}}},
		},
	}
	startCaddyProcess(t, dir, cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	waitCaddyAdmin(t, ctx, admin)
	root := filepath.Join(dir, "data", "caddy", "pki", "authorities", "local", "root.crt")
	// CertMagic writes the certificate before installing it in the TLS cache.
	// Wait for the cache event so the first actual handshake still has to succeed.
	logPath := filepath.Join(dir, "caddy.log")
	for {
		log, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(log), "cached_managed_cert") {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("Caddy did not cache the test certificate")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "caddy", "certificates", "local", "vpn.test", "vpn.test.crt")); err != nil {
		t.Fatal(err)
	}
	target := udpEcho(t)
	for _, profile := range []string{"quic", "h3"} {
		remote := mtlsRemote(address, p, p.Alice, profile)
		remote.CAFile = root
		s, err := client.DialPacket(ctx, remote, "udp", target, 1280)
		if err != nil {
			t.Fatalf("managed TLS %s: %v", profile, err)
		}
		checkMTLSUDP(t, ctx, s, "managed "+profile)
		s.Close()
		remote.ClientCertificateFile, remote.ClientKeyFile, remote.Token = "", "", testToken
		bad, err := client.DialPacket(ctx, remote, "udp", target, 1280)
		if err == nil || bad != nil {
			t.Fatalf("managed TLS %s accepted a legacy token", profile)
		}
	}
}
