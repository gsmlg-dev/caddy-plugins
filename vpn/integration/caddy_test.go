package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/quic-go/quic-go/http3"
)

// This optional smoke test exercises the built plugin through Caddy's real
// process, listener pool, HTTP app and overlapping configuration lifecycle.
// It needs no network administration privileges or external Internet access.
func TestCaddyBinarySharedPortAndReload(t *testing.T) {
	dir := t.TempDir()
	cert, key, roots := caddyFixtureCertificate(t, dir)
	addresses := unusedTCPAddresses(t, 2)
	address, admin := addresses[0], addresses[1]
	response := map[string]any{"handler": "static_response", "body": "ordinary site intact"}
	config := map[string]any{
		"admin":   map[string]any{"listen": admin},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR"}}},
		"apps": map[string]any{
			"tls": map[string]any{"certificates": map[string]any{"load_files": []any{map[string]any{"certificate": cert, "key": key}}}},
			"vpn": map[string]any{"servers": map[string]any{"gateway": map[string]any{
				"server_names": []string{"vpn.test"}, "certificate_file": cert, "key_file": key,
				"identities": map[string]any{"test": map[string]any{"token": testToken, "modes": []string{"tcp", "udp"}, "allowed_cidrs": []string{"127.0.0.0/8"}}},
			}}},
			"http": map[string]any{"servers": map[string]any{"shared": map[string]any{
				"listen": []string{address}, "protocols": []string{"h1", "h2", "h3"},
				"automatic_https":         map[string]any{"disable": true},
				"tls_connection_policies": []any{map[string]any{}},
				"packet_conn_wrappers":    []any{map[string]any{"wrapper": "vpn", "server": "gateway"}},
				"routes": []any{
					map[string]any{"match": []any{map[string]any{"host": []string{"vpn.test"}}}, "handle": []any{map[string]any{"handler": "vpn", "server": "gateway"}}},
					map[string]any{"match": []any{map[string]any{"host": []string{"site.test"}}}, "handle": []any{response}},
				},
			}}},
		},
	}
	startCaddyProcess(t, dir, config)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	adminHTTP := waitCaddyAdmin(t, ctx, admin)
	remote := client.Remote{Address: address, ServerName: "vpn.test", Token: testToken, CAFile: cert, Protocols: []string{"quic"}}
	udpTarget, tcpTarget := udpEcho(t), tcpEcho(t)
	survivor, err := client.DialPacket(ctx, remote, "udp", udpTarget, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer survivor.Close()
	checkUDP := func(s client.PacketSession, message string) {
		t.Helper()
		if err := s.WritePacket(ctx, []byte(message)); err != nil {
			t.Fatal(err)
		}
		got, err := s.ReadPacket(ctx)
		if err != nil || string(got) != message {
			t.Fatalf("UDP forwarding failed over %s: %q %v", s.Protocol(), got, err)
		}
	}
	checkTransports := func() {
		t.Helper()
		for _, transport := range []string{"quic", "h3", "h2"} {
			remote.Protocols = []string{transport}
			packet, err := client.DialPacket(ctx, remote, "udp", udpTarget, 1280)
			if err != nil {
				t.Fatalf("%s UDP: %v", transport, err)
			}
			checkUDP(packet, "UDP via "+transport)
			packet.Close()
			stream, err := client.DialTCP(ctx, remote, tcpTarget)
			if err != nil {
				t.Fatalf("%s TCP: %v", transport, err)
			}
			_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
			message := []byte("TCP via " + transport)
			if _, err = stream.Write(message); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(message))
			_, err = io.ReadFull(stream, got)
			stream.Close()
			if err != nil || !bytes.Equal(got, message) {
				t.Fatalf("TCP forwarding failed over %s: %q %v", transport, got, err)
			}
		}
	}
	ordinary := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "site.test", RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer ordinary.Close()
	checkSite := func(expected string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/", nil)
		req.Host = "site.test"
		result, err := ordinary.RoundTrip(req)
		if err != nil {
			t.Fatal("ordinary H3 site:", err)
		}
		body, err := io.ReadAll(result.Body)
		result.Body.Close()
		if err != nil || string(body) != expected {
			t.Fatalf("ordinary H3 site got %q, want %q: %v", body, expected, err)
		}
	}
	checkUDP(survivor, "before reload")
	checkTransports()
	checkSite("ordinary site intact")
	response["body"] = "ordinary site reloaded"
	loadCaddyConfig(t, adminHTTP, admin, config)
	checkUDP(survivor, "after reload")
	checkTransports()
	checkSite("ordinary site reloaded")
}

func waitCaddyAdmin(t *testing.T, ctx context.Context, admin string) *http.Client {
	t.Helper()
	adminHTTP := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(adminHTTP.CloseIdleConnections)
	for {
		r, readyErr := adminHTTP.Get("http://" + admin + "/config/")
		if readyErr == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				return adminHTTP
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("Caddy did not become ready:", readyErr)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func startCaddyProcess(t *testing.T, dir string, config any) {
	t.Helper()
	binary := os.Getenv("VPN_CADDY_BINARY")
	if binary == "" {
		t.Skip("set VPN_CADDY_BINARY to the built Caddy VPN binary")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "caddy.json")
	if err = os.WriteFile(configFile, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "caddy.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(binary, "run", "--config", configFile)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+filepath.Join(dir, "data"), "XDG_CONFIG_HOME="+filepath.Join(dir, "config"))
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Caddy process failed: %v", err)
			}
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("Caddy did not stop gracefully")
		}
		if t.Failed() {
			output, _ := os.ReadFile(logPath)
			t.Logf("Caddy output: %s", output)
		}
	})
}

func loadCaddyConfig(t *testing.T, adminHTTP *http.Client, admin string, config any) {
	t.Helper()
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := adminHTTP.Post("http://"+admin+"/load", "application/json", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	loadBody, _ := io.ReadAll(loaded.Body)
	loaded.Body.Close()
	if loaded.StatusCode != http.StatusOK {
		t.Fatalf("reload failed: %s", loadBody)
	}
}

func unusedTCPAddress(t *testing.T) string {
	t.Helper()
	return unusedTCPAddresses(t, 1)[0]
}

func unusedTCPAddresses(t *testing.T, count int) []string {
	t.Helper()
	addresses := make([]string, count)
	for i := range addresses {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close() // Keep reservations distinct until all addresses are known.
		addresses[i] = listener.Addr().String()
	}
	return addresses
}

func caddyFixtureCertificate(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"vpn.test", "site.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return certPath, keyPath, pool
}

// Hold TLS open well beyond the admin and site request deadlines. The web
// service and a second, independent client must start and reload in the meantime.
func TestCaddyBinaryOfflineClientDoesNotBlockWeb(t *testing.T) {
	gateway, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	accept := func() net.Conn {
		t.Helper()
		_ = gateway.SetDeadline(time.Now().Add(5 * time.Second))
		conn, err := gateway.Accept()
		if err != nil {
			t.Fatal("missing VPN connection attempt:", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var header [5]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 0x16 {
			t.Fatalf("VPN client did not start a TLS handshake: %x, %v", header, err)
		}
		return conn
	}
	addresses := unusedTCPAddresses(t, 3)
	site, admin, proxy := addresses[0], addresses[1], addresses[2]
	response := map[string]any{"handler": "static_response", "body": "online"}
	clients := map[string]any{
		"offline": map[string]any{
			"outbounds": map[string]client.Remote{"edge": {
				Address: gateway.Addr().String(), ServerName: "vpn.test", Token: testToken,
				Protocols: []string{"h2"}, DialTimeoutMS: 30000,
			}},
			"default_outbound": "edge", "tun": map[string]any{"configure": false},
		},
		"local": client.Config{DefaultOutbound: "direct", HTTPListen: proxy},
	}
	config := map[string]any{
		"admin": map[string]any{"listen": admin},
		"apps": map[string]any{
			"vpn": map[string]any{"clients": clients},
			"http": map[string]any{"servers": map[string]any{"web": map[string]any{
				"listen": []string{site}, "routes": []any{map[string]any{"handle": []any{response}}},
			}}},
		},
	}
	startCaddyProcess(t, t.TempDir(), config)
	first := accept()
	local := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer local.CloseIdleConnections()
	viaProxy := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy}),
	}}
	defer viaProxy.CloseIdleConnections()
	checkSite := func(want string, starting bool) {
		t.Helper()
		for _, hc := range []*http.Client{local, viaProxy} {
			deadline := time.Now().Add(3 * time.Second)
			for {
				resp, err := hc.Get("http://" + site + "/")
				if err != nil {
					if starting && time.Now().Before(deadline) {
						time.Sleep(10 * time.Millisecond)
						continue
					}
					t.Fatalf("site unavailable with VPN handshake pending: %v", err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || string(body) != want {
					t.Fatalf("site returned %s, %q, %v; want 200, %q", resp.Status, body, err, want)
				}
				break
			}
		}
	}
	checkSite("online", true)
	response["body"] = "reloaded"
	loadCaddyConfig(t, local, admin, config)
	checkSite("reloaded", false)
	_ = first.Close() // Failure before Open must lead to a fresh attempt.
	next := accept()
	delete(clients, "offline")
	response["body"] = "removed"
	loadCaddyConfig(t, local, admin, config)
	_ = next.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.Copy(io.Discard, next); err != nil {
		t.Fatalf("removal did not end the pending TLS handshake: %v", err)
	}
	checkSite("removed", false)
}
