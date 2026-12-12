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
	binary := os.Getenv("VPN_CADDY_BINARY")
	if binary == "" {
		t.Skip("set VPN_CADDY_BINARY to the built Caddy VPN binary")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key, roots := caddyFixtureCertificate(t, dir)
	address, admin := unusedTCPAddress(t), unusedTCPAddress(t)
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
		case <-done:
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
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	adminHTTP := &http.Client{Timeout: 2 * time.Second}
	for {
		r, readyErr := adminHTTP.Get("http://" + admin + "/config/")
		if readyErr == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("Caddy did not become ready:", readyErr)
		case <-time.After(20 * time.Millisecond):
		}
	}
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
	encoded, _ = json.Marshal(config)
	loaded, err := adminHTTP.Post("http://"+admin+"/load", "application/json", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	loadBody, _ := io.ReadAll(loaded.Body)
	loaded.Body.Close()
	if loaded.StatusCode != http.StatusOK {
		t.Fatalf("reload failed: %s", loadBody)
	}
	checkUDP(survivor, "after reload")
	checkTransports()
	checkSite("ordinary site reloaded")
}

func unusedTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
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
