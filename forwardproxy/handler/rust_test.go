package handler

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/quic-go/quic-go/http3"
)

const fixturePassword = "fixture:only"

func rustProxyCertificate(t *testing.T) (tls.Certificate, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		DNSNames: []string{"proxy.test", "origin.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatal("invalid test CA")
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}, file, pool
}

type rustListeners struct {
	http, socks string
	events      *bufio.Scanner
	process     *os.Process
}

func startRustListeners(t *testing.T, binary, addr, ca, pass string) rustListeners {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, addr, "proxy.test", ca)
	cmd.Env = append(os.Environ(), "PROXY_USER=relay", "PROXY_PASSWORD="+pass, "PROXY_H3_TIMEOUT_MS=600")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	events, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	listeners := rustListeners{events: bufio.NewScanner(events), process: cmd.Process}
	if _, err := fmt.Fscan(out, &listeners.http, &listeners.socks); err != nil {
		t.Fatal(err)
	}
	return listeners
}

func (l rustListeners) event(t *testing.T, want ...string) {
	t.Helper()
	if !l.events.Scan() {
		t.Fatalf("missing proxy outcome: %v", l.events.Err())
	}
	event := l.events.Text()
	if strings.Contains(event, fixturePassword) || strings.Contains(event, base64.StdEncoding.EncodeToString([]byte("relay:"+fixturePassword))) {
		t.Fatal("proxy credentials appeared in diagnostics")
	}
	for _, value := range want {
		if !strings.Contains(event, value) {
			t.Fatalf("missing %q from proxy outcome %q", value, event)
		}
	}
}

func rustLocalConn(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

func (l rustListeners) connect(t *testing.T, target string, status int) *net.TCPConn {
	t.Helper()
	conn := rustLocalConn(t, l.http)
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic local-only\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status || resp.Header.Get("Proxy-Authenticate") != "" {
		t.Fatalf("unexpected local CONNECT response %s", resp.Status)
	}
	return conn
}

// The actual forward_proxy handler handles TLS SNI, authentication, address
// policy and CONNECT. Only DNS and the final numeric dial use local fixtures.
func TestRustForwardProxy(t *testing.T) {
	binary := os.Getenv("FORWARD_PROXY_RUST")
	if binary == "" {
		t.Skip("set FORWARD_PROXY_RUST to the built Rust forward_proxy example")
	}
	for _, protocol := range []string{"H3", "H2"} {
		t.Run(protocol, func(t *testing.T) {
			cert, ca, roots := rustProxyCertificate(t)
			origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = origin.Close() })
			accept := func(t *testing.T) *net.TCPConn {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				if err := origin.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				conn, err := origin.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			h := &Handler{Domain: "proxy.test", Username: "relay", Password: fixturePassword}
			if err := h.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Cleanup() })
			h.egress.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
				if host != "origin.test" {
					return nil, fmt.Errorf("unexpected target host %q", host)
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
			}
			var dials, requests, tcpAccepts atomic.Int32
			h.egress.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials.Add(1)
				if addr != "192.0.2.1:80" && addr != "192.0.2.1:443" {
					return nil, fmt.Errorf("unexpected dial %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, origin.Addr().String())
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if fmt.Sprintf("H%d", r.ProtoMajor) != protocol || r.Method != "CONNECT" || r.TLS.ServerName != "proxy.test" || r.Header.Get("Authorization") != "" || !strings.HasPrefix(r.Header.Get("Proxy-Authorization"), "Basic ") {
					t.Error("unexpected CONNECT protocol, SNI or authorization headers")
				}
				if r.Host == "reset.test:443" {
					panic(http.ErrAbortHandler)
				}
				if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
					t.Error("unexpected fallthrough")
					return nil
				})); err != nil {
					var status caddyhttp.HandlerError
					if !errors.As(err, &status) {
						t.Error(err)
						return
					}
					w.WriteHeader(status.StatusCode)
				}
			})
			srv := httptest.NewUnstartedServer(handler)
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					tcpAccepts.Add(1)
				}
			}
			srv.EnableHTTP2 = true
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			addr := srv.Listener.Addr().String()
			udp, err := net.ListenPacket("udp", addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = udp.Close() })
			fallback := "fallback: Some(Timeout)"
			if protocol == "H3" {
				fallback = "fallback: None"
				q := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(srv.TLS), Handler: handler}
				go func() { _ = q.Serve(udp) }()
				t.Cleanup(func() { _ = q.Close() })
			}
			local := startRustListeners(t, binary, addr, ca, fixturePassword)
			t.Run("plain-http", func(t *testing.T) {
				c := rustLocalConn(t, local.http)
				if _, err := io.WriteString(c, "POST http://origin.test/item?a=1 HTTP/1.1\r\nHost: ignored.test\r\nAuthorization: origin-only\r\nProxy-Authorization: Basic local-only\r\nProxy-Target-Scheme: test\r\nConnection: X-Private\r\nX-Private: secret\r\nContent-Length: 4\r\n\r\ndataGET http://other.test HTTP/1.1\r\nProxy-Authorization: Basic pipelined\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				local.event(t, protocol, fallback)
				conn := accept(t)
				reader := bufio.NewReader(conn)
				req, err := http.ReadRequest(reader)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(req.Body)
				if err != nil || string(body) != "data" || req.Host != "origin.test" || req.RequestURI != "/item?a=1" || req.Header.Get("Authorization") != "origin-only" || req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("Proxy-Target-Scheme") != "" || req.Header.Get("X-Private") != "" {
					t.Fatal("wrong origin request or leaked headers")
				}
				if extra, err := io.ReadAll(reader); err != nil || len(extra) != 0 {
					t.Fatal("pipelined request leaked or missing upload FIN", err)
				}
				if _, err := io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				readTunnelData(t, c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			})
			t.Run("https", func(t *testing.T) {
				c := local.connect(t, "origin.test:443", 200)
				local.event(t, protocol, fallback)
				server := tls.Server(accept(t), &tls.Config{Certificates: []tls.Certificate{cert}})
				client := tls.Client(c, &tls.Config{ServerName: "origin.test", RootCAs: roots})
				done := make(chan error, 1)
				go func() { done <- server.Handshake() }()
				if err := client.Handshake(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if _, err := client.Write([]byte("through TLS")); err != nil {
					t.Fatal(err)
				}
				readTunnelData(t, server, "through TLS")
			})
			t.Run("socks-server-fin", func(t *testing.T) {
				c := rustLocalConn(t, local.socks)
				if _, err := c.Write([]byte{5, 1, 0}); err != nil {
					t.Fatal(err)
				}
				readTunnelData(t, c, "\x05\x00")
				if _, err := c.Write([]byte("\x05\x01\x00\x03\x0borigin.test\x01\xbb")); err != nil {
					t.Fatal(err)
				}
				readTunnelData(t, c, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
				local.event(t, protocol, fallback)
				conn := accept(t)
				if _, err := io.WriteString(conn, "hello"); err != nil {
					t.Fatal(err)
				}
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(c)
				if err != nil || string(data) != "hello" {
					t.Fatalf("downstream FIN %q %v", data, err)
				}
				payload := strings.Repeat("after FIN", 16384)
				if _, err := io.WriteString(c, payload); err != nil {
					t.Fatal(err)
				}
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(conn)
				if err != nil || string(got) != payload {
					t.Fatalf("upload after FIN: %d bytes, %v", len(got), err)
				}
			})
			t.Run("policy", func(t *testing.T) {
				local.connect(t, "origin.test:25", 403)
				local.event(t, protocol, fallback, "403")
			})
			t.Run("authentication", func(t *testing.T) {
				bad := startRustListeners(t, binary, addr, ca, "wrong")
				bad.connect(t, "origin.test:443", 502)
				bad.event(t, protocol, fallback, "407")
			})
			t.Run("reset-after-submission", func(t *testing.T) {
				local.connect(t, "reset.test:443", 502)
				local.event(t, protocol, fallback, "after submission")
			})
			t.Run("certificate", func(t *testing.T) {
				untrusted := startRustListeners(t, binary, addr, "", fixturePassword)
				untrusted.connect(t, "origin.test:443", 502)
				untrusted.event(t, protocol, "TLS")
			})
			t.Run("cancel-listeners", func(t *testing.T) {
				c := local.connect(t, "origin.test:443", 200)
				local.event(t, protocol, fallback)
				conn := accept(t)
				if err := local.process.Signal(os.Interrupt); err != nil {
					t.Fatal(err)
				}
				for _, peer := range []*net.TCPConn{c, conn} {
					if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatalf("expected connection close after cancellation, got %v", err)
					}
				}
			})
			if requests.Load() != 7 || dials.Load() != 4 {
				t.Fatalf("CONNECTs %d, origin dials %d, want 7 and 4", requests.Load(), dials.Load())
			}
			t.Run("http-events", func(t *testing.T) {
				binary := os.Getenv("HTTP_EVENTS_RUST")
				if binary == "" {
					t.Skip("set HTTP_EVENTS_RUST to the Rust http_events integration test executable")
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, binary, "--ignored", "--exact", "live_upstream")
				cmd.Env = append(os.Environ(), "TEST_TRANSPORT="+protocol, "TEST_PROXY_ADDRESS="+addr,
					"TEST_PROXY_CA="+ca, "TEST_PROXY_PASSWORD="+fixturePassword)
				if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "1 passed") {
					t.Fatalf("Rust HTTP observer: %v\n%s", err, out)
				}
				if requests.Load() != 11 || dials.Load() != 7 {
					t.Fatalf("unexpected CONNECT replay or missing open: requests=%d dials=%d", requests.Load(), dials.Load())
				}
				for range 3 {
					accept(t).Close()
				}
			})
			if protocol == "H3" && tcpAccepts.Load() != 0 {
				t.Fatalf("unexpected TCP fallback: %d", tcpAccepts.Load())
			}
		})
	}
	t.Run("no-http1", func(t *testing.T) {
		cert, ca, _ := rustProxyCertificate(t)
		var requests atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			requests.Add(1)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		addr := srv.Listener.Addr().String()
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		local := startRustListeners(t, binary, addr, ca, fixturePassword)
		local.connect(t, "origin.test:443", 502)
		local.event(t, "H2", "fallback: Some(Timeout)")
		if requests.Load() != 0 {
			t.Fatal("sent a request without negotiating HTTP/2")
		}
	})
}
