package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestParseUpstream(t *testing.T) {
	cfg, err := ParseUpstream("https://alice:s3cr3t@proxy.example.com:8443", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.UpstreamAddr != "proxy.example.com:8443" {
		t.Fatalf("UpstreamAddr = %q, want proxy.example.com:8443", cfg.UpstreamAddr)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
	if cfg.ProxyAuth != wantAuth {
		t.Fatalf("ProxyAuth = %q, want %q", cfg.ProxyAuth, wantAuth)
	}
	if strings.Contains(cfg.RedactedUpstream(), "s3cr3t") {
		t.Fatalf("RedactedUpstream leaked password: %s", cfg.RedactedUpstream())
	}

	cfgDefaultPort, err := ParseUpstream("https://proxy.example.com", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfgDefaultPort.UpstreamAddr != "proxy.example.com:443" {
		t.Fatalf("UpstreamAddr = %q, want proxy.example.com:443", cfgDefaultPort.UpstreamAddr)
	}
	if cfgDefaultPort.ProxyAuth != "" {
		t.Fatalf("expected empty ProxyAuth, got %q", cfgDefaultPort.ProxyAuth)
	}

	cfgHTTP, err := ParseUpstream("http://proxy.example.com", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfgHTTP.UpstreamAddr != "proxy.example.com:80" {
		t.Fatalf("UpstreamAddr = %q, want proxy.example.com:80", cfgHTTP.UpstreamAddr)
	}

	for _, invalid := range []string{"", "socks5://127.0.0.1:1080", "https://", "://bad"} {
		if _, err := ParseUpstream(invalid, false); err == nil {
			t.Fatalf("expected error for invalid URL %q", invalid)
		}
	}
}

func startMockHTTPSUpstream(t *testing.T, expectedUser, expectedPass string) (*httptest.Server, string) {
	t.Helper()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="upstream"`)
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}

		if r.Method == http.MethodConnect {
			targetConn, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				targetConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, clientRW, err := hj.Hijack()
			if err != nil {
				targetConn.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

			var clientReader io.Reader = clientConn
			if clientRW != nil && clientRW.Reader.Buffered() > 0 {
				clientReader = io.MultiReader(clientRW.Reader, clientConn)
			}
			relayBidirectional(clientConn, clientReader, targetConn, targetConn)
			return
		}

		// Plain HTTP proxy request forwarded to upstream.
		w.Header().Set("X-Upstream-Seen-URL", r.URL.String())
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok-from-upstream")
	}))
	t.Cleanup(upstream.Close)

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(expectedUser, expectedPass)
	return upstream, u.String()
}

func TestRelay_HTTPAndConnectOverHTTPSUpstream(t *testing.T) {
	_, upstreamURL := startMockHTTPSUpstream(t, "alice", "s3cr3t!")

	cfg, err := ParseUpstream(upstreamURL, true)
	if err != nil {
		t.Fatalf("ParseUpstream: %v", err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()

	localProxyURL, err := url.Parse(localProxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Client uses local proxy WITHOUT any username/password.
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(localProxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // target in CONNECT test is httptest.NewTLSServer
			},
		},
	}

	// 1. Plain HTTP request through local passwordless proxy -> HTTPS upstream -> response.
	resp, err := client.Get("http://example.internal/hello?a=1")
	if err != nil {
		t.Fatalf("plain HTTP via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok-from-upstream" {
		t.Fatalf("unexpected plain HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get("X-Upstream-Seen-URL"); got != "http://example.internal/hello?a=1" {
		t.Fatalf("X-Upstream-Seen-URL = %q", got)
	}

	// 2. HTTPS request (CONNECT tunnel) through local passwordless proxy -> HTTPS upstream -> TLS target.
	targetServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-https-tunnel")
	}))
	defer targetServer.Close()

	resp2, err := client.Get(targetServer.URL + "/secure")
	if err != nil {
		t.Fatalf("HTTPS CONNECT via proxy failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "hello-https-tunnel" {
		t.Fatalf("unexpected CONNECT response: status=%d body=%q", resp2.StatusCode, string(body2))
	}
}

func TestRelay_UpstreamAuthFailureReturnsBadGateway(t *testing.T) {
	_, correctURL := startMockHTTPSUpstream(t, "alice", "correct")
	u, _ := url.Parse(correctURL)
	u.User = url.UserPassword("alice", "wrong")

	cfg, err := ParseUpstream(u.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()

	// Send raw CONNECT to verify status code is 502 (not 407) when upstream rejects credentials.
	conn, err := net.Dial("tcp", strings.TrimPrefix(localProxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, err = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
}

func TestRelay_TLSVerificationEnforcedWhenNotInsecure(t *testing.T) {
	_, upstreamURL := startMockHTTPSUpstream(t, "alice", "secret")

	// insecureTLS = false should reject the self-signed httptest TLS certificate.
	cfg, err := ParseUpstream(upstreamURL, false)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()

	localProxyURL, _ := url.Parse(localProxy.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(localProxyURL)},
	}

	resp, err := client.Get("http://example.internal/")
	if err != nil {
		t.Fatalf("expected HTTP 502 response, got transport error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestRelay_NonProxyDirectRequestRejected(t *testing.T) {
	_, upstreamURL := startMockHTTPSUpstream(t, "alice", "secret")
	cfg, _ := ParseUpstream(upstreamURL, true)
	relay, _ := NewRelay(cfg)
	defer relay.Close()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	relay.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestDomainMatcher(t *testing.T) {
	m := NewDomainMatcher(
		[]string{"internal.example.com", "direct.ai"},
		[]string{"custom.org", "ai"},
		[]string{"example.com", "google.com"},
	)

	cases := []struct {
		host string
		want bool
	}{
		{"example.com:443", true},
		{"WWW.EXAMPLE.COM.", true},
		{"sub.google.com:8443", true},
		{"custom.org", true},
		{"app.ai:443", true},
		{"direct.ai:443", false},           // excluded by noproxy before TLD "ai"
		{"sub.direct.ai", false},           // subdomain of noproxy
		{"internal.example.com:80", false}, // excluded by noproxy before example.com
		{"a.internal.example.com", false},
		{"baidu.com:443", false},
		{"127.0.0.1:8080", false},
		{"[::1]:443", false},
	}

	for _, tc := range cases {
		if got := m.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

type matcherFunc func(string) (bool, error)

func (f matcherFunc) ShouldProxy(host string) (bool, error) {
	return f(host)
}

func TestRelay_PACSplitRouting(t *testing.T) {
	upstreamHit := 0
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "unauthorized", http.StatusProxyAuthRequired)
			return
		}
		upstreamHit++
		if r.Method == http.MethodConnect {
			targetConn, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			clientConn, clientRW, err := hj.Hijack()
			if err != nil {
				targetConn.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			var cr io.Reader = clientConn
			if clientRW != nil && clientRW.Reader.Buffered() > 0 {
				cr = io.MultiReader(clientRW.Reader, clientConn)
			}
			relayBidirectional(clientConn, cr, targetConn, targetConn)
			return
		}
		w.Header().Set("X-Route", "upstream")
		_, _ = io.WriteString(w, "via-upstream")
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	u.User = url.UserPassword("alice", "secret")
	cfg, err := ParseUpstream(u.String(), true)
	if err != nil {
		t.Fatal(err)
	}

	// Only "proxied.internal" and "localhost" go to upstream; everything else goes direct.
	dm := NewDomainMatcher(nil, []string{"proxied.internal", "localhost"}, nil)
	relay, err := NewRelay(cfg, WithMatcher(matcherFunc(func(host string) (bool, error) {
		return dm.Match(host), nil
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()
	localProxyURL, _ := url.Parse(localProxy.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(localProxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

	// 1. Plain HTTP to unmatched local origin -> direct (must NOT hit upstream).
	directHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-direct")
	}))
	defer directHTTP.Close()

	resp, err := client.Get(directHTTP.URL)
	if err != nil {
		t.Fatalf("direct HTTP failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via-direct" || upstreamHit != 0 {
		t.Fatalf("expected direct HTTP route, body=%q upstreamHit=%d", string(body), upstreamHit)
	}

	// 2. Plain HTTP to matched domain -> upstream.
	resp2, err := client.Get("http://proxied.internal/test")
	if err != nil {
		t.Fatalf("upstream HTTP failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "via-upstream" || upstreamHit != 1 {
		t.Fatalf("expected upstream HTTP route, body=%q upstreamHit=%d", string(body2), upstreamHit)
	}

	// 3. HTTPS CONNECT to 127.0.0.1 (not in PAC) -> direct (must NOT hit upstream).
	directTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-direct")
	}))
	defer directTLS.Close()

	resp3, err := client.Get(directTLS.URL)
	if err != nil {
		t.Fatalf("direct HTTPS CONNECT failed: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if string(body3) != "tls-direct" || upstreamHit != 1 {
		t.Fatalf("expected direct CONNECT route, body=%q upstreamHit=%d", string(body3), upstreamHit)
	}

	// 4. HTTPS CONNECT to localhost (in PAC) -> upstream.
	localhostURL := strings.Replace(directTLS.URL, "127.0.0.1", "localhost", 1)
	resp4, err := client.Get(localhostURL)
	if err != nil {
		t.Fatalf("upstream HTTPS CONNECT failed: %v", err)
	}
	body4, _ := io.ReadAll(resp4.Body)
	resp4.Body.Close()
	if string(body4) != "tls-direct" || upstreamHit != 2 {
		t.Fatalf("expected upstream CONNECT route, body=%q upstreamHit=%d", string(body4), upstreamHit)
	}
}

func TestRuleMatcher_IPAndCIDR(t *testing.T) {
	m := NewRuleMatcher(
		[]string{"internal.corp"},
		[]string{"custom.org"},
		[]string{"example.com"},
		[]netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("fd00::/8"),
		},
		[]netip.Prefix{
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("2001:db8::/32"),
		},
		nil,
	)

	cases := []struct {
		host string
		want bool
	}{
		{"10.1.2.3:443", false},
		{"192.168.10.20:80", false},
		{"[fd12:3456::1]:443", false},
		{"172.16.5.5:443", true},
		{"172.31.255.1:80", true},
		{"[2001:db8::1]:443", true},
		{"8.8.8.8:443", false},
		{"example.com:443", true},
		{"internal.corp:80", false},
	}

	for _, tc := range cases {
		if got := m.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestParseUpstreamWithProtocol(t *testing.T) {
	cases := []struct {
		url      string
		proto    string
		want     Protocol
		wantAddr string
		wantErr  bool
	}{
		{"https://user:pass@proxy.example.com", "", ProtocolAuto, "proxy.example.com:443", false},
		{"h2://user:pass@proxy.example.com:8443", "", ProtocolHTTP2, "proxy.example.com:8443", false},
		{"h3://user:pass@proxy.example.com", "", ProtocolHTTP3, "proxy.example.com:443", false},
		{"https://proxy.example.com", "http/3", ProtocolHTTP3, "proxy.example.com:443", false},
		{"https://proxy.example.com", "http2", ProtocolHTTP2, "proxy.example.com:443", false},
		{"https://proxy.example.com", "http/1.1", ProtocolHTTP1, "proxy.example.com:443", false},
		{"http://proxy.example.com", "", ProtocolHTTP1, "proxy.example.com:80", false},
		{"http://proxy.example.com", "h3", "", "", true},
		{"h3://proxy.example.com", "h2", "", "", true},
		{"https://proxy.example.com", "h9", "", "", true},
	}

	for _, tc := range cases {
		cfg, err := ParseUpstreamWithProtocol(tc.url, tc.proto, true)
		if tc.wantErr {
			if err == nil {
				t.Errorf("expected error for (%q, %q)", tc.url, tc.proto)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseUpstreamWithProtocol(%q, %q) failed: %v", tc.url, tc.proto, err)
		}
		if cfg.Protocol != tc.want || cfg.UpstreamAddr != tc.wantAddr {
			t.Errorf("got (%s, %s), want (%s, %s)", cfg.Protocol, cfg.UpstreamAddr, tc.want, tc.wantAddr)
		}
	}
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

type flushWriter struct {
	io.Writer
	flusher http.Flusher
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	if f.flusher != nil {
		f.flusher.Flush()
	}
	return n, err
}

func startMockH2Upstream(t *testing.T, expectedUser, expectedPass string) string {
	t.Helper()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			targetConn, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer targetConn.Close()

			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			if fl != nil {
				fl.Flush()
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(targetConn, r.Body)
				if tc, ok := targetConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(flushWriter{Writer: w, flusher: fl}, targetConn)
			}()
			wg.Wait()
			return
		}

		w.Header().Set("X-Proto", r.Proto)
		_, _ = io.WriteString(w, "h2-http-ok")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	u.User = url.UserPassword(expectedUser, expectedPass)
	return u.String()
}

func TestRelay_H2AndAutoUpstream(t *testing.T) {
	upstreamURL := startMockH2Upstream(t, "alice", "s3cr3t")

	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-over-h2-connect")
	}))
	defer targetTLS.Close()

	for _, proto := range []string{"auto", "h2"} {
		t.Run("protocol="+proto, func(t *testing.T) {
			cfg, err := ParseUpstreamWithProtocol(upstreamURL, proto, true)
			if err != nil {
				t.Fatal(err)
			}
			relay, err := NewRelay(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()

			localProxy := httptest.NewServer(relay)
			defer localProxy.Close()
			localProxyURL, _ := url.Parse(localProxy.URL)

			client := &http.Client{
				Transport: &http.Transport{
					Proxy: http.ProxyURL(localProxyURL),
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify: true,
					},
				},
			}

			// Plain HTTP over h2 upstream
			resp, err := client.Get("http://example.internal/h2")
			if err != nil {
				t.Fatalf("plain HTTP over h2 upstream failed: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "h2-http-ok" || resp.Header.Get("X-Proto") != "HTTP/2.0" {
				t.Fatalf("unexpected response: body=%q proto=%q", string(body), resp.Header.Get("X-Proto"))
			}

			// HTTPS CONNECT tunnel over h2 upstream
			resp2, err := client.Get(targetTLS.URL + "/tunnel")
			if err != nil {
				t.Fatalf("HTTPS CONNECT over h2 upstream failed: %v", err)
			}
			body2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if string(body2) != "hello-over-h2-connect" {
				t.Fatalf("unexpected CONNECT body: %q", string(body2))
			}
		})
	}
}

func TestRelay_AutoHTTPReusesHTTP1DuringRediscovery(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	}))
	defer upstream.Close()

	cfg, err := ParseUpstreamWithProtocol(upstream.URL, "auto", true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()
	proxyURL, err := url.Parse(localProxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}
	defer client.CloseIdleConnections()
	get := func() string {
		t.Helper()
		resp, err := client.Get("http://target.example/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET returned %s: %s", resp.Status, body)
		}
		return string(body)
	}
	firstConn := get()
	// New TLS handshakes will fail, but the first GET's connection is still usable.
	if err := upstream.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	relay.autoMu.Lock()
	relay.autoH1Until = time.Now().Add(-time.Second)
	relay.autoMu.Unlock()
	if secondConn := get(); secondConn != firstConn {
		t.Errorf("HTTP/1.1 connection changed from %s to %s", firstConn, secondConn)
	}
}

func TestRelay_AutoConnectRenegotiatesAfterHTTP1(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		fmt.Fprintln(w, r.Proto, r.RemoteAddr)
	}))
	var firstHandshake sync.Once
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			var h1Only *tls.Config
			firstHandshake.Do(func() {
				h1Only = upstream.TLS.Clone()
				h1Only.NextProtos = []string{"http/1.1"}
			})
			return h1Only, nil
		},
	}
	upstream.StartTLS()
	defer upstream.Close()

	cfg, err := ParseUpstreamWithProtocol(upstream.URL, "auto", true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()

	connect := func(wantProto string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", localProxy.Listener.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT over %s returned %s", wantProto, resp.Status)
		}
		var proto, addr string
		if _, err := fmt.Fscanln(br, &proto, &addr); err != nil {
			t.Fatalf("read upstream connection details: %v", err)
		}
		if proto != wantProto {
			t.Fatalf("upstream handled CONNECT over %s, want %s", proto, wantProto)
		}
		return addr
	}

	connect("HTTP/1.1")
	firstH2 := connect("HTTP/2.0")
	if secondH2 := connect("HTTP/2.0"); secondH2 != firstH2 {
		t.Errorf("HTTP/2 connection changed from %s to %s", firstH2, secondH2)
	}
}

func startMockH3Upstream(t *testing.T, expectedUser, expectedPass string) string {
	t.Helper()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedUser+":"+expectedPass))
	cert := generateSelfSignedCert(t)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
		}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != wantAuth {
				http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
				return
			}
			if r.Method == http.MethodConnect {
				targetConn, err := net.Dial("tcp", r.Host)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				w.WriteHeader(http.StatusOK)
				str := w.(http3.HTTPStreamer).HTTPStream()

				go func() {
					defer targetConn.Close()
					defer str.Close()
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						_, _ = io.Copy(targetConn, str)
						if tc, ok := targetConn.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
					}()
					go func() {
						defer wg.Done()
						_, _ = io.Copy(str, targetConn)
					}()
					wg.Wait()
				}()
				return
			}

			w.Header().Set("X-Proto", r.Proto)
			_, _ = io.WriteString(w, "h3-http-ok")
		}),
	}

	go func() {
		_ = srv.Serve(pc)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})

	u := &url.URL{
		Scheme: "h3",
		User:   url.UserPassword(expectedUser, expectedPass),
		Host:   pc.LocalAddr().String(),
	}
	return u.String()
}

func TestRelay_H3Upstream(t *testing.T) {
	upstreamURL := startMockH3Upstream(t, "alice", "s3cr3t")

	cfg, err := ParseUpstream(upstreamURL, true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()
	localProxyURL, _ := url.Parse(localProxy.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(localProxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

	// Plain HTTP over h3 upstream
	resp, err := client.Get("http://example.internal/h3")
	if err != nil {
		t.Fatalf("plain HTTP over h3 upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "h3-http-ok" || resp.Header.Get("X-Proto") != "HTTP/3.0" {
		t.Fatalf("unexpected response: body=%q proto=%q", string(body), resp.Header.Get("X-Proto"))
	}

	// HTTPS CONNECT tunnel over h3 upstream
	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-over-h3-connect")
	}))
	defer targetTLS.Close()

	resp2, err := client.Get(targetTLS.URL + "/tunnel")
	if err != nil {
		t.Fatalf("HTTPS CONNECT over h3 upstream failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "hello-over-h3-connect" {
		t.Fatalf("unexpected CONNECT body: %q", string(body2))
	}
}

type detailedMatcherFunc func(string) (bool, string, error)

func (f detailedMatcherFunc) ShouldProxy(host string) (bool, error) {
	ok, _, err := f(host)
	return ok, err
}

func (f detailedMatcherFunc) MatchRoute(host string) (bool, string, error) {
	return f(host)
}

func TestDomainMatcher_MatchWithRule(t *testing.T) {
	m := NewRuleMatcher(
		[]string{"direct.example.com"},
		[]string{"custom.example.com"},
		[]string{"gfw.example.com"},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		[]netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")},
		[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	)

	cases := []struct {
		host     string
		wantOK   bool
		wantRule string
	}{
		{"sub.direct.example.com:443", false, RuleNoProxy},
		{"api.custom.example.com:443", true, RuleCustom},
		{"www.gfw.example.com:443", true, RuleGFWList},
		{"other.example.org:443", false, RuleDefault},
		{"10.1.2.3:80", false, RuleNoProxy},
		{"172.16.5.6:443", true, RuleCustom},
		{"198.51.100.42:443", true, RuleGFWList},
		{"203.0.113.1:443", false, RuleDefault},
	}

	for _, tc := range cases {
		gotOK, gotRule := m.MatchWithRule(tc.host)
		if gotOK != tc.wantOK || gotRule != tc.wantRule {
			t.Errorf("MatchWithRule(%q) = (%v, %q), want (%v, %q)", tc.host, gotOK, gotRule, tc.wantOK, tc.wantRule)
		}
	}
}

func TestRelay_StructuredZapAccessLogs(t *testing.T) {
	_, upstreamURL := startMockHTTPSUpstream(t, "alice", "s3cr3t")

	directTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-ok")
	}))
	defer directTarget.Close()

	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-tunnel-ok")
	}))
	defer tlsTarget.Close()

	core, logs := observer.New(zapcore.DebugLevel)
	logger := zap.New(core)

	cfg, err := ParseUpstream(upstreamURL, true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg,
		WithLogger(logger),
		WithMatcher(detailedMatcherFunc(func(host string) (bool, string, error) {
			switch extractHost(host) {
			case "upstream.example":
				return true, RuleCustom, nil
			case "127.0.0.1":
				if strings.HasSuffix(host, ":"+strings.Split(tlsTarget.Listener.Addr().String(), ":")[1]) {
					return true, RuleGFWList, nil
				}
				return false, RuleNoProxy, nil
			default:
				return false, RuleDefault, nil
			}
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()
	localProxyURL, _ := url.Parse(localProxy.URL)

	tr := &http.Transport{
		Proxy: http.ProxyURL(localProxyURL),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}
	client := &http.Client{Transport: tr}

	// 1. Upstream plain HTTP
	resp, err := client.Get("http://upstream.example/hello")
	if err != nil {
		t.Fatalf("upstream GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// 2. Direct plain HTTP
	respDirect, err := client.Get(directTarget.URL + "/direct")
	if err != nil {
		t.Fatalf("direct GET failed: %v", err)
	}
	_, _ = io.ReadAll(respDirect.Body)
	respDirect.Body.Close()

	// 3. Upstream CONNECT tunnel
	respTLS, err := client.Get(tlsTarget.URL + "/secure")
	if err != nil {
		t.Fatalf("CONNECT GET failed: %v", err)
	}
	_, _ = io.ReadAll(respTLS.Body)
	respTLS.Body.Close()
	tr.CloseIdleConnections()

	// Wait briefly for the CONNECT tunnel goroutine to finish logging.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if logs.FilterMessage("proxy request").Len() >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	openLogs := logs.FilterMessage("connect open").All()
	if len(openLogs) != 1 {
		t.Fatalf("expected 1 connect open debug log, got %d", len(openLogs))
	}
	if openLogs[0].Level != zapcore.DebugLevel {
		t.Fatalf("connect open level = %v, want debug", openLogs[0].Level)
	}

	reqLogs := logs.FilterMessage("proxy request").All()
	if len(reqLogs) != 3 {
		t.Fatalf("expected 3 proxy request logs, got %d", len(reqLogs))
	}

	// Check upstream HTTP log
	f0 := reqLogs[0].ContextMap()
	if f0["method"] != "GET" || f0["route"] != "upstream" || f0["proto"] != "h1" || f0["rule"] != RuleCustom || f0["status"] != int64(200) {
		t.Fatalf("unexpected upstream HTTP log fields: %+v", f0)
	}
	if rx, _ := f0["rx"].(int64); rx != int64(len("ok-from-upstream")) {
		t.Fatalf("upstream HTTP rx = %v, want %d", f0["rx"], len("ok-from-upstream"))
	}

	// Check direct HTTP log
	f1 := reqLogs[1].ContextMap()
	if f1["method"] != "GET" || f1["route"] != "direct" || f1["proto"] != "direct" || f1["rule"] != RuleNoProxy || f1["status"] != int64(200) {
		t.Fatalf("unexpected direct HTTP log fields: %+v", f1)
	}

	// Check CONNECT tunnel log
	f2 := reqLogs[2].ContextMap()
	if f2["method"] != "CONNECT" || f2["route"] != "upstream" || f2["proto"] != "h1" || f2["rule"] != RuleGFWList || f2["status"] != int64(200) {
		t.Fatalf("unexpected CONNECT log fields: %+v", f2)
	}
	if tx, _ := f2["tx"].(int64); tx <= 0 {
		t.Fatalf("expected positive CONNECT tx bytes, got %v", f2["tx"])
	}
	if rx, _ := f2["rx"].(int64); rx <= 0 {
		t.Fatalf("expected positive CONNECT rx bytes, got %v", f2["rx"])
	}
}

func TestRelay_HTTP1ConnectChunkedResponseDoesNotHang(t *testing.T) {
	// Target echo TCP server behind the CONNECT tunnel.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock Caddy-like HTTP/1.1 TLS upstream proxy that includes
	// "Transfer-Encoding: chunked" on its 200 OK CONNECT response.
	cert := generateSelfSignedCert(t)
	upLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				target, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				// Replicate Caddy forward_proxy HTTP/1.1 CONNECT response header.
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
				var cr io.Reader = conn
				if br.Buffered() > 0 {
					cr = io.MultiReader(br, conn)
				}
				relayBidirectional(conn, cr, target, target)
			}(c)
		}
	}()

	cfg, err := ParseUpstreamWithProtocol("https://"+upLn.Addr().String(), "h1", true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()

	proxyAddr := strings.TrimPrefix(localProxy.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoLn.Addr().String(), echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT failed or hung: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	if _, err := io.WriteString(conn, "ping-through-chunked-connect\n"); err != nil {
		t.Fatal(err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read echo failed: %v", err)
	}
	if line != "ping-through-chunked-connect\n" {
		t.Fatalf("echo = %q, want ping-through-chunked-connect\\n", line)
	}
}

func TestRelay_H2StreamErrorAndConcurrentColdStartDoNotKillTunnels(t *testing.T) {
	upstreamURL := startMockH2Upstream(t, "alice", "s3cr3t")

	// Echo server for long-lived tunnel verification.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Closed port to force upstream 502 on CONNECT.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cfg, err := ParseUpstreamWithProtocol(upstreamURL, "auto", true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	localProxy := httptest.NewServer(relay)
	defer localProxy.Close()
	defer localProxy.CloseClientConnections()
	proxyAddr := strings.TrimPrefix(localProxy.URL, "http://")

	openConnect := func(target string) (net.Conn, *bufio.Reader, int, error) {
		c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			return nil, nil, 0, err
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			_ = c.Close()
			return nil, nil, 0, err
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = c.Close()
			return nil, nil, 0, err
		}
		return c, br, resp.StatusCode, nil
	}

	// 1. Concurrent cold-start burst on ProtocolAuto must not kill sibling tunnels.
	const burst = 10
	type openTunnel struct {
		c  net.Conn
		br *bufio.Reader
	}
	tunnels := make([]openTunnel, burst)
	var wg sync.WaitGroup
	errCh := make(chan error, burst)
	for i := range burst {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, br, status, err := openConnect(echoLn.Addr().String())
			if err != nil {
				errCh <- fmt.Errorf("tunnel %d open: %w", idx, err)
				return
			}
			if status != http.StatusOK {
				_ = c.Close()
				errCh <- fmt.Errorf("tunnel %d status = %d", idx, status)
				return
			}
			msg := fmt.Sprintf("hello-%d\n", idx)
			if _, err := io.WriteString(c, msg); err != nil {
				_ = c.Close()
				errCh <- fmt.Errorf("tunnel %d write: %w", idx, err)
				return
			}
			got, err := br.ReadString('\n')
			if err != nil || got != msg {
				_ = c.Close()
				errCh <- fmt.Errorf("tunnel %d echo = %q err=%v", idx, got, err)
				return
			}
			tunnels[idx] = openTunnel{c: c, br: br}
		}(i)
	}
	wg.Wait()
	close(errCh)
	defer func() {
		for _, tun := range tunnels {
			if tun.c != nil {
				_ = tun.c.Close()
			}
		}
	}()
	for err := range errCh {
		t.Fatalf("concurrent cold-start H2 tunnel failed: %v", err)
	}

	// 2. Trigger an upstream 502 CONNECT error on a separate stream.
	cFail, _, status, err := openConnect(deadAddr)
	if err != nil {
		t.Fatalf("dead target CONNECT transport err: %v", err)
	}
	_ = cFail.Close()
	if status != http.StatusBadGateway {
		t.Fatalf("dead target status = %d, want 502", status)
	}

	// 3. Trigger a client-canceled CONNECT request.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodConnect, "http://"+echoLn.Addr().String(), nil).WithContext(cancelCtx)
	req.Host = echoLn.Addr().String()
	rec := httptest.NewRecorder()
	relay.ServeHTTP(rec, req)

	// 4. All previously opened tunnels MUST STILL BE ALIVE and passing traffic.
	for i, tun := range tunnels {
		msg := fmt.Sprintf("still-alive-%d\n", i)
		if _, err := io.WriteString(tun.c, msg); err != nil {
			t.Fatalf("tunnel %d killed after sibling error (write): %v", i, err)
		}
		got, err := tun.br.ReadString('\n')
		if err != nil || got != msg {
			t.Fatalf("tunnel %d killed after sibling error (read): got=%q err=%v", i, got, err)
		}
	}
}

func TestDialRace_BypassesDeadIPAndClosesLosingConns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	deadCanceled := make(chan struct{}, 1)
	slowClosed := make(chan struct{}, 1)

	start := time.Now()
	conn, err := dialRace(ctx, []string{"dead-ip:23128", "fast-ip:23128", "slow-ip:23128"}, func(c context.Context, addr string) (net.Conn, error) {
		switch addr {
		case "dead-ip:23128":
			<-c.Done()
			deadCanceled <- struct{}{}
			return nil, c.Err()
		case "fast-ip:23128":
			time.Sleep(10 * time.Millisecond)
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		case "slow-ip:23128":
			time.Sleep(60 * time.Millisecond)
			a, b := net.Pipe()
			go func() {
				buf := make([]byte, 1)
				_, _ = b.Read(buf)
				slowClosed <- struct{}{}
				_ = b.Close()
			}()
			return a, nil
		default:
			return nil, fmt.Errorf("unexpected addr %s", addr)
		}
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialRace failed: %v", err)
	}
	defer conn.Close()

	if elapsed > 300*time.Millisecond {
		t.Fatalf("dialRace took too long (%v); dead IP was not bypassed", elapsed)
	}

	select {
	case <-deadCanceled:
	case <-time.After(time.Second):
		t.Fatal("expected dead-ip dial context to be canceled after fast-ip won")
	}

	select {
	case <-slowClosed:
	case <-time.After(time.Second):
		t.Fatal("expected losing slow-ip connection to be closed cleanly")
	}
}
