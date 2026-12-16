package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// This fixture checks the proxy's delegation contract without adding a
// SecretHub dependency. The assembled-distribution checks exercise its real
// module and Agent socket protocol.
type fixtureSecretHubAuth struct {
	Mode    string         `json:"mode"`
	Socket  string         `json:"socket"`
	Realm   string         `json:"realm,omitempty"`
	Timeout caddy.Duration `json:"timeout,omitempty"`
}

func (fixtureSecretHubAuth) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.secrethub_http_auth", New: func() caddy.Module { return new(fixtureSecretHubAuth) }}
}
func (m *fixtureSecretHubAuth) Provision(caddy.Context) error {
	if m.Mode != "proxy" || m.Socket != "/run/secrethub-credentials/test.sock" || m.Realm != "fixture" || m.Timeout != caddy.Duration(2*time.Second) {
		return errors.New("invalid delegated authentication config")
	}
	return nil
}
func (m *fixtureSecretHubAuth) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	switch r.Header.Get("Proxy-Authorization") {
	case "Basic fixture-allow":
		r.Header.Del("Proxy-Authorization")
		return next.ServeHTTP(w, r)
	case "Basic fixture-unavailable":
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.Header().Set("Proxy-Authenticate", `Basic realm="fixture"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
	}
	return nil
}

var registerFixture sync.Once

func delegatedHandler(t *testing.T) *Handler {
	t.Helper()
	registerFixture.Do(func() { caddy.RegisterModule(fixtureSecretHubAuth{}) })
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	h := &Handler{Domain: "proxy.example.test", Protocols: []string{"h1", "h2", "h3"}, SecretHubAuth: &SecretHubAuth{Socket: "/run/secrethub-credentials/test.sock", Realm: "fixture", Timeout: caddy.Duration(2 * time.Second)}}
	if err := h.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Cleanup() })
	return h
}
func TestSecretHubRequiresRegisteredModule(t *testing.T) {
	const marker = "FORWARDPROXY_TEST_MISSING_MODULE"
	if os.Getenv(marker) == "1" {
		h := &Handler{Domain: "proxy.example.test", SecretHubAuth: &SecretHubAuth{Socket: "/run/secrethub-credentials/test.sock"}}
		if err := h.Provision(caddy.Context{}); err == nil || !strings.Contains(err.Error(), "unknown module") {
			t.Fatalf("missing module accepted: %v", err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecretHubRequiresRegisteredModule$")
	cmd.Env = append(os.Environ(), marker+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("missing-module fixture: %v\n%s", err, out)
	}
}
func TestSecretHubRejectsMixedOrInvalidJSONConfiguration(t *testing.T) {
	for _, extra := range []string{`"accounts":[{"username":"a","password":"b"}]`, `"username":"a"`, `"password":"b"`} {
		h := delegatedHandler(t)
		if err := json.Unmarshal([]byte("{"+extra+"}"), h); err != nil {
			t.Fatal(err)
		}
		if err := h.Provision(caddy.Context{}); err == nil {
			t.Fatal("accepted static credentials with SecretHub")
		}
	}
	h := delegatedHandler(t)
	h.SecretHubAuth.Socket = "invalid"
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err == nil {
		t.Fatal("accepted rejected SecretHub module config")
	}
}
func TestSecretHubRoutingAndAuthenticationBeforeDial(t *testing.T) {
	h := delegatedHandler(t)
	var dials atomic.Int32
	h.egress.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error { w.WriteHeader(204); return nil })
	for _, major := range []int{1, 2, 3} {
		for _, method := range []string{"GET", "CONNECT"} {
			target := "http://192.0.2.1/"
			if method == "CONNECT" {
				target = "192.0.2.1:443"
			}
			for _, credential := range []string{"", "Basic invalid", "Basic fixture-unavailable"} {
				r := authorizedRequest(method, target, nil)
				r.ProtoMajor = major
				r.Header.Set("Proxy-Authorization", credential)
				rec := httptest.NewRecorder()
				if err := h.ServeHTTP(rec, r, next); err != nil {
					t.Fatal(err)
				}
				want := 407
				if credential == "Basic fixture-unavailable" {
					want = 503
				}
				if rec.Code != want {
					t.Fatalf("HTTP/%d %s got %d want %d", major, method, rec.Code, want)
				}
				if want == 407 && rec.Header().Get("Proxy-Authenticate") == "" {
					t.Fatal("missing proxy challenge")
				}
			}
		}
	}
	if dials.Load() != 0 {
		t.Fatal("authentication rejection reached egress")
	}
	for _, sni := range []string{"", "another.example.test"} {
		r := authorizedRequest("GET", "http://192.0.2.1/", nil)
		r.TLS = &tls.ConnectionState{ServerName: sni}
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, r, next); err != nil || rec.Code != 204 {
			t.Fatalf("non-proxy SNI %q: %d %v", sni, rec.Code, err)
		}
	}
	h.versions = map[int]bool{2: true}
	r := authorizedRequest("CONNECT", "192.0.2.1:443", nil)
	r.ProtoMajor = 1
	var he caddyhttp.HandlerError
	if err := h.ServeHTTP(httptest.NewRecorder(), r, next); !errors.As(err, &he) || he.StatusCode != 505 {
		t.Fatalf("protocol routing: %v", err)
	}
	h.authenticator = nil
	r.ProtoMajor = 2
	if err := h.ServeHTTP(httptest.NewRecorder(), r, next); !errors.As(err, &he) || he.StatusCode != 503 {
		t.Fatalf("unprovisioned delegate: %v", err)
	}
}
func TestSecretHubForwardHTTPPreservesOriginAuthorization(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer origin" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("origin credentials changed or proxy credentials leaked")
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "origin response")
	}))
	defer origin.Close()
	h := delegatedHandler(t)
	h.egress.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, origin.Listener.Addr().String())
	}
	for _, major := range []int{1, 2, 3} {
		target := "http://192.0.2.1/resource"
		if major > 1 {
			target = "/resource"
		}
		r := authorizedRequest("GET", target, nil)
		r.ProtoMajor = major
		r.Host = "192.0.2.1"
		r.Header.Set("Proxy-Authorization", "Basic fixture-allow")
		r.Header.Set("Authorization", "Bearer origin")
		if major > 1 {
			r.Header.Set("Proxy-Target-Scheme", "http")
		}
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, r, nil); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 201 || rec.Body.String() != "origin response" {
			t.Fatalf("HTTP/%d did not forward", major)
		}
	}
	if requests.Load() != 3 {
		t.Fatal("missing origin requests")
	}
}

func TestSecretHubConnectTransports(t *testing.T) {
	for _, protocol := range []string{"h1", "h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			h := delegatedHandler(t)
			h.sni = "example.com"
			upstream, origin := tunnelTCPPair(t)
			var dials atomic.Int32
			h.egress.dial = func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return upstream, nil }
			done := make(chan error, 1)
			callback := func(w http.ResponseWriter, r *http.Request) {
				if protocol == "h1" {
					r.TLS = &tls.ConnectionState{ServerName: "example.com"}
				}
				err := h.ServeHTTP(w, r, nil)
				var status caddyhttp.HandlerError
				if errors.As(err, &status) {
					w.WriteHeader(status.StatusCode)
				}
				done <- err
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if protocol == "h1" {
				server := httptest.NewServer(http.HandlerFunc(callback))
				defer server.Close()
				conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				_, err = io.WriteString(conn, "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\nProxy-Authorization: Basic fixture-allow\r\n\r\nping")
				if err != nil {
					t.Fatal(err)
				}
				readTunnelData(t, conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				readTunnelData(t, origin, "ping")
				_, _ = io.WriteString(origin, "pong")
				readTunnelData(t, conn, "pong")
				_ = conn.(*net.TCPConn).CloseWrite()
				_ = origin.Close()
			} else {
				endpoint, transport := streamEndpoint(t, protocol, callback)
				reader, writer := io.Pipe()
				defer writer.Close()
				req, err := http.NewRequestWithContext(ctx, "CONNECT", endpoint, reader)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = "192.0.2.1:443"
				req.Header.Set("Proxy-Authorization", "Basic fixture-allow")
				resp, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 || resp.TLS.NegotiatedProtocol != protocol {
					t.Fatalf("CONNECT %d %s", resp.StatusCode, resp.Proto)
				}
				_, _ = io.WriteString(writer, "ping")
				readTunnelData(t, origin, "ping")
				_, _ = io.WriteString(origin, "pong")
				readTunnelData(t, resp.Body, "pong")
				_ = writer.Close()
				_ = origin.Close()
				_, _ = io.Copy(io.Discard, resp.Body)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("CONNECT did not finish")
			}
			if dials.Load() != 1 {
				t.Fatalf("expected one authorized dial, got %d", dials.Load())
			}
		})
	}
}

func TestSecretHubRetainsDestinationPolicy(t *testing.T) {
	h := delegatedHandler(t)
	h.egress.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("restricted destination reached dialer")
		return nil, nil
	}
	for _, tc := range []struct{ method, target string }{{"GET", "http://127.0.0.1/"}, {"GET", "http://192.0.2.1:22/"}, {"CONNECT", "127.0.0.1:443"}, {"CONNECT", "192.0.2.1:22"}} {
		r := authorizedRequest(tc.method, tc.target, nil)
		r.Header.Set("Proxy-Authorization", "Basic fixture-allow")
		var status caddyhttp.HandlerError
		if err := h.ServeHTTP(httptest.NewRecorder(), r, nil); !errors.As(err, &status) || status.StatusCode != 403 {
			t.Fatalf("destination %s %s: %v", tc.method, tc.target, err)
		}
	}
}
