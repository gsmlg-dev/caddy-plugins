package proxyserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProxyClientServesPACFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	var connections atomic.Int32
	upstream := countProxyConnections(t, &connections, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("sent local request upstream: %s", r.RequestURI)
	})
	c := Client{Upstream: upstream.URL}
	if err := c.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer c.Cleanup()
	for _, tc := range []struct{ path, contentType, prefix, rule string }{
		{"/pac", "application/x-ns-proxy-autoconfig", "var proxy = 'PROXY 127.0.0.1:3128';", "function FindProxyForURL"},
		{"/auto-proxy?rev=1", "text/plain; charset=utf-8", "[AutoProxy 0.2.9]", "\n||youtube.com\n"},
		{"/yellow-dogxy", "text/plain; charset=utf-8", "[YellowDogxy Conditions]", "\nSuffix: youtube.com\n"},
	} {
		t.Run(strings.TrimPrefix(tc.path, "/"), func(t *testing.T) {
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				return errors.New("local file fell through to the next handler")
			})
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.Host = "localhost:3128"
			r.RemoteAddr = "192.0.2.1:1234"
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			w := httptest.NewRecorder()
			err := c.ServeHTTP(w, r, next)
			var denied caddyhttp.HandlerError
			if !errors.As(err, &denied) || denied.StatusCode != http.StatusForbidden || w.Body.Len() != 0 {
				t.Fatalf("untrusted peer received %d bytes, error %v", w.Body.Len(), err)
			}
			r.RemoteAddr = "127.0.0.1:1234"
			w = httptest.NewRecorder()
			if err := c.ServeHTTP(w, r, next); err != nil {
				t.Fatal(err)
			}
			body := w.Body.String()
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != tc.contentType ||
				w.Header().Get("Content-Length") != strconv.Itoa(len(body)) ||
				!strings.HasPrefix(body, tc.prefix) || !strings.Contains(body, tc.rule) {
				t.Fatalf("unexpected response: status %d, headers %v, body %.100q", w.Code, w.Header(), body)
			}
			r.Method = http.MethodHead
			head := httptest.NewRecorder()
			if err := c.ServeHTTP(head, r, next); err != nil || head.Code != http.StatusOK ||
				head.Header().Get("Content-Type") != tc.contentType || head.Header().Get("Content-Length") != strconv.Itoa(len(body)) || head.Body.Len() != 0 {
				t.Fatalf("unexpected HEAD response: status %d, headers %v, body length %d, error %v", head.Code, head.Header(), head.Body.Len(), err)
			}
		})
	}
	if connections.Load() != 0 {
		t.Fatalf("local downloads opened %d upstream connections", connections.Load())
	}
}

func TestProxyClientPACAdvertisedAddress(t *testing.T) {
	c := Client{
		Upstream:       "http://proxy.example.test",
		TrustedClients: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	if err := c.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Cleanup() })
	for _, local := range []string{"192.0.2.1:8080", "[2001:db8::1]:3129", "192.0.2.1:8080"} {
		t.Run(local, func(t *testing.T) {
			t.Parallel()
			addr := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local))
			ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, addr)
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/pac", nil)
			r.RemoteAddr = "192.0.2.10:1234"
			r.Host = "unrelated.example:9999"
			w := httptest.NewRecorder()
			if err := c.ServeHTTP(w, r, nil); err != nil || !strings.HasPrefix(w.Body.String(), "var proxy = 'PROXY "+local+"';") {
				t.Fatalf("listener %s: got %.100q, error %v", local, w.Body.String(), err)
			}
		})
	}
}

func TestProxyClientPACAndForwardingShareRules(t *testing.T) {
	t.Chdir(t.TempDir())
	for path, data := range map[string]string{"base": "||base.example\n", "extra": "127.0.0.1/32\nextra.example\n"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	server := func(route string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Route", route)
			w.Header().Set("X-Path", r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(s.Close)
		return s
	}
	upstream, origin := server("upstream"), server("direct")
	for _, routing := range []bool{false, true} {
		c := Client{Upstream: upstream.URL, PACRouting: routing, GFWList: "base", Domains: "extra", NoProxy: "direct"}
		if err := c.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		defer c.Cleanup()
		for _, bypass := range []bool{false, true} {
			if bypass {
				if err := os.WriteFile("direct", []byte("127.0.0.1/32\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/yellow-dogxy", nil)
			r.RemoteAddr = "127.0.0.1:1234"
			if err := c.ServeHTTP(w, r, nil); err != nil {
				t.Fatal(err)
			}
			body := w.Body.String()
			if !strings.Contains(body, "Suffix: base.example\n") || !strings.Contains(body, "Suffix: extra.example\n") ||
				!strings.Contains(body, "\nIp: 127.0.0.1/32\n") || strings.Contains(body, "!Ip: 127.0.0.1/32\n") != bypass {
				t.Fatalf("unexpected rule list: %s", body)
			}
			wantRoute := "upstream"
			if routing && bypass {
				wantRoute = "direct"
			}
			for _, path := range []string{"/pac", "/auto-proxy", "/yellow-dogxy"} {
				req := httptest.NewRequest(http.MethodGet, origin.URL+path, nil)
				req.RemoteAddr = r.RemoteAddr
				rec := httptest.NewRecorder()
				if err := c.ServeHTTP(rec, req, nil); err != nil || rec.Code != http.StatusNoContent ||
					rec.Header().Get("X-Route") != wantRoute || rec.Header().Get("X-Path") != path {
					t.Fatalf("expected %s via %s: status %d, headers %v, error %v", path, wantRoute, rec.Code, rec.Header(), err)
				}
			}
		}
		if err := os.Remove("direct"); err != nil {
			t.Fatal(err)
		}
	}
}
