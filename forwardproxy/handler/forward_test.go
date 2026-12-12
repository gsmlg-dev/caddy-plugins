package handler

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func testHandler(t *testing.T) *Handler {
	t.Helper()
	h := &Handler{
		Domain: "proxy.example.test", Username: "test", Password: "test",
		Protocols: []string{"h1", "h2", "h3"},
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Cleanup() })
	return h
}

func authorizedRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.TLS = &tls.ConnectionState{ServerName: "proxy.example.test"}
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("test:test")))
	return r
}

func TestForwardHTTPOriginAndAbsoluteForm(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "payload" || r.Method != "POST" || r.Host != "origin.test:80" ||
			r.RequestURI != "/file%2Fpart?q=a%2Fb&raw=x;y" || r.Header.Get("Authorization") != "Bearer origin" {
			t.Error("method, authority, raw URI, origin authorization or request body changed")
		}
		for _, key := range []string{"Proxy-Authorization", "Proxy-Target-Scheme", "Proxy-Tunnel-Framing", "Proxy-Connection", "X-Private", "X-Forwarded-For"} {
			if r.Header.Get(key) != "" {
				t.Errorf("%s was sent to the origin", key)
			}
		}
		w.Header().Set("Connection", "X-Hop")
		w.Header().Set("X-Hop", "private")
		w.Header().Set("Proxy-Authenticate", "unused")
		w.Header().Set("X-Origin", "yes")
		w.Header().Set("Trailer", "X-Finished")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "received")
		w.Header().Set("X-Finished", "yes")
	}))
	defer origin.Close()

	h := testHandler(t)
	h.egress.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host != "origin.test" {
			t.Errorf("unexpected lookup for %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	h.egress.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "1.1.1.1:80" {
			t.Errorf("unexpected dial address %q", address)
		}
		return new(net.Dialer).DialContext(ctx, network, origin.Listener.Addr().String())
	}
	for _, major := range []int{1, 2, 3} {
		target := "/file%2Fpart?q=a%2Fb&raw=x;y"
		if major == 1 {
			target = "http://origin.test:80" + target
		}
		r := authorizedRequest(http.MethodPost, target, strings.NewReader("payload"))
		r.Host = "origin.test:80"
		r.ProtoMajor = major
		if major >= 2 {
			r.Header.Set("Proxy-Target-Scheme", "http")
		}
		r.Header.Set("Proxy-Tunnel-Framing", "chunked")
		r.Header.Set("Connection", "X-Private")
		r.Header.Set("X-Private", "private")
		r.Header.Set("Proxy-Connection", "keep-alive")
		r.Header.Set("Authorization", "Bearer origin")
		r.Header.Set("X-Forwarded-For", "untrusted")
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, r, nil); err != nil {
			t.Fatal(err)
		}
		resp := rec.Result()
		resp.Body.Close()
		if rec.Code != 201 || rec.Body.String() != "received" || resp.Header.Get("X-Origin") != "yes" ||
			resp.Header.Get("X-Hop") != "" || resp.Header.Get("Proxy-Authenticate") != "" || resp.Trailer.Get("X-Finished") != "yes" {
			t.Errorf("HTTP/%d: unexpected response, headers or trailers", major)
		}
		if r.Header.Get("Proxy-Authorization") == "" || r.Header.Get("X-Private") == "" || r.URL.String() != target {
			t.Error("incoming request was modified")
		}
	}
}

func TestForwardProxyDestinationErrors(t *testing.T) {
	h := testHandler(t)
	h.egress.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "blocked.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("unreachable")
	}
	for _, tc := range []struct {
		method, target string
		want           int
	}{
		{"GET", "http://blocked.test/", 403},
		{"GET", "http://origin.test:25/", 403},
		{"GET", "ftp://origin.test/", 400},
		{"GET", "https://origin.test/", 400},
		{"GET", "http://origin.test/", 502},
		{"CONNECT", "blocked.test:443", 403},
		{"CONNECT", "origin.test:25", 403},
		{"CONNECT", "origin.test", 400},
		{"CONNECT", "origin.test:443", 502},
	} {
		r := authorizedRequest(tc.method, tc.target, nil)
		err := h.ServeHTTP(httptest.NewRecorder(), r, nil)
		var status caddyhttp.HandlerError
		if !errors.As(err, &status) || status.StatusCode != tc.want {
			t.Errorf("%s %s: got %v, want %d", tc.method, tc.target, err, tc.want)
		}
	}
}

func TestForwardProxyOwnSite(t *testing.T) {
	h := testHandler(t)
	r := authorizedRequest("GET", "https://proxy.example.test/", nil)
	rec := httptest.NewRecorder()
	r.Header.Set("Proxy-Target-Scheme", "http")
	r.Header.Set("Proxy-Tunnel-Framing", "chunked")
	r = caddyhttp.PrepareRequest(r, caddy.NewReplacer(), rec, nil)
	err := h.ServeHTTP(rec, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, site *http.Request) error {
		repl := site.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		for _, k := range []string{"Proxy-Authorization", "Proxy-Target-Scheme", "Proxy-Tunnel-Framing"} {
			if site.Header.Get(k) != "" || repl.ReplaceAll("{http.request.header."+k+"}", "") != "" {
				t.Errorf("%s reached the site", k)
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}))
	if err != nil || rec.Code != http.StatusNoContent {
		t.Fatalf("expected site handler, got HTTP %d, err %v", rec.Code, err)
	}
}

// Both HTTP parsers discard :scheme before calling the handler. Exercise
// actual wire requests instead of constructing a URL that retains it.
func TestForwardHTTPRequiresExplicitScheme(t *testing.T) {
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			h := testHandler(t)
			h.sni = "example.com"
			h.egress.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			endpoint, transport := streamEndpoint(t, proto, func(w http.ResponseWriter, r *http.Request) {
				err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
					w.WriteHeader(http.StatusNotFound)
					return nil
				}))
				var he caddyhttp.HandlerError
				if errors.As(err, &he) {
					w.WriteHeader(he.StatusCode)
				} else if err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for _, tc := range []struct {
				schemes []string
				want    int
			}{
				{nil, 400}, {[]string{"https"}, 400}, {[]string{"http", "http"}, 400}, {[]string{"http, https"}, 400},
				// Only the unambiguous opt-in is allowed to reach the destination policy.
				{[]string{"http"}, 403},
			} {
				req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"/path", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = "origin.test"
				req.Header = authorizedRequest("GET", "/", nil).Header
				for _, v := range tc.schemes {
					req.Header.Add("Proxy-Target-Scheme", v)
				}
				resp, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != tc.want || resp.TLS.NegotiatedProtocol != proto {
					t.Errorf("%s with %v: got %d via %s, want %d", req.URL.Scheme, tc.schemes, resp.StatusCode, resp.Proto, tc.want)
				}
			}
		})
	}
}
