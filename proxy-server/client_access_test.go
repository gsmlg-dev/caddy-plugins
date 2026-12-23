package proxyserver

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProxyClientRejectsInvalidTrustedClients(t *testing.T) {
	adapter := caddyconfig.GetAdapter("caddyfile")
	for _, args := range []string{
		"", "localhost", "192.0.2.1", "192.0.2.0/33", "::1/129", "10.0.0.0/8 invalid",
		"0.0.0.0/0", "::/0", "::ffff:0:0/96", "::ffff:0:0/95", "192.0.2.1/24", "fd00::2/64",
		"192.0.2.0/24\n trusted_clients ::1/128",
	} {
		input := "http://:3128 {\n proxy_client {\n upstream http://proxy.example.test\n trusted_clients " + args + "\n }\n}"
		if _, _, err := adapter.Adapt([]byte(input), nil); err == nil {
			t.Errorf("adapted invalid trusted_clients %q", args)
		}
	}
	for _, list := range []string{
		`[]`, `[""]`, `[null]`, `["localhost"]`, `["192.0.2.1"]`, `["192.0.2.0/24","::/129"]`,
		`["0.0.0.0/0"]`, `["::/0"]`, `["::ffff:0:0/96"]`, `["::ffff:0:0/95"]`, `["10.1.0.0/8"]`, `["fd00::2/64"]`,
	} {
		c := Client{Upstream: "http://proxy.example.test"}
		err := json.Unmarshal([]byte(`{"trusted_clients":`+list+`}`), &c)
		if err == nil && c.Provision(caddy.Context{}) == nil {
			c.Cleanup()
			t.Errorf("accepted invalid trusted_clients %s", list)
		}
	}
}

func TestProxyClientPeerPolicy(t *testing.T) {
	for _, tc := range []struct {
		config string
		allow  []string
		deny   []string
	}{
		{`{}`, []string{"127.1.2.3:123", "[::1]:123", "[::ffff:127.0.0.1]:123"}, []string{"10.1.2.3:123", "[fd00::1]:123"}},
		{`{"trusted_clients":["192.0.2.0/24","2001:db8:4::/64"]}`,
			[]string{"192.0.2.9:123", "[::ffff:192.0.2.9]:123", "[2001:db8:4::1]:123"},
			[]string{"127.0.0.1:123", "[::1]:123", "[::ffff:192.0.3.1]:123", "[2001:db8:5::1]:123", "192.0.2.9", "bad:123"}},
		{`{"trusted_clients":["127.0.0.0/8","::1/128","::ffff:192.0.2.7/128"]}`,
			[]string{"127.0.0.1:123", "[::1]:123", "192.0.2.7:123"}, []string{"192.0.2.8:123"}},
	} {
		c := Client{Upstream: "http://proxy.example.test"}
		if err := json.Unmarshal([]byte(tc.config), &c); err != nil {
			t.Fatal(err)
		}
		if err := c.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		defer c.Cleanup()
		for _, peer := range tc.allow {
			if !c.trustedPeer(peer) {
				t.Errorf("%s denied %s", tc.config, peer)
			}
		}
		for _, peer := range tc.deny {
			if c.trustedPeer(peer) {
				t.Errorf("%s allowed %s", tc.config, peer)
			}
		}
	}
}

func TestProxyClientLeavesOriginRequestsAlone(t *testing.T) {
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
	for _, tc := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/proxy.pac"}, {"GET", "/pac/"}, {"GET", "/auto-proxy/"},
		{"GET", "/other/yellow-dogxy"}, {"POST", "/pac"}, {"PUT", "/auto-proxy"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = "192.0.2.4:8080"
		w := httptest.NewRecorder()
		if err := new(Client).ServeHTTP(w, r, next); err != nil || w.Code != http.StatusNoContent {
			t.Errorf("%s %s did not reach the next handler: status %d, error %v", tc.method, tc.path, w.Code, err)
		}
	}
}

func TestProxyClientPeerRouting(t *testing.T) {
	dir := t.TempDir()
	domains := filepath.Join(dir, "domains")
	empty := filepath.Join(dir, "empty")
	for path, content := range map[string]string{domains: "127.0.0.1/32\n::1/128\n", empty: ""} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, route := range []string{"upstream", "pac-upstream", "pac-direct"} {
		for _, method := range []string{http.MethodGet, http.MethodConnect} {
			t.Run(route+"/"+method, func(t *testing.T) {
				client := Client{
					Username: "relay", Password: "test", PACRouting: route != "upstream",
					GFWList: empty, Domains: domains, NoProxy: empty,
					TrustedClients: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd42:4::/64")},
				}
				if route == "pac-direct" {
					client.NoProxy = domains
				}
				checkRelayPeers(t, client, method, route == "pac-direct")
			})
		}
	}
}

func checkRelayPeers(t *testing.T, config Client, method string, direct bool) {
	t.Helper()
	success, authFailure := http.StatusNoContent, http.StatusProxyAuthRequired
	if method == http.MethodConnect {
		success, authFailure = http.StatusOK, http.StatusBadGateway
	}
	var via, local int32 = 1, 0
	if direct {
		via, local = 0, 1
	}
	const v4, v6 = "10.20.1.2:4567", "[fd42:4::2]:4567"
	type peerCase struct {
		name, peer       string
		status           int
		upstream, target int32
		badAuth, offline bool
	}
	cases := []peerCase{
		{name: "ipv4", peer: v4, status: success, upstream: via, target: local},
		{name: "ipv6", peer: v6, status: success, upstream: via, target: local},
		{name: "mapped", peer: "[::ffff:10.20.1.2]:4567", status: success, upstream: via, target: local},
		{name: "deny-ipv4", peer: "10.21.1.2:4567", status: http.StatusForbidden},
		{name: "deny-ipv6", peer: "[fd42:5::2]:4567", status: http.StatusForbidden},
		{name: "deny-mapped", peer: "[::ffff:10.21.1.2]:4567", status: http.StatusForbidden},
	}
	if !direct {
		cases = append(cases,
			peerCase{name: "reject-auth", peer: v4, status: authFailure, upstream: 1, badAuth: true},
			peerCase{name: "unavailable", peer: v6, status: http.StatusBadGateway, offline: true},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var directConns, upstreamConns atomic.Int32
			target := countProxyConnections(t, &directConns, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Proxy-Authorization") != "" {
					t.Error("proxy credentials sent to direct destination")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			dest := target.Listener.Addr().String()
			upstream := countProxyConnections(t, &upstreamConns, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != method || r.Host != dest {
					t.Errorf("unexpected upstream request %s %s", r.Method, r.Host)
				}
				if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("relay:test")) {
					w.WriteHeader(http.StatusProxyAuthRequired)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			c := config
			c.Upstream = upstream.URL
			if tc.offline {
				upstream.Close()
			}
			if tc.badAuth {
				c.Password = "wrong"
			}
			if err := c.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			defer c.Cleanup()
			got := relayRequest(t, &c, tc.peer, method, dest, direct)
			if got != tc.status || directConns.Load() != tc.target || upstreamConns.Load() != tc.upstream {
				t.Fatalf("status, direct and upstream connections = %d, %d, %d; want %d, %d, %d", got, directConns.Load(), upstreamConns.Load(), tc.status, tc.target, tc.upstream)
			}
		})
	}
}

// Count TCP accepts, including connections that never send an HTTP request.
func countProxyConnections(t *testing.T, count *atomic.Int32, handle http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handle)
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			count.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func relayRequest(t *testing.T, c *Client, peer, method, target string, direct bool) int {
	t.Helper()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = peer
		if err := c.ServeHTTP(w, r, nil); err != nil {
			var status caddyhttp.HandlerError
			if !errors.As(err, &status) {
				t.Error(err)
				return
			}
			w.WriteHeader(status.StatusCode)
		}
	}))
	defer local.Close()
	conn, err := net.DialTimeout("tcp", local.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	path := target
	if method == http.MethodGet {
		path = "http://" + target + "/item"
	}
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nForwarded: for=10.20.1.2\r\nX-Forwarded-For: 10.20.1.2\r\nX-Real-IP: 10.20.1.2\r\nProxy-Authorization: Basic ignored\r\n\r\n", method, path, target)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if direct && method == http.MethodConnect && resp.StatusCode == http.StatusOK {
		if _, err := io.WriteString(conn, "GET /item HTTP/1.1\r\nHost: "+target+"\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		inner, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer inner.Body.Close()
		if inner.StatusCode != http.StatusNoContent {
			t.Fatalf("direct tunnel GET returned %d", inner.StatusCode)
		}
	}
	return resp.StatusCode
}
