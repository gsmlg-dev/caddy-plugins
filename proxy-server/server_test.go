package proxyserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProxyServerAdapter(t *testing.T) {
	const input = `https://:8443 {
	proxy_server proxy.example.test {
		basic_auth {env.RELAY_TEST_USER} {env.RELAY_TEST_PASSWORD}
		basic_auth second {env.RELAY_TEST_PASSWORD_TWO}
		ports 80 443 8080
		protocols h3 h2
		hide_ip true
		hide_via false
	}
}`
	t.Setenv("RELAY_TEST_PASSWORD", "only-at-runtime")
	adapter := caddyconfig.GetAdapter("caddyfile")
	config, _, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Handler string
							Server
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(config, &doc); err != nil {
		t.Fatal(err)
	}
	var found bool
	wantAccounts := []Account{
		{Username: "{env.RELAY_TEST_USER}", Password: "{env.RELAY_TEST_PASSWORD}"},
		{Username: "second", Password: "{env.RELAY_TEST_PASSWORD_TWO}"},
	}
	for _, server := range doc.Apps.HTTP.Servers {
		for _, route := range server.Routes {
			for _, h := range route.Handle {
				if h.Handler == "proxy_server" {
					found = true
					if h.Domain != "proxy.example.test" || !slices.Equal(h.Accounts, wantAccounts) || !slices.Equal(h.Ports, []int{80, 443, 8080}) || !slices.Equal(h.Protocols, []string{"h3", "h2"}) {
						t.Fatal("proxy_server account placeholders, domain, ports or protocols changed during adaptation")
					}
					if h.HideIP == nil || !*h.HideIP || h.HideVia == nil || *h.HideVia {
						t.Fatal("proxy_server privacy options changed during adaptation")
					}
				}
			}
		}
	}
	if !found {
		t.Fatal("proxy_server handler missing from adapted config")
	}
	if strings.Contains(string(config), "only-at-runtime") {
		t.Error("password expanded during adaptation")
	}
	for _, bad := range []string{
		strings.Replace(input, "proxy_server proxy.example.test", "proxy_server", 1),
		strings.Replace(input, "basic_auth {env.RELAY_TEST_USER} {env.RELAY_TEST_PASSWORD}", "basic_auth only-user", 1),
		strings.Replace(input, "ports 80 443 8080", "ports 70000", 1),
		strings.Replace(input, "protocols h3 h2", "protocols", 1),
		strings.Replace(input, "protocols h3 h2", "protocols auto", 1),
		strings.Replace(input, "protocols h3 h2", "protocols h3 h3", 1),
		strings.Replace(input, "protocols h3 h2", "protocols h3\n\t\tprotocols h2", 1),
	} {
		if _, _, err := adapter.Adapt([]byte(bad), nil); err == nil {
			t.Error("expected invalid proxy_server directive to fail")
		}
	}
}

func TestProxyServerRejectsInvalidConfiguration(t *testing.T) {
	t.Setenv("RELAY_EMPTY_VAR", "")
	t.Setenv("RELAY_TEST_USER", "user")
	for _, s := range []Server{
		{Domain: "example.test"},
		{Domain: "example.test", Accounts: []Account{{Username: "first"}}},
		{Domain: "example.test", Accounts: []Account{{Password: "test"}}},
		{Domain: "example.test", Username: "same", Password: "one", Accounts: []Account{{Username: "same", Password: "two"}}},
		{Domain: "example.test", Accounts: []Account{{Username: "user", Password: "pass"}, {Username: "{env.RELAY_TEST_USER}", Password: "pass"}}},
		{Domain: "*.example.test", Username: "user", Password: "test"},
		{Domain: "127.0.0.1", Username: "user", Password: "test"},
		{Domain: "example.test", Username: "user", Password: "{env.RELAY_EMPTY_VAR}"},
		{Domain: "example.test", Username: "user", Password: "test", Ports: []int{-1}},
		{Domain: "example.test", Username: "user", Password: "test", Protocols: []string{}},
		{Domain: "example.test", Username: "user", Password: "test", Protocols: []string{"auto"}},
		{Domain: "example.test", Username: "user", Password: "test", Protocols: []string{"h3", "h3"}},
	} {
		if err := s.Provision(caddy.Context{}); err == nil {
			t.Error("expected invalid JSON configuration to fail")
		}
	}
}

func TestProxyServerProtocolFilter(t *testing.T) {
	const domain = "proxy.example.test"
	// 407 shows that an allowed request reached authentication. 505
	// must be returned before authentication or forwarding.
	for _, tc := range []struct {
		name      string
		protocols []string
		major     int
		sni       string
		want      int
	}{
		{"default h1", nil, 1, domain, 407},
		{"default h2", nil, 2, domain, 407},
		{"default h3", nil, 3, domain, 407},
		{"h3 accepts h3", []string{"h3"}, 3, domain, 407},
		{"h3 rejects h2", []string{"h3"}, 2, domain, 505},
		{"h2 accepts h2", []string{"h2"}, 2, domain, 407},
		{"h2 rejects h3", []string{"h2"}, 3, domain, 505},
		{"h3 h2 rejects h1", []string{"h3", "h2"}, 1, domain, 505},
		{"h1 accepts h1", []string{"h1"}, 1, domain, 407},
		{"other SNI still serves h1", []string{"h3"}, 1, "web.example.test", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{Domain: domain, Username: "user", Password: "test", Protocols: tc.protocols}
			if err := s.Provision(caddy.Context{}); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodConnect, "destination.example.test:443", nil)
			r.TLS = &tls.ConnectionState{ServerName: tc.sni}
			r.ProtoMajor = tc.major
			calledNext := false
			err := s.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				calledNext = true
				return nil
			}))
			if tc.want == 0 {
				if !calledNext || err != nil {
					t.Fatalf("expected next handler, got calledNext=%v, err=%v", calledNext, err)
				}
				return
			}
			var status caddyhttp.HandlerError
			if calledNext || !errors.As(err, &status) || status.StatusCode != tc.want {
				t.Fatalf("got calledNext=%v, err=%v, want HTTP %d", calledNext, err, tc.want)
			}
		})
	}
}

func TestProxyServerRequiresMatchingSNIAndAuthenticatedPublicDestination(t *testing.T) {
	t.Setenv("RELAY_TEST_PASSWORD", "test")
	s := Server{Domain: "proxy.example.test", Username: "user", Password: "{env.RELAY_TEST_PASSWORD}", Accounts: []Account{{Username: "second", Password: "second-test"}}}
	if err := s.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	credential := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:test"))
	for _, tc := range []struct {
		name   string
		sni    string
		method string
		target string
		auth   string
		want   int
	}{
		{"other SNI", "web.example.test", "CONNECT", "proxy.example.test:443", credential, 204},
		{"default TLS name", "", "CONNECT", "proxy.example.test:443", credential, 204},
		{"other website", "web.example.test", "GET", "https://web.example.test/", "", 204},
		{"cleartext", "cleartext", "CONNECT", "proxy.example.test:443", credential, 204},
		{"missing auth", "Proxy.Example.Test", "CONNECT", "target.example.test:443", "", 407},
		{"bad auth", "proxy.example.test", "GET", "http://target.example.test/", "Basic bad", 407},
		{"origin request w/o auth", "proxy.example.test", "GET", "https://proxy.example.test/", "", 407},
		{"second account", "proxy.example.test", "CONNECT", "127.0.0.1:80", "Basic " + base64.StdEncoding.EncodeToString([]byte("second:second-test")), 403},
		{"wrong account password", "proxy.example.test", "CONNECT", "127.0.0.1:80", "Basic " + base64.StdEncoding.EncodeToString([]byte("second:test")), 407},
		{"IPv4 metadata", "proxy.example.test", "CONNECT", "169.254.169.254:80", credential, 403},
		{"IPv6 unique local", "proxy.example.test", "CONNECT", "[fd00:ec2::254]:80", credential, 403},
		{"carrier NAT", "proxy.example.test", "CONNECT", "100.100.100.200:80", credential, 403},
		{"restricted port", "proxy.example.test", "CONNECT", "1.1.1.1:22", credential, 403},
		{"private HTTP", "proxy.example.test", "GET", "http://127.0.0.1/", credential, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
			if tc.sni != "cleartext" {
				r.TLS = &tls.ConnectionState{ServerName: tc.sni}
				r.Proto, r.ProtoMajor = "HTTP/3.0", 3
			}
			r.Header.Set("Proxy-Authorization", tc.auth)
			rec := httptest.NewRecorder()
			err := s.ServeHTTP(rec, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				w.WriteHeader(http.StatusNoContent)
				return nil
			}))
			got := rec.Code
			if err != nil {
				var httpErr caddyhttp.HandlerError
				if !errors.As(err, &httpErr) {
					t.Fatal(err)
				}
				got = httpErr.StatusCode
			}
			if got != tc.want {
				t.Errorf("got %d (%v), want %d", got, err, tc.want)
			}
			if tc.want == 407 && rec.Header().Get("Proxy-Authenticate") == "" {
				t.Error("missing proxy auth challenge")
			}
			if tc.sni != "cleartext" && r.ProtoMajor != 3 {
				t.Error("forward handler mutated original protocol")
			}
		})
	}
}
