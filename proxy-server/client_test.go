package proxyserver

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestProxyClientAdapterPreservesPlaceholders(t *testing.T) {
	t.Setenv("RELAY_TEST_PASSWORD", "value-for-test")
	config, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(`http://:3128 {
	bind 127.0.0.1
	proxy_client {
		upstream h3://proxy.example.test:443
		trusted_clients 192.0.2.0/24 2001:db8:4::/64
		basic_auth relay {env.RELAY_TEST_PASSWORD}
		tunnel_http
		pac_routing
		pac_proxy "PROXY gateway.example.test:3129"
		gfwlist list.txt
		domains custom.txt
		noproxy direct.txt
	}
}`), nil)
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
							Client
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(config, &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc.Apps.HTTP.Servers {
		for _, route := range s.Routes {
			for _, h := range route.Handle {
				if h.Handler == "proxy_client" {
					want := Client{
						Upstream: "h3://proxy.example.test:443", Username: "relay", Password: "{env.RELAY_TEST_PASSWORD}",
						TrustedClients: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:4::/64")},
						TunnelHTTP:     true, PACRouting: true, PACProxy: "PROXY gateway.example.test:3129",
						GFWList: "list.txt", Domains: "custom.txt", NoProxy: "direct.txt",
					}
					if !reflect.DeepEqual(h.Client, want) {
						t.Error("proxy_client fields changed during Caddyfile adaptation")
					}
					return
				}
			}
		}
	}
	t.Fatal("adapted proxy_client handler missing")
}

func TestProxyClientRejectsInvalidCredentials(t *testing.T) {
	t.Setenv("RELAY_EMPTY_VAR", "")
	for _, c := range []Client{
		{Upstream: "h3://example.test", Username: "user", Password: "{env.RELAY_EMPTY_VAR}"},
		{Upstream: "h3://example.test", Password: "value-for-test"},
		{Upstream: "h3://user:value-for-test@proxy.test", Username: "user", Password: "value-for-test"},
		{Upstream: "h3://%value-for-test@proxy.test"},
	} {
		if _, err := c.upstreamConfig(); err == nil || strings.Contains(err.Error(), "value-for-test") {
			t.Error("expected an error without credential values")
		}
	}
}

func TestProxyClientTunnelHTTPRequiresH3(t *testing.T) {
	c := Client{Upstream: "https://proxy.example.test", TunnelHTTP: true}
	if err := c.Provision(caddy.Context{}); err == nil {
		t.Fatal("expected tunnel_http with auto protocol to fail")
	}
}

func TestProxyClientRelaysLoopbackAndRejectsExternalPeer(t *testing.T) {
	password := "test@/%+="
	t.Setenv("RELAY_TEST_PASSWORD", password)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("local:"+password))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "http://target.example.test/item?q=yes" || r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "unexpected target or credentials", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "upstream response")
	}))
	defer upstream.Close()
	c := Client{Upstream: upstream.URL, Username: "local", Password: "{env.RELAY_TEST_PASSWORD}"}
	if err := c.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer c.Cleanup()

	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := c.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusNoContent)
			return nil
		})); err != nil {
			t.Error(err)
		}
	}))
	defer local.Close()
	localURL, err := url.Parse(local.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(localURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("http://target.example.test/item?q=yes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "upstream response" {
		t.Fatalf("unexpected response %d %q (%v)", resp.StatusCode, body, err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://target.example.test/item", nil)
	req.RemoteAddr = "192.0.2.4:5467"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	err = c.ServeHTTP(httptest.NewRecorder(), req, nil)
	var httpErr caddyhttp.HandlerError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden {
		t.Fatal("expected forbidden for a non-loopback peer")
	}
}

func TestProxyClientOrderedProtocolConfiguration(t *testing.T) {
	adapter := caddyconfig.GetAdapter("caddyfile")
	config, _, err := adapter.Adapt([]byte(`http://:3128 {
	proxy_client {
		upstream https://proxy.example.test
		protocol h3 h2
	}
}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), `"protocol":"h3 h2"`) {
		t.Fatal("adapted config lost ordered protocol")
	}
	for _, upstream := range []string{"http://example.test", "h3://example.test", "h2://example.test"} {
		if _, err := (&Client{Upstream: upstream, Protocol: "h3 h2"}).upstreamConfig(); err == nil {
			t.Errorf("accepted h3 h2 with incompatible %s", upstream)
		}
	}
}
