package proxyserver

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
)

func TestProxyClientDestinationConfig(t *testing.T) {
	adapter := caddyconfig.GetAdapter("caddyfile")
	adapt := func(options string) ([]byte, error) {
		input := "http://:3128 {\n proxy_client {\n upstream http://proxy.example.test\n " + options + "\n }\n}"
		out, _, err := adapter.Adapt([]byte(input), nil)
		return out, err
	}
	got, err := adapt("allowed_http_ports 80 8000-8100\n allowed_connect_ports 443\n denied_destination_cidrs 127.0.0.0/8 ::1/128")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"allowed_http_ports":["80","8000-8100"]`, `"allowed_connect_ports":["443"]`,
		`"denied_destination_cidrs":["127.0.0.0/8","::1/128"]`,
	} {
		if !strings.Contains(string(got), field) {
			t.Errorf("missing %s in %s", field, got)
		}
	}
	invalidPorts := []string{"", "0", "-1", "65536", "http", "80-", "-80", "81-80", "80-81-82", "0-2", "1-65536", "80 bad"}
	for key, invalid := range map[string][]string{
		"allowed_http_ports": invalidPorts, "allowed_connect_ports": invalidPorts,
		"denied_destination_cidrs": {"", "localhost", "127.0.0.1", "127.0.0.1/8", "::/129", "::ffff:0:0/95", "::/0 bad"},
	} {
		for _, value := range invalid {
			if _, err := adapt(key + " " + value); err == nil {
				t.Errorf("adapted invalid %s %q", key, value)
			}
			list, err := json.Marshal(strings.Fields(value))
			if err != nil {
				t.Fatal(err)
			}
			c := Client{Upstream: "http://proxy.example.test"}
			if err := json.Unmarshal(fmt.Appendf(nil, `{"%s":%s}`, key, list), &c); err == nil && c.Provision(caddy.Context{}) == nil {
				c.Cleanup()
				t.Errorf("accepted invalid JSON %s %s", key, list)
			}
		}
		valid := "443"
		if key == "denied_destination_cidrs" {
			valid = "::1/128"
		}
		option := key + " " + valid
		if _, err := adapt(option + "\n " + option); err == nil {
			t.Errorf("accepted duplicate %s", key)
		}
	}
}

func TestProxyClientDestinationPolicy(t *testing.T) {
	dir := t.TempDir()
	domains, empty := filepath.Join(dir, "domains"), filepath.Join(dir, "empty")
	for path, content := range map[string]string{domains: "127.0.0.1/32\nremote.invalid\n", empty: ""} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, route := range []string{"upstream", "pac-upstream", "pac-direct"} {
		for _, method := range []string{http.MethodGet, http.MethodConnect} {
			t.Run(route+"/"+method, func(t *testing.T) {
				direct := route == "pac-direct"
				success := http.StatusNoContent
				if method == http.MethodConnect {
					success = http.StatusOK
				}
				for _, tc := range []struct {
					name, host, deny string
					denyPort         bool
				}{
					{name: "allowed"},
					{name: "wrong-port", denyPort: true},
					{name: "ipv4", deny: "127.0.0.0/8"},
					{name: "mapped-rule", deny: "::ffff:127.0.0.0/104"},
					{name: "mapped-ip", host: "::ffff:127.0.0.1", deny: "127.0.0.0/8"},
					{name: "ipv6", host: "::1", deny: "::1/128"},
					{name: "unspecified", host: "0.0.0.0", deny: "127.0.0.0/8"},
					{name: "dns", host: "localhost", deny: "127.0.0.0/8 ::1/128"},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var local, via atomic.Int32
						reply := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
						origin := countProxyConnections(t, &local, reply)
						host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
						if err != nil {
							t.Fatal(err)
						}
						if tc.host != "" {
							host = tc.host
						}
						if tc.name == "dns" && !direct {
							host = "remote.invalid"
						}
						target := net.JoinHostPort(host, port)
						upstream := countProxyConnections(t, &via, func(w http.ResponseWriter, r *http.Request) {
							if r.Host != target || r.Method != method {
								t.Errorf("upstream received %s %s, want %s %s", r.Method, r.Host, method, target)
							}
							reply(w, r)
						})
						c := Client{Upstream: upstream.URL, PACRouting: route != "upstream", GFWList: empty, Domains: domains, NoProxy: empty}
						if direct {
							c.NoProxy = domains
						}
						// Allow the test port only for the selected method. Swap lists to test refusal.
						c.AllowedHTTPPorts = []string{"1-" + port}
						c.AllowedConnectPorts = []string{"443"}
						if (method == http.MethodConnect) != tc.denyPort {
							c.AllowedHTTPPorts, c.AllowedConnectPorts = c.AllowedConnectPorts, c.AllowedHTTPPorts
						}
						if tc.deny != "" {
							c.DeniedDestinationCIDRs = strings.Fields(tc.deny)
						}
						if err := c.Provision(caddy.Context{}); err != nil {
							t.Fatal(err)
						}
						defer c.Cleanup()
						status := relayRequest(t, &c, "127.0.0.1:1234", method, target, direct)
						want, wantLocal, wantVia := http.StatusForbidden, int32(0), int32(0)
						if !tc.denyPort && (tc.deny == "" || (tc.name == "dns" && !direct)) {
							want = success
							if direct {
								wantLocal = 1
							} else {
								wantVia = 1
							}
						}
						if status != want || local.Load() != wantLocal || via.Load() != wantVia {
							t.Fatalf("status and direct/upstream TCP accepts = %d %d/%d, want %d %d/%d", status, local.Load(), via.Load(), want, wantLocal, wantVia)
						}
					})
				}
			})
		}
	}
}
