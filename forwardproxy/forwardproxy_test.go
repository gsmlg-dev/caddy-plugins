package forwardproxy

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestForwardProxyAdapter(t *testing.T) {
	const input = `https://:8443 {
	forward_proxy proxy.example.test {
		basic_auth alice {env.PROXY_PASS}
		ports 80 443 8443
		protocols h3 h2
		hide_via
		hide_ip false
	}
}`
	config, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Name string `json:"handler"`
							Handler
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(config, &doc); err != nil {
		t.Fatal(err)
	}
	for _, server := range doc.Apps.HTTP.Servers {
		for _, route := range server.Routes {
			for _, h := range route.Handle {
				if h.Name != "forward_proxy" {
					continue
				}
				if h.Domain != "proxy.example.test" || !slices.Equal(h.Protocols, []string{"h3", "h2"}) ||
					!slices.Equal(h.Ports, []int{80, 443, 8443}) ||
					h.HideVia == nil || !*h.HideVia || h.HideIP == nil || *h.HideIP ||
					!slices.Equal(h.Accounts, []Account{{Username: "alice", Password: "{env.PROXY_PASS}"}}) {
					t.Fatal("unexpected adapted forward_proxy configuration")
				}
				return
			}
		}
	}
	t.Fatal("missing forward_proxy handler")
}

func TestForwardProxyRejectsInvalidPrivacyOptions(t *testing.T) {
	const input = `https://:8443 {
	forward_proxy proxy.example.test {
		basic_auth alice {env.PROXY_PASS}
		OPTION
	}
}`
	adapter := caddyconfig.GetAdapter("caddyfile")
	for _, option := range []string{"hide_via", "hide_ip"} {
		for _, args := range []string{" off", " true false", " false\n\t\t" + option} {
			cfg := strings.Replace(input, "OPTION", option+args, 1)
			if _, _, err := adapter.Adapt([]byte(cfg), nil); err == nil {
				t.Errorf("accepted invalid option %q", option+args)
			}
		}
	}
}

func TestForwardProxyDefaultProtocols(t *testing.T) {
	h := Handler{Domain: "proxy.example.test", Username: "test", Password: "test"}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer h.Cleanup()
	for major, want := range map[int]int{1: 505, 2: 407, 3: 407} {
		r := httptest.NewRequest(http.MethodConnect, "target.test:443", nil)
		r.TLS = &tls.ConnectionState{ServerName: h.Domain}
		r.ProtoMajor = major
		err := h.ServeHTTP(httptest.NewRecorder(), r, nil)
		var status caddyhttp.HandlerError
		if !errors.As(err, &status) || status.StatusCode != want {
			t.Errorf("HTTP/%d: got %v, want %d", major, err, want)
		}
	}
}

func TestForwardProxySecretHubAdapter(t *testing.T) {
	const input = `https://:8443 {
 forward_proxy proxy.example.test {
  secrethub_auth {
   socket /run/secrethub-credentials/proxy.sock
   realm Managed
   timeout 2s
  }
  protocols h1 h2 h3
  ports 80 443
 }
}`
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(adapted, &result); err != nil {
		t.Fatal(err)
	}
	var found bool
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			if v["handler"] == "forward_proxy" {
				found = true
				want := map[string]any{"socket": "/run/secrethub-credentials/proxy.sock", "realm": "Managed", "timeout": float64(2000000000)}
				if !reflect.DeepEqual(v["secrethub_auth"], want) {
					t.Fatalf("unexpected delegate config: %v", v["secrethub_auth"])
				}
				if _, ok := v["accounts"]; ok {
					t.Fatal("adapter injected static accounts")
				}
			}
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(result)
	if !found {
		t.Fatal("missing delegated forward proxy")
	}
	for _, config := range []string{
		strings.Replace(input, "protocols h1 h2 h3", "basic_auth alice password", 1),
		strings.Replace(input, "realm Managed", "mode basic", 1),
		strings.Replace(input, "realm Managed", "realm First\n realm Second", 1),
		strings.Replace(input, "timeout 2s", "timeout 0s", 1),
		strings.Replace(input, "timeout 2s", "timeout 31s", 1),
		strings.Replace(input, "socket /run/secrethub-credentials/proxy.sock", "", 1),
		strings.Replace(input, "protocols h1 h2 h3", "secrethub_auth {\n socket /run/secrethub-credentials/other.sock\n }", 1),
	} {
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(config), nil); err == nil {
			t.Error("accepted invalid SecretHub authentication configuration")
		}
	}
}
