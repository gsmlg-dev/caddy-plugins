package vpn

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestCaddyfileBuildsServerHTTPAndSharedUDPAdapters(t *testing.T) {
	input := `{
    vpn {
        server home {
            server_names vpn.example.com
            mtu 1280
            identity laptop {
                token test-secret-at-least-32-characters
                modes ip tcp udp
                allowed_cidrs 10.0.0.0/8
                allowed_ports 53 443
                addresses 10.77.0.2/32
                routes 10.0.0.0/8
                device {
                    name vpn-home
                    addresses 10.77.0.1/30
                    routes 10.77.0.2/32
                    configure
                }
            }
        }
    }
    servers {
        packet_conn_wrappers {
            vpn home
        }
    }
}
vpn.example.com {
    vpn home
    respond "VPN gateway"
}
www.example.com {
    respond "ordinary site"
}
`
	encoded, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err = json.Unmarshal(encoded, &doc); err != nil {
		t.Fatal(err)
	}
	var app App
	if err = json.Unmarshal(doc.Apps["vpn"], &app); err != nil {
		t.Fatal(err)
	}
	cfg := app.Servers["home"]
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Identities["laptop"].Device.Name != "vpn-home" || !cfg.Identities["laptop"].Device.Configure {
		t.Fatalf("device configuration lost: %+v", cfg)
	}
	if got := cfg.Identities["laptop"].AllowedPorts; !slices.Equal(got, []uint16{53, 443}) {
		t.Fatalf("allowed ports = %v, want [53 443]", got)
	}
	httpJSON := string(doc.Apps["http"])
	for _, want := range []string{`"wrapper":"vpn"`, `"handler":"vpn"`, `www.example.com`, `"server":"home"`} {
		if !strings.Contains(httpJSON, want) {
			t.Fatalf("missing %s in HTTP adapters: %s", want, httpJSON)
		}
	}
}

func TestCaddyfileRejectsEmptyAllowedPorts(t *testing.T) {
	t.Setenv("VPN_TEST_PORTS", "")
	for _, directive := range []string{"allowed_ports", "allowed_ports {$VPN_TEST_PORTS}", "allowed_ports 443\n                allowed_ports"} {
		input := `{
    vpn {
        server home {
            server_names vpn.example.com
            identity laptop {
                token test-secret-at-least-32-characters
                modes tcp
                allowed_cidrs 10.0.0.0/8
                ` + directive + `
            }
        }
    }
}
`
		_, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
		if err == nil || !strings.Contains(err.Error(), "allowed_ports") {
			t.Errorf("expected allowed_ports error for %q, got %v", directive, err)
		}
	}
}

func TestCaddyfileRejectsUnknownAndDuplicateServerOptions(t *testing.T) {
	for _, input := range []string{`{ vpn { unknown value } }`, `{ vpn { server home { typo value } } }`, `{ vpn { server home { server_names vpn.example.com } server home { server_names two.example.com } } }`} {
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil); err == nil {
			t.Fatalf("accepted invalid Caddyfile %s", input)
		}
	}
}
