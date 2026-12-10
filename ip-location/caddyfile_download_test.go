package ip_location

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestCaddyfileSitesUseGlobalDatabase(t *testing.T) {
	const config = `{
		ip_location {
			mmdb /var/cache/caddy/dbip.mmdb
			update_interval 12h
		}
	}
	:8080 {
		ip_location
	}
	:8081 {
		@region path /region
		ip_location @region
	}`
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	adapted, _, err := adapter.Adapt([]byte(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apps struct {
			HTTP       caddyhttp.App
			IPLocation *struct {
				MMDB           string
				UpdateInterval caddy.Duration `json:"update_interval"`
			} `json:"ip_location"`
		}
	}
	if err := json.Unmarshal(adapted, &doc); err != nil {
		t.Fatal(err)
	}
	app := doc.Apps.IPLocation
	if app == nil || app.MMDB != "/var/cache/caddy/dbip.mmdb" || app.UpdateInterval != caddy.Duration(12*time.Hour) {
		t.Fatalf("unexpected global ip_location config: %s", adapted)
	}
	servers := doc.Apps.HTTP.Servers
	if len(servers) != 2 {
		t.Fatalf("expected two HTTP servers: %s", adapted)
	}
	matched := 0
	for _, s := range servers {
		if len(s.Routes) != 1 || len(s.Routes[0].HandlersRaw) != 1 {
			t.Fatalf("expected one route and handler per server: %s", adapted)
		}
		route := s.Routes[0]
		var handler map[string]any
		if err := json.Unmarshal(route.HandlersRaw[0], &handler); err != nil {
			t.Fatal(err)
		}
		if len(handler) != 1 || handler["handler"] != "ip_location" {
			t.Errorf("unexpected site handler: %v", handler)
		}
		if len(route.MatcherSetsRaw) > 0 {
			if len(route.MatcherSetsRaw) != 1 || string(route.MatcherSetsRaw[0]["path"]) != `["/region"]` {
				t.Errorf("unexpected matcher: %v", route.MatcherSetsRaw)
			}
			matched++
		}
	}
	if matched != 1 {
		t.Errorf("routes with matchers = %d, want 1", matched)
	}
}

func TestCaddyfileGlobalDatabaseDefaults(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	adapted, _, err := adapter.Adapt([]byte("{\n ip_location\n}\n:8080 {\n ip_location\n}"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Apps map[string]json.RawMessage }
	if err := json.Unmarshal(adapted, &doc); err != nil {
		t.Fatal(err)
	}
	if string(doc.Apps["ip_location"]) != "{}" {
		t.Errorf("default global settings = %s, want {}", doc.Apps["ip_location"])
	}
}

func TestCaddyfileRejectsInvalidGlobalDatabaseSettings(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	for _, option := range []string{
		"ip_location unexpected",
		"ip_location\n ip_location",
		"ip_location {\n unknown value\n }",
		"ip_location {\n mmdb\n }",
		"ip_location {\n mmdb a b\n }",
		"ip_location {\n mmdb a\n mmdb b\n }",
		"ip_location {\n update_interval\n }",
		"ip_location {\n update_interval 0s\n }",
		"ip_location {\n update_interval -2h\n }",
		"ip_location {\n update_interval day\n }",
		"ip_location {\n update_interval 1h\n update_interval 2h\n }",
	} {
		config := "{\n" + option + "\n}\n:8080 {\n ip_location\n}"
		if _, _, err := adapter.Adapt([]byte(config), nil); err == nil {
			t.Errorf("adapted invalid global option %q", option)
		}
	}
}
