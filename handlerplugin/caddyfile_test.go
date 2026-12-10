package caddyhandlerPlugin

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestCaddyfileAdapter(t *testing.T) {
	config, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(`:8080 {
	route {
		handler_plugin * /tmp/static-plugin {
			index_names index.html index.txt
			pass_next
		}
		respond "fallback" 404
	}
}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(config, &doc); err != nil {
		t.Fatal(err)
	}
	handler := findAdaptedHandler(doc, DirectiveName)
	if handler == nil {
		t.Fatalf("missing migrated handler in adapted config: %s", config)
	}
	if handler["plugin_path"] != "/tmp/static-plugin" {
		t.Fatalf("unexpected executable path: %v", handler["plugin_path"])
	}
	cfg, ok := handler["plugin_config"].(map[string]any)
	if !ok || !reflect.DeepEqual(cfg["index_names"], []any{"index.html", "index.txt"}) {
		t.Fatalf("plugin configuration was not preserved: %#v", handler["plugin_config"])
	}
	if _, ok := cfg["pass_next"]; !ok {
		t.Fatal("presence-based plugin flag was not preserved")
	}
}

func findAdaptedHandler(value any, name string) map[string]any {
	switch value := value.(type) {
	case map[string]any:
		if value["handler"] == name {
			return value
		}
		for _, child := range value {
			if found := findAdaptedHandler(child, name); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range value {
			if found := findAdaptedHandler(child, name); found != nil {
				return found
			}
		}
	}
	return nil
}
