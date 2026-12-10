package caddy_oauth2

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
		caddy_oauth2 {
			auth_path /oauth2/provider
			client_id test-client
			client_secret test-secret
			auth_url https://identity.example.com/authorize
			token_url https://identity.example.com/token
			redirect_url https://example.com/oauth2/provider/callback
			scopes profile email
		}
		respond "next handler"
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
	for field, want := range map[string]string{
		"auth_path":     "/oauth2/provider",
		"client_id":     "test-client",
		"client_secret": "test-secret",
		"auth_url":      "https://identity.example.com/authorize",
		"token_url":     "https://identity.example.com/token",
		"redirect_url":  "https://example.com/oauth2/provider/callback",
	} {
		if handler[field] != want {
			t.Errorf("%s = %v, want %s", field, handler[field], want)
		}
	}
	if !reflect.DeepEqual(handler["scopes"], []any{"profile", "email"}) {
		t.Fatalf("scopes were not preserved: %#v", handler["scopes"])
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
