package caddy_admin_ui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func TestCaddyfileRegistrationAfterMigration(t *testing.T) {
	const moduleID = "http.handlers.caddy_admin_ui"
	info, err := caddy.GetModule(moduleID)
	if err != nil {
		t.Fatalf("module registration: %v", err)
	}
	if info.ID != moduleID {
		t.Fatalf("module ID = %q, want %q", info.ID, moduleID)
	}

	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	adapted, _, err := adapter.Adapt([]byte(`{
	admin off
	auto_https off
}
http://127.0.0.1:8080 {
	route {
		caddy_admin_ui {
			enable_shell false
			shell /bin/sh
		}
	}
}
`), nil)
	if err != nil {
		t.Fatalf("adapt original directive: %v", err)
	}
	var config any
	if err := json.Unmarshal(adapted, &config); err != nil {
		t.Fatalf("decode adapted config: %v", err)
	}
	if !containsAdminUIHandler(config) {
		t.Fatalf("adapted config does not preserve the handler and shell fields: %s", adapted)
	}
}

func containsAdminUIHandler(value any) bool {
	switch value := value.(type) {
	case map[string]any:
		if value["handler"] == "caddy_admin_ui" && value["shell"] == "/bin/sh" {
			return true
		}
		for _, child := range value {
			if containsAdminUIHandler(child) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if containsAdminUIHandler(child) {
				return true
			}
		}
	}
	return false
}

func TestEmbeddedHomepageAndReferencedNextAssets(t *testing.T) {
	homepage, err := buildFs.ReadFile("build/index.html")
	if err != nil {
		t.Fatalf("read embedded homepage: %v", err)
	}
	if !bytes.Contains(bytes.ToLower(homepage), []byte("<html")) {
		t.Fatal("embedded homepage is not HTML")
	}

	refs := regexp.MustCompile(`(?:src|href)="(/_next/[^"?]+)(?:\?[^"]*)?"`).FindAllSubmatch(homepage, -1)
	if len(refs) == 0 {
		t.Fatal("homepage has no Next.js asset references")
	}
	paths := map[string]bool{"/index.html": true}
	for _, ref := range refs {
		paths[string(ref[1])] = true
	}

	for path := range paths {
		t.Run(path, func(t *testing.T) {
			expected, err := buildFs.ReadFile("build" + path)
			if err != nil {
				t.Fatalf("read referenced embedded asset: %v", err)
			}
			if len(expected) == 0 {
				t.Fatal("embedded asset is empty")
			}
			handler := CaddyAdminUI{logger: zap.NewNop()}
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request = request.WithContext(context.WithValue(request.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
			response := httptest.NewRecorder()
			nextCalled := false
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				nextCalled = true
				return nil
			})
			if err := handler.ServeHTTP(response, request, next); err != nil {
				t.Fatalf("serve embedded asset: %v", err)
			}
			if nextCalled {
				t.Fatal("embedded asset unexpectedly fell through to the next handler")
			}
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP status = %d, want 200", response.Code)
			}
			if !bytes.Equal(response.Body.Bytes(), expected) {
				t.Fatal("HTTP response differs from the embedded asset")
			}
		})
	}
}
