package client_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/handlerplugin/client"
)

func TestStaticExecutableRPC(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and launches the external handler executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	executable := filepath.Join(t.TempDir(), "static-plugin")
	if runtime.GOOS == "windows" {
		executable += ".exe"
	}
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.CommandContext(ctx, goTool, "build", "-mod=readonly", "-o", executable, "../examples/static_plugin")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build migrated executable: %v\n%s", err, output)
	}
	if runtime.GOOS != "windows" {
		listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "rpc.sock"))
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("external RPC runtime cannot be verified: environment denies Unix sockets: %v", err)
		}
		if err != nil {
			t.Fatalf("check local RPC transport: %v", err)
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
	plugin, err := client.New(executable)
	if err != nil {
		t.Fatalf("start migrated executable: %v", err)
	}
	t.Cleanup(plugin.Kill)
	ok, err := plugin.SetConfig(map[string][]string{
		"index_names": {"index.html"},
		"pass_next":   {},
	})
	if err != nil || !ok {
		t.Fatalf("configure executable: ready=%v, err=%v", ok, err)
	}
	var delegated bool
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		delegated = true
		w.WriteHeader(http.StatusNotFound)
		return nil
	})
	response := httptest.NewRecorder()
	if err := plugin.Serve(response, httptest.NewRequest(http.MethodGet, "http://example.com/", nil), next); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../examples/static_plugin/dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if delegated || response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != strings.TrimSpace(string(want)) {
		t.Fatalf("unexpected RPC response: delegated=%v, status=%d, body=%q", delegated, response.Code, response.Body.String())
	}
	if response.Header().Get("X-Served-By") != "Static-Plugin" {
		t.Fatalf("RPC reply header missing: %v", response.Header())
	}
	response = httptest.NewRecorder()
	if err := plugin.Serve(response, httptest.NewRequest(http.MethodGet, "http://example.com/missing", nil), next); err != nil {
		t.Fatal(err)
	}
	if !delegated || response.Code != http.StatusNotFound {
		t.Fatalf("missing file was not delegated: delegated=%v, status=%d", delegated, response.Code)
	}
}
