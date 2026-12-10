package ip_location

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func compileRoutes(t *testing.T, config string) caddyhttp.Handler {
	t.Helper()
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	adapted, _, err := adapter.Adapt([]byte(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Apps struct{ HTTP caddyhttp.App } }
	if err := json.Unmarshal(adapted, &doc); err != nil {
		t.Fatal(err)
	}
	server := doc.Apps.HTTP.Servers["srv0"]
	if server == nil {
		t.Fatalf("missing HTTP server in adapted config: %s", adapted)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	if err := server.Routes.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	return server.Routes.Compile(caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		return fmt.Errorf("respond handler was not reached")
	}))
}

func TestLocationRoutes(t *testing.T) {
	dbPath, err := filepath.Abs("testdata/locations.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	// "vars" runs early in Caddy's default order. The named matcher must
	// already see the lookup when this Caddyfile is used outside a route block.
	config := fmt.Sprintf(`:8080 {
		ip_location %q
		@us vars ip_location.country_code US
		vars @us location_match yes
		respond "{http.vars.location_match}|{http.vars.ip_location.city}"
	}`, dbPath)
	chain := compileRoutes(t, config)

	for _, tc := range []struct {
		name, peer, forwarded string
		trustUnix             bool
		wantBody              string
		want                  map[string]string
	}{
		{
			name: "IPv4 ignores forwarded header from untrusted peer",
			peer: "192.0.2.17:5443", forwarded: "2001:db8::1",
			wantBody: "yes|Example City",
			want: map[string]string{
				"ip": "192.0.2.17", "country_code": "US", "country": "United States",
				"continent_code": "NA", "subdivision_code": "CA", "city": "Example City",
				"latitude": "0", "longitude": "-122.25",
			},
		},
		{
			name: "IPv6 country without city data", peer: "[2001:db8::1]:5443",
			wantBody: "|",
			want:     map[string]string{"ip": "2001:db8::1", "country_code": "DE", "country": "Germany"},
		},
		{
			name: "client IP resolved by Caddy for trusted Unix proxy",
			peer: "@", forwarded: "2001:db8::2", trustUnix: true, wantBody: "|",
			want: map[string]string{"ip": "2001:db8::2", "country_code": "DE", "country": "Germany"},
		},
		{
			name: "database miss", peer: "198.51.100.2:443", wantBody: "|",
			want: map[string]string{"ip": "198.51.100.2"},
		},
		{name: "invalid peer", peer: "unknown", forwarded: "192.0.2.17", wantBody: "|"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-For", tc.forwarded)
			repl := caddy.NewReplacer()
			rec := httptest.NewRecorder()
			req = caddyhttp.PrepareRequest(req, repl, rec, &caddyhttp.Server{
				TrustedProxiesUnix: tc.trustUnix,
				ClientIPHeaders:    []string{"X-Forwarded-For"},
			})
			fields := []string{"ip", "country_code", "country", "continent_code", "subdivision_code", "city", "latitude", "longitude"}
			// A second lookup in the same request must overwrite or clear all prior data.
			for _, field := range fields {
				caddyhttp.SetVar(req.Context(), "ip_location."+field, "previous lookup")
			}
			if err := chain.ServeHTTP(rec, req); err != nil {
				t.Fatal(err)
			}
			if body := rec.Body.String(); body != tc.wantBody {
				t.Errorf("matched response = %q, want %q", body, tc.wantBody)
			}
			for _, field := range fields {
				if got := repl.ReplaceAll("{http.vars.ip_location."+field+"}", ""); got != tc.want[field] {
					t.Errorf("%s = %q, want %q", field, got, tc.want[field])
				}
			}
		})
	}
}

func TestCaddyfileWithNamedMatcherAndAbsolutePath(t *testing.T) {
	dbPath, err := filepath.Abs("testdata/locations.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	chain := compileRoutes(t, fmt.Sprintf(`:8080 {
		@lookup path /with-location
		ip_location @lookup %q
		respond "{http.vars.ip_location.country_code}"
	}`, dbPath))
	for path, want := range map[string]string{"/with-location": "US", "/other": ""} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.1:5443"
		rec := httptest.NewRecorder()
		req = caddyhttp.PrepareRequest(req, caddy.NewReplacer(), rec, &caddyhttp.Server{})
		if err := chain.ServeHTTP(rec, req); err != nil {
			t.Fatal(err)
		}
		if got := rec.Body.String(); got != want {
			t.Errorf("response for %s = %q, want %q", path, got, want)
		}
	}
}

func TestCleanupAfterSuccessfulProvision(t *testing.T) {
	h := Handler{MMDB: "testdata/locations.mmdb"}
	if err := h.Provision(caddy.Context{Context: t.Context()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := h.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProvisionRejectsUnusableDatabase(t *testing.T) {
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.mmdb")
	if err := os.WriteFile(invalid, []byte("not an MMDB"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing.mmdb"), invalid} {
		h := Handler{MMDB: path}
		if err := h.Provision(caddy.Context{Context: t.Context()}); err == nil {
			t.Errorf("Provision succeeded with database %q", path)
		}
		// Caddy invokes Cleanup even when provisioning fails.
		if err := h.Cleanup(); err != nil {
			t.Errorf("Cleanup after provisioning %q: %v", path, err)
		}
	}
}

func TestHandlerRequiresGlobalAppWithoutLocalPath(t *testing.T) {
	h := new(Handler)
	if err := h.Provision(caddy.Context{Context: t.Context()}); err == nil {
		t.Fatal("provisioned ip_location without a local MMDB or global app")
	}
}

func TestCaddyfileRejectsInvalidArguments(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	for _, directive := range []string{"ip_location {\n download dbip_city_lite\n}", "ip_location first.mmdb second.mmdb", "ip_location one two three", "ip_location db.mmdb {\n unknown value\n}"} {
		if _, _, err := adapter.Adapt([]byte(":8080 {\n"+directive+"\n}"), nil); err == nil {
			t.Errorf("adapted invalid directive %q", directive)
		}
	}
}
