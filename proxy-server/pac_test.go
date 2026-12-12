package proxyserver

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestPACAndRelayReloadSameRules(t *testing.T) {
	dir := t.TempDir()
	p := PAC{
		Proxy:   "PROXY 127.0.0.1:9876",
		GFWList: filepath.Join(dir, "gfwlist"),
		Domains: filepath.Join(dir, "domains"),
		NoProxy: filepath.Join(dir, "noproxy"),
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(p.GFWList, "||base.example\n")
	write(p.Domains, "extra.example\n10.0.0.0/8\n")
	write(p.NoProxy, "direct.extra.example\n10.20.0.0/16\n")
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	relayRules := newRules(p.GFWList, p.Domains, p.NoProxy, "")
	match := func(host string, wantUpstream bool, wantRule string) {
		t.Helper()
		upstream, rule, err := relayRules.MatchRoute(host)
		if err != nil || upstream != wantUpstream || rule != wantRule {
			t.Fatalf("route for %s: got (%t, %q, %v), want (%t, %q, nil)", host, upstream, rule, err, wantUpstream, wantRule)
		}
	}
	serve := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		if err := p.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil), nil); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-ns-proxy-autoconfig" ||
			rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("invalid PAC response: status %d, headers %v", rec.Code, rec.Header())
		}
		return rec.Body.String()
	}
	match("www.base.example:443", true, "gfwlist")
	match("extra.example", true, "custom")
	match("DIRECT.extra.example:80", false, "noproxy")
	match("10.20.30.40:443", false, "noproxy")
	match("10.30.40.50:443", true, "custom")
	match("unrelated.example", false, "default")
	body := serve()
	for _, want := range []string{p.Proxy, "base.example", "extra.example", "direct.extra.example"} {
		if !strings.Contains(body, want) {
			t.Errorf("initial PAC missing %q", want)
		}
	}
	if err := os.Remove(p.NoProxy); err != nil {
		t.Fatal(err)
	}
	match("direct.extra.example", true, "custom")
	if strings.Contains(serve(), "direct.extra.example") {
		t.Fatal("PAC still contains deleted noproxy rule")
	}
	write(p.Domains, "new.example\n")
	match("extra.example", false, "default")
	match("new.example", true, "custom")
	if !strings.Contains(serve(), "new.example") {
		t.Fatal("PAC didn't pick up custom rule change")
	}
}

func TestPACEmbeddedFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	p := PAC{}
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	up, rule, err := p.rules.MatchRoute("www.youtube.com")
	if err != nil || !up || rule != "gfwlist" {
		t.Fatalf("embedded rule: got (%v, %q, %v)", up, rule, err)
	}
	p.GFWList = "explicit-missing-file"
	if err := p.Provision(caddy.Context{}); !os.IsNotExist(err) {
		t.Fatalf("expected missing gfwlist file error, got %v", err)
	}
}

func TestPACAdapter(t *testing.T) {
	const conf = `:1080 {
	proxy_pac {
		proxy "PROXY 127.0.0.1:3128"
		gfwlist /srv/list
		domains /srv/domains
		noproxy /srv/noproxy
	}
}`
	raw, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(conf), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"handler":"proxy_pac"`, `"proxy":"PROXY 127.0.0.1:3128"`, `"gfwlist":"/srv/list"`, `"domains":"/srv/domains"`, `"noproxy":"/srv/noproxy"`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("adapted JSON missing %s: %s", want, raw)
		}
	}
}
