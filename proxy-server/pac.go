package proxyserver

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/proxy-server/internal/pacgen"
	"github.com/gsmlg-dev/caddy-plugins/proxy-server/internal/proxy"
)

const defaultGFWListPath = "gfwlist.txt"

//go:embed gfwlist.txt
var embeddedGFWList []byte

func init() {
	caddy.RegisterModule(PAC{})
	httpcaddyfile.RegisterHandlerDirective("proxy_pac", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		p := new(PAC)
		return p, p.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("proxy_pac", httpcaddyfile.Before, "respond")
}

// PAC serves browser PAC, AutoProxy and YellowDogxy lists generated from the
// same rules that the local forward proxy uses for its routing decisions.
type PAC struct {
	Proxy   string `json:"proxy,omitempty"`
	GFWList string `json:"gfwlist,omitempty"`
	Domains string `json:"domains,omitempty"`
	NoProxy string `json:"noproxy,omitempty"`

	rules *rules
}

func (PAC) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.proxy_pac", New: func() caddy.Module { return new(PAC) }}
}

func (p *PAC) Provision(caddy.Context) error {
	directive := p.Proxy
	if directive == "" {
		directive = "PROXY 127.0.0.1:3128"
	}
	p.rules = newRules(p.GFWList, p.Domains, p.NoProxy, directive)
	_, err := p.rules.ensureLoaded()
	return err
}

func (p *PAC) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	entry, err := p.rules.ensureLoaded()
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	body, contentType := entry.body, "application/x-ns-proxy-autoconfig"
	switch r.URL.Path {
	case "/auto-proxy":
		body, contentType = entry.autoProxy, "text/plain; charset=utf-8"
	case "/yellow-dogxy":
		body, contentType = entry.yellowDogxy, "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, err = w.Write(body)
	return err
}

func (p *PAC) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		var option *string
		switch d.Val() {
		case "proxy":
			option = &p.Proxy
		case "gfwlist":
			option = &p.GFWList
		case "domains":
			option = &p.Domains
		case "noproxy":
			option = &p.NoProxy
		default:
			return d.Errf("unknown proxy_pac option %q", d.Val())
		}
		if !d.AllArgs(option) {
			return d.ArgErr()
		}
	}
	return nil
}

type rules struct {
	gfwlist string
	domains string
	noproxy string
	proxy   string

	mu     sync.Mutex
	cached *cachedPAC
}

type cachedPAC struct {
	sources     [3]fileStamp
	body        []byte
	autoProxy   []byte
	yellowDogxy []byte
	matcher     *proxy.DomainMatcher
}

type fileStamp struct {
	exists bool
	mtime  int64
	size   int64
}

func newRules(gfwlist, domains, noproxy, proxyDirective string) *rules {
	if gfwlist == "" {
		gfwlist = defaultGFWListPath
	}
	if domains == "" {
		domains = "domains.txt"
	}
	if noproxy == "" {
		noproxy = "noproxy.txt"
	}
	return &rules{gfwlist: gfwlist, domains: domains, noproxy: noproxy, proxy: proxyDirective}
}

// ensureLoaded rechecks source metadata on use, so creating, updating or
// deleting a custom file takes effect without a timer or a Caddy reload.
func (s *rules) ensureLoaded() (*cachedPAC, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sources [3]fileStamp
	for i, path := range [...]string{s.gfwlist, s.domains, s.noproxy} {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) && (i != 0 || path == defaultGFWListPath) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sources[i] = fileStamp{exists: true, mtime: info.ModTime().UnixNano(), size: info.Size()}
	}
	if s.cached != nil && s.cached.sources == sources {
		return s.cached, nil
	}

	data := embeddedGFWList
	if sources[0].exists {
		var err error
		data, err = os.ReadFile(s.gfwlist)
		if err != nil {
			return nil, err
		}
	}
	raw, err := pacgen.DecodeMaybeBase64(data)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", s.gfwlist, err)
	}
	gfw := pacgen.RuleSet{Domains: pacgen.ParseDomains(string(raw))}
	custom, err := readCustomRules(s.domains)
	if err != nil {
		return nil, err
	}
	direct, err := readCustomRules(s.noproxy)
	if err != nil {
		return nil, err
	}
	entry := &cachedPAC{
		sources: sources,
		matcher: proxy.NewRuleMatcher(direct.Domains, custom.Domains, gfw.Domains, direct.CIDRs, custom.CIDRs, gfw.CIDRs),
	}
	// proxy_client passes an empty directive and only needs the matcher.
	if s.proxy != "" {
		entry.body = []byte(pacgen.GeneratePACWithRules(direct, custom, gfw, s.proxy))
		entry.autoProxy = []byte(pacgen.GenerateAutoProxyWithRules(direct, custom, gfw))
		entry.yellowDogxy = []byte(pacgen.GenerateYellowDogxyWithRules(direct, custom, gfw))
	}
	s.cached = entry
	return entry, nil
}

func readCustomRules(path string) (pacgen.RuleSet, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return pacgen.RuleSet{}, nil
	}
	if err != nil {
		return pacgen.RuleSet{}, err
	}
	return pacgen.ParseRules(string(content)), nil
}

func (s *rules) MatchRoute(host string) (bool, string, error) {
	entry, err := s.ensureLoaded()
	if err != nil {
		return false, "", err
	}
	upstream, source := entry.matcher.MatchWithRule(host)
	return upstream, source, nil
}

func (s *rules) ShouldProxy(host string) (bool, error) {
	upstream, _, err := s.MatchRoute(host)
	return upstream, err
}

var (
	_ caddy.Provisioner           = (*PAC)(nil)
	_ caddyhttp.MiddlewareHandler = (*PAC)(nil)
	_ caddyfile.Unmarshaler       = (*PAC)(nil)
	_ proxy.DetailedMatcher       = (*rules)(nil)
)
