// Package proxyserver integrates the gsmlg-ci/proxy-server relay with Caddy.
package proxyserver

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/forwardproxy/handler"
	"github.com/gsmlg-dev/caddy-plugins/proxy-server/internal/proxy"
)

func init() {
	caddy.RegisterModule(Client{})
	httpcaddyfile.RegisterHandlerDirective("proxy_client", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var client Client
		return &client, client.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("proxy_client", httpcaddyfile.Before, "respond")
}

// Client relays HTTP/1.1 proxy requests and serves PAC files to trusted TCP peers.
type Client struct {
	Upstream   string `json:"upstream"`
	Protocol   string `json:"protocol,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	TunnelHTTP bool   `json:"tunnel_http,omitempty"`

	// TrustedClients replaces the loopback-only default when specified.
	TrustedClients []netip.Prefix `json:"trusted_clients,omitempty"`

	AllowedHTTPPorts       []string `json:"allowed_http_ports,omitzero"`
	AllowedConnectPorts    []string `json:"allowed_connect_ports,omitzero"`
	DeniedDestinationCIDRs []string `json:"denied_destination_cidrs,omitzero"`

	PACRouting bool   `json:"pac_routing,omitempty"`
	PACProxy   string `json:"pac_proxy,omitempty"`
	GFWList    string `json:"gfwlist,omitempty"`
	Domains    string `json:"domains,omitempty"`
	NoProxy    string `json:"noproxy,omitempty"`

	relay *proxy.Relay
	rules *rules
}

func (Client) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.proxy_client", New: func() caddy.Module { return new(Client) }}
}

func (c *Client) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "upstream":
			if !d.AllArgs(&c.Upstream) {
				return d.ArgErr()
			}
		case "basic_auth":
			if !d.AllArgs(&c.Username, &c.Password) || c.Username == "" || c.Password == "" {
				return d.Err("basic_auth requires a username and password")
			}
		case "trusted_clients":
			if c.TrustedClients != nil {
				return d.Err("trusted_clients may only be specified once")
			}
			for d.NextArg() {
				prefix, err := netip.ParsePrefix(d.Val())
				if err != nil {
					return d.Errf("invalid trusted_clients CIDR %q: %v", d.Val(), err)
				}
				c.TrustedClients = append(c.TrustedClients, prefix)
			}
			if len(c.TrustedClients) == 0 {
				return d.ArgErr()
			}
			if err := c.normalizeTrustedClients(); err != nil {
				return d.Err(err.Error())
			}
		case "allowed_http_ports", "allowed_connect_ports", "denied_destination_cidrs":
			key := d.Val()
			field := &c.AllowedHTTPPorts
			switch key {
			case "allowed_connect_ports":
				field = &c.AllowedConnectPorts
			case "denied_destination_cidrs":
				field = &c.DeniedDestinationCIDRs
			}
			if *field != nil {
				return d.Errf("%s may only be specified once", key)
			}
			*field = d.RemainingArgs()
			if len(*field) == 0 {
				return d.ArgErr()
			}
		case "protocol":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			c.Protocol = strings.Join(args, " ")
			if _, err := proxy.NormalizeProtocol(c.Protocol); err != nil {
				return d.Err("protocol must be auto, h1, h2, h3, or h3 h2")
			}
		case "pac_routing", "tunnel_http":
			setting := &c.PACRouting
			if d.Val() == "tunnel_http" {
				setting = &c.TunnelHTTP
			}
			switch args := d.RemainingArgs(); {
			case len(args) == 0, len(args) == 1 && args[0] == "true":
				*setting = true
			case len(args) == 1 && args[0] == "false":
				*setting = false
			default:
				return d.Err("expected true or false")
			}
		case "pac_proxy":
			if !d.AllArgs(&c.PACProxy) {
				return d.ArgErr()
			}
		case "gfwlist":
			if !d.AllArgs(&c.GFWList) {
				return d.ArgErr()
			}
		case "domains":
			if !d.AllArgs(&c.Domains) {
				return d.ArgErr()
			}
		case "noproxy":
			if !d.AllArgs(&c.NoProxy) {
				return d.ArgErr()
			}
		default:
			return d.Errf("unknown proxy_client option %q", d.Val())
		}
	}
	if _, err := c.destinationPolicy(); err != nil {
		return d.Err(err.Error())
	}
	return nil
}

func (c *Client) destinationPolicy() (*proxy.DestinationPolicy, error) {
	return proxy.NewDestinationPolicy(c.AllowedHTTPPorts, c.AllowedConnectPorts, c.DeniedDestinationCIDRs)
}

func (c *Client) upstreamConfig() (*proxy.Config, error) {
	repl := caddy.NewReplacer()
	addr, err := repl.ReplaceOrErr(c.Upstream, true, true)
	if err != nil {
		return nil, errors.New("upstream contains an unresolved placeholder")
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("upstream must be a proxy URL with a hostname and optional port")
	}
	if c.Username != "" || c.Password != "" {
		if u.User != nil {
			return nil, errors.New("configure credentials in basic_auth or the upstream URL only")
		}
		user, pass, err := handler.ResolveCredentials(c.Username, c.Password)
		if err != nil {
			return nil, err
		}
		u.User = url.UserPassword(user, pass)
	}
	cfg, err := proxy.ParseUpstreamWithProtocol(u.String(), c.Protocol, false)
	if err != nil {
		// The parser can include URL components in its errors.
		return nil, errors.New("upstream requires a compatible http, https, h2, or h3 URL and protocol")
	}
	cfg.TunnelHTTP = c.TunnelHTTP
	cfg.DestinationPolicy, err = c.destinationPolicy()
	return cfg, err
}

func (c *Client) normalizeTrustedClients() error {
	if c.TrustedClients != nil && len(c.TrustedClients) == 0 {
		return errors.New("trusted_clients requires at least one CIDR")
	}
	for i, prefix := range c.TrustedClients {
		// Match the unmapped TCP peer without broadening a mapped IPv4 network.
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return fmt.Errorf("trusted_clients entry %d requires a CIDR with a nonzero prefix length", i+1)
		}
		if prefix != prefix.Masked() {
			return fmt.Errorf("trusted_clients CIDR %s has host bits set", prefix)
		}
		c.TrustedClients[i] = prefix
	}
	return nil
}

func (c *Client) Provision(ctx caddy.Context) error {
	if err := c.normalizeTrustedClients(); err != nil {
		return err
	}
	cfg, err := c.upstreamConfig()
	if err != nil {
		return err
	}

	opts := []proxy.Option{proxy.WithLogger(ctx.Logger())}
	c.rules = newRules(c.GFWList, c.Domains, c.NoProxy)
	if c.PACRouting {
		if _, err := c.rules.ensureLoaded(); err != nil {
			return err
		}
		opts = append(opts, proxy.WithMatcher(c.rules))
	}

	c.relay, err = proxy.NewRelay(cfg, opts...)
	return err
}

func (c *Client) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// An absolute URL can name a remote site with the same path as a local file.
	relay := r.Method == http.MethodConnect || r.URL.IsAbs()
	if !relay && !isPACRequest(r) {
		return next.ServeHTTP(w, r)
	}
	if !c.trustedPeer(r.RemoteAddr) {
		return caddyhttp.Error(http.StatusForbidden, errors.New("proxy_client does not trust this peer"))
	}
	if relay {
		c.relay.ServeHTTP(w, r)
		return nil
	}
	// Use the accepted socket's address, never the request's Host header, in JavaScript.
	directive := c.PACProxy
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && directive == "" {
		directive = "PROXY " + addr.String()
	}
	return c.rules.serveFile(w, r, directive)
}

func (c *Client) trustedPeer(remoteAddr string) bool {
	peer, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := peer.Addr().Unmap().WithZone("")
	if c.TrustedClients == nil {
		return ip.IsLoopback()
	}
	for _, prefix := range c.TrustedClients {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *Client) Cleanup() error {
	if c.relay != nil {
		c.relay.Close()
	}
	return nil
}

var (
	_ caddy.Provisioner           = (*Client)(nil)
	_ caddy.CleanerUpper          = (*Client)(nil)
	_ caddyfile.Unmarshaler       = (*Client)(nil)
	_ caddyhttp.MiddlewareHandler = (*Client)(nil)
)
