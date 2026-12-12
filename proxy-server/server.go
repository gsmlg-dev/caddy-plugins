package proxyserver

import (
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/forwardproxy/handler"
)

func init() {
	caddy.RegisterModule(Server{})
	httpcaddyfile.RegisterHandlerDirective("proxy_server", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		s := new(Server)
		return s, s.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("proxy_server", httpcaddyfile.Before, "respond")
}

// Account and Server preserve the proxy_server configuration and Go API.
type Account = handler.Account
type Server handler.Handler

func (Server) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.proxy_server", New: func() caddy.Module { return new(Server) }}
}

func (s *Server) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	return (*handler.Handler)(s).UnmarshalCaddyfile(d)
}

func (s *Server) Provision(ctx caddy.Context) error {
	// Older proxy_server configurations allowed HTTP/1.1 as well.
	if s.Protocols == nil {
		s.Protocols = []string{"h1", "h2", "h3"}
	}
	return (*handler.Handler)(s).Provision(ctx)
}

func (s *Server) Cleanup() error {
	return (*handler.Handler)(s).Cleanup()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	return (*handler.Handler)(s).ServeHTTP(w, r, next)
}
