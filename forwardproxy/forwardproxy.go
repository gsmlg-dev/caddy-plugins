// Package forwardproxy registers the standalone forward_proxy Caddy handler.
package forwardproxy

import (
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/forwardproxy/handler"
)

type Handler = handler.Handler
type Account = handler.Account
type SecretHubAuth = handler.SecretHubAuth

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("forward_proxy", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		proxy := new(Handler)
		return proxy, proxy.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("forward_proxy", httpcaddyfile.Before, "respond")
}
