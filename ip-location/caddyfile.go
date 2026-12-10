package ip_location

import (
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func init() {
	caddy.RegisterModule(new(Handler))
	httpcaddyfile.RegisterGlobalOption("ip_location", parseGlobalOption)
	httpcaddyfile.RegisterDirective("ip_location", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("ip_location", httpcaddyfile.Before, "vars")
}

// parseGlobalOption sets up the shared DB-IP City Lite database.
func parseGlobalOption(d *caddyfile.Dispenser, existing any) (any, error) {
	d.Next()
	if existing != nil {
		return nil, d.Err("ip_location global option already configured")
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	app := new(App)
	for d.NextBlock(0) {
		switch d.Val() {
		case "mmdb":
			if app.MMDB != "" {
				return nil, d.Err("mmdb already configured")
			}
			if !d.AllArgs(&app.MMDB) || app.MMDB == "" {
				return nil, d.ArgErr()
			}
		case "update_interval":
			if app.UpdateInterval != 0 {
				return nil, d.Err("update_interval already configured")
			}
			var value string
			if !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			interval, err := caddy.ParseDuration(value)
			if err != nil || interval <= 0 {
				return nil, d.Errf("update_interval must be a positive duration, got %q", value)
			}
			app.UpdateInterval = caddy.Duration(interval)
		default:
			return nil, d.Errf("unrecognized ip_location global subdirective %q", d.Val())
		}
	}
	return httpcaddyfile.App{Name: "ip_location", Value: caddyconfig.JSON(app, nil)}, nil
}

// ip_location [<matcher>] [<local-mmdb-path>]
func parseCaddyfile(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
	h.Next()
	args := h.RemainingArgs()
	if h.Next() {
		return nil, h.Err("configure managed downloads in the global ip_location option")
	}
	// A single absolute path denotes a local database. A named matcher or *
	// can stand alone to match requests using the global database.
	var matcher caddy.ModuleMap
	matcherOnly := len(args) == 1 && (strings.HasPrefix(args[0], "@") || args[0] == "*")
	if len(args) == 2 || matcherOnly {
		h.Reset()
		h.Next()
		var ok bool
		var err error
		matcher, ok, err = h.MatcherToken()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, h.Errf("expected a request matcher, got %q", h.Val())
		}
		args = args[1:]
	}
	handler := new(Handler)
	if len(args) > 1 {
		return nil, h.ArgErr()
	}
	if len(args) == 1 {
		handler.MMDB = args[0]
		if handler.MMDB == "" {
			return nil, h.Err("empty MMDB path")
		}
	}
	return h.NewRoute(matcher, handler), nil
}
