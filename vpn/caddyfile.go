package vpn

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

func init() {
	httpcaddyfile.RegisterGlobalOption("vpn", parseGlobal)
	httpcaddyfile.RegisterHandlerDirective("vpn", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		handler := new(Handler)
		return handler, handler.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("vpn", httpcaddyfile.Before, "respond")
}

func parseGlobal(d *caddyfile.Dispenser, existing any) (any, error) {
	d.Next()
	if existing != nil {
		return nil, d.Err("vpn already configured")
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	app := &App{Servers: make(map[string]server.Config), Clients: make(map[string]client.Config)}
	for d.NextBlock(0) {
		switch d.Val() {
		case "config":
			if err := loadJSON(d, app); err != nil {
				return nil, err
			}
		case "server":
			var name string
			if !d.AllArgs(&name) {
				return nil, d.ArgErr()
			}
			if _, ok := app.Servers[name]; ok {
				return nil, d.Err("duplicate VPN server")
			}
			cfg, err := parseServer(d)
			if err != nil {
				return nil, err
			}
			app.Servers[name] = cfg
		case "client":
			var name string
			if !d.AllArgs(&name) {
				return nil, d.ArgErr()
			}
			if _, ok := app.Clients[name]; ok {
				return nil, d.Err("duplicate VPN client")
			}
			var cfg client.Config
			configured := false
			level := d.Nesting()
			for d.NextBlock(level) {
				if d.Val() != "config" || configured {
					return nil, d.Err("VPN client block requires one config <JSON-file>")
				}
				if err := loadJSON(d, &cfg); err != nil {
					return nil, err
				}
				configured = true
			}
			if !configured {
				return nil, d.Err("VPN client requires config <JSON-file>")
			}
			app.Clients[name] = cfg
		default:
			return nil, d.Errf("unknown VPN option %q", d.Val())
		}
	}
	return httpcaddyfile.App{Name: "vpn", Value: caddyconfig.JSON(app, nil)}, nil
}

func loadJSON(d *caddyfile.Dispenser, out any) error {
	var path string
	if !d.AllArgs(&path) {
		return d.ArgErr()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return d.Errf("reading VPN config: %v", err)
	}
	if len(data) > 1<<20 {
		return d.Err("VPN config exceeds 1 MiB")
	}
	if !json.Valid(data) {
		return d.Err("invalid VPN JSON")
	}
	if err = caddy.StrictUnmarshalJSON(data, out); err != nil {
		return d.Errf("invalid VPN JSON: %v", err)
	}
	return nil
}

func parseServer(d *caddyfile.Dispenser) (server.Config, error) {
	cfg := server.Config{Identities: make(map[string]server.Identity)}
	level := d.Nesting()
	for d.NextBlock(level) {
		switch d.Val() {
		case "config":
			if err := loadJSON(d, &cfg); err != nil {
				return cfg, err
			}
		case "server_names":
			cfg.ServerNames = d.RemainingArgs()
			if len(cfg.ServerNames) == 0 {
				return cfg, d.ArgErr()
			}
		case "auth_mode":
			if cfg.AuthMode != "" || !d.AllArgs(&cfg.AuthMode) || (cfg.AuthMode != "mtls" && cfg.AuthMode != "token") {
				return cfg, d.Err("auth_mode requires token or mtls, specified once")
			}
		case "client_ca_file":
			if cfg.ClientCAFile != "" || !d.AllArgs(&cfg.ClientCAFile) || cfg.ClientCAFile == "" {
				return cfg, d.Err("client_ca_file requires one PEM file, specified once")
			}
		case "listen":
			if !d.AllArgs(&cfg.Listen) {
				return cfg, d.ArgErr()
			}
		case "certificate":
			if !d.AllArgs(&cfg.CertificateFile, &cfg.KeyFile) {
				return cfg, d.ArgErr()
			}
		case "mtu":
			n, err := integer(d)
			if err != nil {
				return cfg, err
			}
			cfg.MTU = n
		case "max_connections":
			n, err := integer(d)
			if err != nil {
				return cfg, err
			}
			cfg.MaxConnections = n
		case "idle_timeout":
			var value string
			if !d.AllArgs(&value) {
				return cfg, d.ArgErr()
			}
			duration, err := caddy.ParseDuration(value)
			if err != nil {
				return cfg, d.Errf("invalid idle timeout: %v", err)
			}
			cfg.IdleTimeout = duration
		case "identity":
			var name string
			if !d.AllArgs(&name) {
				return cfg, d.ArgErr()
			}
			if _, exists := cfg.Identities[name]; exists {
				return cfg, d.Err("duplicate identity")
			}
			identity, err := parseIdentity(d)
			if err != nil {
				return cfg, err
			}
			cfg.Identities[name] = identity
		default:
			return cfg, d.Errf("unknown VPN server option %q", d.Val())
		}
	}
	return cfg, nil
}

func parseIdentity(d *caddyfile.Dispenser) (server.Identity, error) {
	var identity server.Identity
	level := d.Nesting()
	for d.NextBlock(level) {
		switch d.Val() {
		case "dhcp":
			if identity.DHCP != nil {
				return identity, d.Err("duplicate dhcp block")
			}
			var err error
			identity.DHCP, err = parseDHCP(d)
			if err != nil {
				return identity, err
			}
		case "mdns":
			if identity.MDNS != nil {
				return identity, d.Err("duplicate mdns block")
			}
			var err error
			identity.MDNS, err = parseMDNS(d)
			if err != nil {
				return identity, err
			}
		case "on_connect":
			if identity.OnConnect != "" || !d.AllArgs(&identity.OnConnect) || identity.OnConnect == "" {
				return identity, d.ArgErr()
			}
		case "on_disconnect":
			if identity.OnDisconnect != "" || !d.AllArgs(&identity.OnDisconnect) || identity.OnDisconnect == "" {
				return identity, d.ArgErr()
			}
		case "disabled":
			if identity.Disabled || d.NextArg() {
				return identity, d.Err("disabled takes no arguments and may appear once")
			}
			identity.Disabled = true
		case "client_dns_name":
			if identity.ClientDNSName != "" || !d.AllArgs(&identity.ClientDNSName) || identity.ClientDNSName == "" {
				return identity, d.Err("client_dns_name requires one exact DNS name, specified once")
			}
		case "token":
			if !d.AllArgs(&identity.Token) {
				return identity, d.ArgErr()
			}
		case "modes":
			identity.Modes = d.RemainingArgs()
		case "allowed_cidrs":
			identity.AllowedCIDRs = d.RemainingArgs()
		case "allowed_ports":
			ports := d.RemainingArgs()
			if len(ports) == 0 {
				return identity, d.ArgErr()
			}
			for _, raw := range ports {
				port, err := strconv.ParseUint(raw, 10, 16)
				if err != nil || port == 0 {
					return identity, d.Err("invalid allowed port")
				}
				identity.AllowedPorts = append(identity.AllowedPorts, uint16(port))
			}
		case "addresses":
			identity.Addresses = d.RemainingArgs()
		case "routes":
			identity.Routes = d.RemainingArgs()
		case "dns":
			identity.DNS = d.RemainingArgs()
		case "max_flows":
			n, err := integer(d)
			if err != nil {
				return identity, err
			}
			identity.MaxFlows = n
		case "device":
			var err error
			identity.Device, err = parseDevice(d)
			if err != nil {
				return identity, err
			}
		default:
			return identity, d.Errf("unknown VPN identity option %q", d.Val())
		}
	}
	return identity, nil
}

func parseDevice(d *caddyfile.Dispenser) (device.Config, error) {
	var cfg device.Config
	if d.NextArg() {
		return cfg, d.ArgErr()
	}
	level := d.Nesting()
	for d.NextBlock(level) {
		switch d.Val() {
		case "name":
			if !d.AllArgs(&cfg.Name) {
				return cfg, d.ArgErr()
			}
		case "mtu":
			n, err := integer(d)
			if err != nil {
				return cfg, err
			}
			cfg.MTU = n
		case "addresses":
			cfg.Addresses = d.RemainingArgs()
		case "routes":
			cfg.Routes = d.RemainingArgs()
		case "dns":
			cfg.DNS = d.RemainingArgs()
		case "configure":
			if d.NextArg() {
				return cfg, d.ArgErr()
			}
			cfg.Configure = true
		default:
			return cfg, d.Errf("unknown TUN option %q", d.Val())
		}
	}
	return cfg, nil
}
func integer(d *caddyfile.Dispenser) (int, error) {
	var value string
	if !d.AllArgs(&value) {
		return 0, d.ArgErr()
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, d.Errf("invalid integer: %s", fmt.Sprint(value))
	}
	return n, nil
}
