package vpn

import (
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
)

func parseDHCP(d *caddyfile.Dispenser) (*dhcp.Config, error) {
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	var cfg dhcp.Config
	level := d.Nesting()
	for d.NextBlock(level) {
		switch d.Val() {
		case "server":
			if cfg.Server != "" || !d.AllArgs(&cfg.Server) {
				return nil, d.ArgErr()
			}
		case "relay_address":
			if cfg.RelayAddress != "" || !d.AllArgs(&cfg.RelayAddress) {
				return nil, d.ArgErr()
			}
		case "subnet":
			if cfg.Subnet != "" || !d.AllArgs(&cfg.Subnet) {
				return nil, d.ArgErr()
			}
		case "allowed_routes":
			if cfg.AllowedRoutes != nil {
				return nil, d.ArgErr()
			}
			cfg.AllowedRoutes = d.RemainingArgs()
			if len(cfg.AllowedRoutes) == 0 {
				return nil, d.ArgErr()
			}
		case "allowed_dns":
			if cfg.AllowedDNS != nil {
				return nil, d.ArgErr()
			}
			cfg.AllowedDNS = d.RemainingArgs()
			if len(cfg.AllowedDNS) == 0 {
				return nil, d.ArgErr()
			}
		default:
			return nil, d.Errf("unknown dhcp option %q", d.Val())
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, d.Err(err.Error())
	}
	return &cfg, nil
}

func parseMDNS(d *caddyfile.Dispenser) (*mdns.Config, error) {
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	var cfg mdns.Config
	level := d.Nesting()
	for d.NextBlock(level) {
		switch d.Val() {
		case "interfaces":
			if cfg.Interfaces != nil {
				return nil, d.ArgErr()
			}
			cfg.Interfaces = d.RemainingArgs()
		case "ipv4":
			if cfg.IPv4 || d.NextArg() {
				return nil, d.ArgErr()
			}
			cfg.IPv4 = true
		case "ipv6":
			if cfg.IPv6 || d.NextArg() {
				return nil, d.ArgErr()
			}
			cfg.IPv6 = true
		case "services":
			if cfg.Services != nil {
				return nil, d.ArgErr()
			}
			cfg.Services = d.RemainingArgs()
			if len(cfg.Services) == 0 {
				return nil, d.ArgErr()
			}
		default:
			return nil, d.Errf("unknown mdns option %q", d.Val())
		}
	}
	if err := cfg.Validate(""); err != nil {
		return nil, d.Err(err.Error())
	}
	return &cfg, nil
}
