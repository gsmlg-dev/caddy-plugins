// Package all registers all buildable Caddy plugins maintained in this module.
package all

import (
	_ "github.com/gsmlg-dev/caddy-plugins/adminui"
	_ "github.com/gsmlg-dev/caddy-plugins/dns/route53"
	_ "github.com/gsmlg-dev/caddy-plugins/forwardproxy"
	_ "github.com/gsmlg-dev/caddy-plugins/handlerplugin"
	_ "github.com/gsmlg-dev/caddy-plugins/ip-location"
	_ "github.com/gsmlg-dev/caddy-plugins/oauth2"
	_ "github.com/gsmlg-dev/caddy-plugins/proxy-server"
	_ "github.com/gsmlg-dev/caddy-plugins/proxydump"
	_ "github.com/gsmlg-dev/caddy-plugins/storage/s3"
	_ "github.com/gsmlg-dev/caddy-plugins/vpn"
)
