// Package all registers all buildable Caddy plugins maintained in this module.
// The unfinished IP Location draft is intentionally not imported.
package all

import (
	_ "github.com/gsmlg-dev/caddy-plugins/adminui"
	_ "github.com/gsmlg-dev/caddy-plugins/dns/route53"
	_ "github.com/gsmlg-dev/caddy-plugins/handlerplugin"
	_ "github.com/gsmlg-dev/caddy-plugins/oauth2"
	_ "github.com/gsmlg-dev/caddy-plugins/proxydump"
	_ "github.com/gsmlg-dev/caddy-plugins/storage/s3"
)
