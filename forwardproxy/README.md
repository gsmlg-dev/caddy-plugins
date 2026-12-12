# Forward proxy

This package registers `http.handlers.forward_proxy` and the `forward_proxy`
Caddyfile directive. It handles ordinary HTTP requests and TCP CONNECT tunnels.
A separate [local Caddy client](../proxy-server/) can prefer HTTP/3 over QUIC
and fall back to HTTP/2 over TLS.

## Build and configure

From the repository root, build the standalone plugin with xcaddy:

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/forwardproxy \
  --replace github.com/gsmlg-dev/caddy-plugins=.
```

Point both names at the server, allow TCP and UDP 443, and supply the proxy
credentials through the service environment. Keep the catch-all site in the
address list. The HTTP authority identifies the destination, while TLS SNI
selects the proxy domain. Server-wide `strict_sni_host` conflicts with this
routing model.

```caddyfile
https://, proxy.example.com, web.example.com {
	route {
		forward_proxy proxy.example.com {
			basic_auth {env.PROXY_USER} {env.PROXY_PASSWORD}
			protocols h3 h2
			ports 80 443
		}

		@web {
			host web.example.com
			expression `{http.request.tls.server_name} == "web.example.com"`
		}
		respond @web "Web site" 200
		respond 404
	}
}
```

Use an HTTPS proxy client directly, or configure the local relay with
`upstream https://proxy.example.com:443` and `protocol h3 h2`. This curl
example prompts for the proxy password:

```sh
curl --proxy-http2 --proxy https://proxy.example.com:443 \
  --proxy-user alice https://example.org/
```

## Policy

- `forward_proxy <domain>` selects one TLS SNI. Other names continue through
  the Caddy route.
- Repeat `basic_auth <username> <password>` for additional accounts. At least
  one account is required. Invalid credentials receive 407.
- `protocols` defaults to `h3 h2`. Set a list of allowed versions from `h1`,
  `h2` and `h3`. A disallowed version returns 505 before authentication.
  The client chooses the order in which to try allowed versions.
- `ports` defaults to `80 443`. Both HTTP and CONNECT use a direct TCP dialer
  that checks the destination port and filters private, loopback, link-local,
  shared and transition addresses. It connects to an approved numeric DNS
  result. Blocked destinations return 403. DNS and connection failures return
  502. Environment proxy settings are ignored.
- CONNECT carries the application's TLS conversation with the destination.
  HTTP/2 and HTTP/3 each use one bidirectional stream per tunnel.

## Existing deployments

`proxy_server` from the [proxy-server package](../proxy-server/) shares this
implementation and retains its original protocol defaults. The aggregate
`all` package registers both directives.

This plugin uses the same module ID as `github.com/caddyserver/forwardproxy`.
Include only one of those two packages in each binary. When migrating, use
the explicit domain and options shown above. The upstream plugin's
`upstream`, `acl`, and other plugin-specific options are outside this
configuration format.
