# Forward proxy

This package registers `http.handlers.forward_proxy` and the `forward_proxy`
Caddyfile directive. It handles ordinary HTTP requests and TCP CONNECT tunnels.
A separate [local Caddy client](../proxy-server/) can prefer HTTP/3 over QUIC
and fall back to HTTP/2 over TLS. The [embedded Rust client](../rust/README.md#embedding-an-https-forward-proxy)
also supports this transport order for local HTTP and SOCKS5 TCP listeners.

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
			hide_via true
			hide_ip true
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
- Repeat `basic_auth <username> <password>` for additional static accounts,
  or configure the SecretHub delegation described below. The two authentication
  modes are mutually exclusive. Invalid credentials receive 407.
- `protocols` defaults to `h3 h2`. Set a list of allowed versions from `h1`,
  `h2` and `h3`. A disallowed version returns 505 before authentication.
  The client chooses the order in which to try allowed versions.
- `ports` defaults to `80 443`. Both HTTP and CONNECT use a direct TCP dialer
  that checks the destination port and filters private, loopback, link-local,
  shared and transition addresses. It connects to an approved numeric DNS
  result. Blocked destinations return 403. DNS and connection failures return
  502. Environment proxy settings are ignored.
- Use CONNECT for HTTPS. The application negotiates TLS directly with the
  destination. HTTP/2 and HTTP/3 each use one bidirectional stream per tunnel.
- For ordinary HTTP, send an absolute `http://` URL over H1. Native H2/H3
  requests require exactly one `Proxy-Target-Scheme: http` header because
  the HTTP server discards the destination `:scheme` before calling Caddy.
  The local relay sets this automatically. Missing or conflicting destination
  information returns 400. The proxy removes this header before forwarding.

### SecretHub Agent authentication

Build Caddy with this plugin and
`github.com/gsmlg-dev/secrethub/caddy-secrethub-pki`. The binary must register
`http.handlers.secrethub_http_auth`. Configure a dedicated Agent provider with
field `http_proxy`, bound to a Core-authorized HTTP proxy verifier document.
See [SecretHub authentication setup](https://github.com/gsmlg-dev/secrethub/blob/main/docs/deployment/caddy-authentication.md)
for the binding, source read grant, private socket permissions, and verifier
rotation workflow.

Replace the `basic_auth` lines in the existing TLS proxy route with this block.
Socket paths and binding IDs belong in configuration. Passwords and verifier
values remain in the SecretHub workflow.

```caddyfile
forward_proxy proxy.example.com {
	protocols h3 h2
	ports 80 443
	secrethub_auth {
		socket /run/secrethub-credentials/forward-proxy.sock
		realm SecretHub
		timeout 5s
	}
}
```

The equivalent handler JSON contains `"secrethub_auth": {"socket":
"/run/secrethub-credentials/forward-proxy.sock", "realm": "SecretHub",
"timeout": 5000000000}`. Timeout is in nanoseconds in JSON, defaults to five
seconds, and accepts one millisecond through thirty seconds. Authentication
mode is fixed to `proxy`. This block accepts only `socket`, `realm` and
`timeout`. A configuration combining it with `accounts`, `username`,
`password`, or Caddyfile `basic_auth` is rejected. A missing authentication
module or an invalid socket configuration prevents startup.

For matching proxy SNI and an allowed HTTP version, the handler delegates the
request directly to the SecretHub module before forwarding or dialing a
CONNECT target. Missing and rejected credentials receive a 407 challenge.
An unavailable Agent, Core authorization, or audit journal returns 503.
Successful authentication consumes `Proxy-Authorization` and preserves
`Authorization` for the destination. Client headers never select another
binding or authorize forwarding independently of the Agent decision. Existing
port restrictions, DNS address filtering, privacy settings and protocol defaults
continue to apply. Other TLS names continue through the Caddy route.

Each new authentication checks the Core binding and source revision. Disable
or rotate the binding through SecretHub to affect subsequent requests. Existing
CONNECT tunnels continue until their normal shutdown. Verify a packaged build
against the real Agent and authorized destinations before migrating a live
proxy. See [integration issue #2](https://github.com/gsmlg-dev/caddy-plugins/issues/2).

### HTTP privacy

Both settings default to `true` on `forward_proxy` and `proxy_server`. You can
omit both lines in the example. A bare `hide_via` or `hide_ip` also means
`true`. Each option may appear once. In JSON, use the same names with boolean
values, for example `"hide_via": false, "hide_ip": true` to identify the proxy
while keeping the client address private.

| Option | Default behavior | With `false` |
| --- | --- | --- |
| `hide_via` | Strip `Via` from forwarded request headers, request trailers and final response headers. Add no Caddy entry. | Preserve the existing chain and append Caddy's `Via` entry to request and response headers. |
| `hide_ip` | Send no client IP headers to the destination. | Set `Forwarded` and `X-Forwarded-For` from the connection peer IP, without the source port. Omit both if the peer address cannot be parsed. |

The proxy discards client-supplied `Forwarded`, `X-Forwarded-For`,
`X-Original-Forwarded-For`, `X-Real-IP`, `Client-IP`, `X-Client-IP`,
`CF-Connecting-IP`, `CF-Connecting-IPv6` and `True-Client-IP` from request
headers and trailers in either mode. For example, with `hide_ip false` a peer
at `[2001:db8::1]:1234` produces `Forwarded: for="[2001:db8::1]"` and
`X-Forwarded-For: 2001:db8::1`.

These settings apply to ordinary HTTP forwarding. CONNECT carries the
application's bytes unchanged. Destinations still see the proxy's egress IP.
Applications can send identifying information in cookies, custom fields or
tunnel payloads. The settings do not change Caddy's access logs.

### Tunnel shutdown

HTTP/3 uses a QUIC FIN to finish the download independently of the upload.
After that FIN, one minute without upload progress closes the remaining side.
Go's HTTP/2 server cannot send END_STREAM while continuing to read a request.
The relay and server therefore negotiate `Proxy-Tunnel-Framing: chunked` on
H2 CONNECT. Only when both peers send this header does the response carry
chunk-framed data. A zero chunk signals the end of the download while uploads
can continue. This framing is internal to the tunnel.

Standard H2 CONNECT clients still receive raw bytes. After the origin finishes
sending, the proxy allows their uploads to drain until one second of inactivity.
Clients that must see EOF before sending more data need H3 or the updated relay.
H1 CONNECT uses the underlying connection for half-close support, so Caddy's
access-log recorder does not count bytes transferred after hijacking.

## Existing deployments

Upgrade the relay first. Older relays and third-party clients that omit
`Proxy-Target-Scheme` must use CONNECT or H1 absolute-form requests for
ordinary HTTP. Standard HTTPS CONNECT requires no extra header.

`proxy_server` from the [proxy-server package](../proxy-server/) shares this
implementation and retains its original protocol defaults. The aggregate
`all` package registers both directives.

This plugin uses the same module ID as `github.com/caddyserver/forwardproxy`.
Include only one of those two packages in each binary. When migrating from
a chained proxy such as 3proxy, configure the TLS domain and accounts above.
Remove `upstream` and `acl` from the handler. Review destination ports, DNS
and any restrictions previously enforced by the other proxy before switching
to direct egress. Bare `hide_ip` and `hide_via` can stay in the configuration.
For clients using HTTP/1.1, include `h1` in `protocols`.
