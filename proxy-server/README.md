# Proxy server

Run Caddy on the client to accept ordinary HTTP proxy requests and HTTPS
CONNECT from local applications. The example prefers a shared QUIC connection
to the proxy domain and uses HTTP/2 over TLS when QUIC is unavailable.
The remote Caddy authenticates the relay, then opens a TCP connection to the
requested destination. The application verifies the destination's HTTPS certificate.

Build either role with the same package:

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/proxy-server \
  --replace github.com/gsmlg-dev/caddy-plugins=.
```

Run this from the repository root when building a working checkout.

## Remote

Point the proxy and web domain names at the remote host and allow TCP and UDP
443. Configure the names and the web handler in the
[server Caddyfile](examples/Caddyfile.server). Supply `PROXY_USER` and
`PROXY_PASSWORD` through the service manager and run:

```sh
./caddy run --adapter caddyfile --config proxy-server/examples/Caddyfile.server
```

The HTTPS catch-all includes both names for automatic certificate management.
The explicit `route` runs `proxy_server` first. It selects connections by the
TLS **SNI**: the HTTP Host or CONNECT authority identifies the destination of
the proxy request. Other SNI values fall through to the web routes. Keep these
routes on the same listener. A server-wide `strict_sni_host` setting on that
listener conflicts with forward proxy requests to other hosts.

`proxy_server <domain>` requires `basic_auth <username> <password>`. Repeat
`basic_auth` to configure multiple accounts with distinct usernames. Runtime
placeholders such as `{env.PROXY_PASSWORD}` keep resolved credentials out of
the adapted JSON. Requests without valid proxy credentials receive 407. The
handler uses this repository's [forward proxy implementation](../forwardproxy/)
for HTTP and CONNECT. Both paths dial checked public IP addresses directly
and ignore proxy environment variables. Destination ports default to 80 and
443. Use `ports 80 443 8443` to replace the list.

The remote `proxy_server` defaults to `hide_via true` and `hide_ip true`.
Ordinary HTTP requests omit the proxy's `Via` entry and the client IP.
Set `hide_via false` to append `Via` in both directions or `hide_ip false`
to send the peer IP in `Forwarded` and `X-Forwarded-For`. CONNECT payloads
stay unchanged. See [HTTP privacy](../forwardproxy/#http-privacy) for the
complete header policy and JSON settings.

The `proxy-server` build registers `proxy_server`, `proxy_client` and `proxy_pac`.
For a standalone `forward_proxy` directive, build the `forwardproxy` package.
Existing `proxy_server` configurations continue to accept HTTP/1.1 when
`protocols` is omitted. The standalone directive defaults to H3 and H2.

An existing Caddy HTTPS forward proxy that supports HTTP/3 and Basic proxy
authentication can also serve as the upstream. A host that already routes
TCP and UDP 443 by SNI can keep that routing and terminate the proxy domain on
its own Caddy listener.

The remote `proxy_server` also works on its own with compatible HTTPS proxy
clients. Set `protocols h3 h2` to accept HTTP/3 and HTTP/2 for the proxy
domain. An HTTP/1.1 proxy request then receives 505. The policy applies to
this handler, so other SNI sites keep their own protocol settings. Omitting
`protocols` preserves the existing behavior. For example, to connect
directly over HTTP/2 with curl and enter the proxy password at the prompt:

```sh
curl --proxy-http2 --proxy https://proxy.example.com:443 \
  --proxy-user alice https://example.org/
```

## Local

Use the same credentials and change the upstream in the
[client Caddyfile](examples/Caddyfile.client). Start it with:

```sh
./caddy run --adapter caddyfile --config proxy-server/examples/Caddyfile.client
curl --noproxy '' --proxy http://127.0.0.1:3128 http://example.org/
curl --noproxy '' --proxy http://127.0.0.1:3128 https://example.org/
```

`proxy_client` accepts proxy traffic from loopback peers by default. Use a catch-all site
address and `bind 127.0.0.1`. A site matching only Host `localhost` would miss
requests for other destinations. The listener accepts HTTP/1.1, including
CONNECT. Supported upstream schemes are `h3://`, `h2://`, `https://` and
`http://`. With an `https://` upstream, `protocol h3 h2` gives H3 up to two
seconds to establish a connection and receive peer settings. If that fails,
the relay tries H2 over TLS and waits 30 seconds before attempting H3 again.
The next request after that interval can switch back to H3. Protocol
selection happens before sending the HTTP request or CONNECT. A proxy response
such as 407 or 502 is final for that attempt. If both transports fail, the
relay reports an error. The policy excludes HTTP/1.1.

Use `h3://` or `h2://` to pin a single upstream protocol. The existing
`protocol auto` on an `https://` upstream uses TCP/TLS ALPN for H2 or H1.
All TLS modes verify the proxy certificate. The relay log records the actual
upstream protocol as `proto=h3` or `proto=h2` for both GET and CONNECT.
Inside an HTTPS CONNECT tunnel the application negotiates TLS with the
destination independently.

Upgrade `proxy_client` before the remote proxy. The relay accepts absolute
`http://` URLs and requires CONNECT for HTTPS. It sets `Proxy-Target-Scheme: http`
when sending native HTTP requests over H2 or H3. Older relays omit this header
and receive 400 from an updated server for those requests. The relay also
negotiates [H2 tunnel half-close support](../forwardproxy/#tunnel-shutdown)
and uses raw CONNECT when the upstream does not acknowledge the offer.

Once a native H2 or H3 request has been submitted, the relay does not resend
it on a new connection after an uncertain failure. A 502 in this case does
not establish whether the origin processed the request. The next request
can use a new connection.

For a fixed H3 upstream that accepts only CONNECT, add `tunnel_http` to
`proxy_client`. Ordinary HTTP then travels inside an authenticated H3
CONNECT stream to the origin's port. The relay reuses these connections
per origin. The default sends ordinary HTTP requests natively over H3.

## Trusted client networks

To share the relay with approved LAN or VPN clients, bind it to the gateway's
private address and set `trusted_clients` inside `proxy_client`. Replace the
example address and networks with your own. Restrict the listener in the
host firewall too.

```caddyfile
http://:3128 {
	bind 10.20.0.1 fd42:4::1
	proxy_client {
		trusted_clients 10.20.0.0/24 10.77.0.0/24 fd42:4::/64
		upstream https://proxy.example.com:443
		protocol h3 h2
		basic_auth {env.PROXY_USER} {env.PROXY_PASSWORD}
	}
}
```

The equivalent field in the JSON handler is
`"trusted_clients": ["10.20.0.0/24", "10.77.0.0/24", "fd42:4::/64"]`.
Use one nonempty list of network prefixes. Use `/32` or `/128` for a single
host. The relay rejects `/0` and networks with host bits set.

An explicit list **replaces** the loopback default. Include `127.0.0.0/8`
and `::1/128` to keep local access and bind the corresponding addresses
if needed. IPv4-mapped IPv6 addresses match their IPv4 equivalents.
The relay checks the TCP peer and ignores forwarding headers for this
decision. A denied proxy request or [PAC download](#pac-and-routing) receives
403 before any rule lookup or dial. Ordinary site requests and standalone
`proxy_pac` handlers need their own access controls.

`basic_auth` authenticates the relay to its upstream. Every allowed peer
can use that identity and, with `pac_routing` enabled, can reach destinations
selected for direct access from the gateway. Restrict outbound access
accordingly. An upstream rejection or connection failure never changes
an upstream route to direct.

## Destination policy

Use these optional settings inside `proxy_client` to restrict what trusted
clients can reach. They apply with or without `pac_routing`.

```caddyfile
allowed_http_ports 80 8000-8100
allowed_connect_ports 443
denied_destination_cidrs 127.0.0.0/8 ::1/128
```

The same settings in a JSON handler use arrays of strings.

```json
{
  "handler": "proxy_client",
  "upstream": "https://proxy.example.com",
  "allowed_http_ports": ["80", "8000-8100"],
  "allowed_connect_ports": ["443"],
  "denied_destination_cidrs": ["127.0.0.0/8", "::1/128"]
}
```

Each list may appear once and must contain at least one entry. Omit a list
to leave that restriction disabled. Ports are decimal numbers from 1 to
65535 or inclusive ranges. An HTTP URL without a port uses 80. CONNECT
requires an explicit port. The HTTP list also covers `tunnel_http`.

The relay rejects disallowed ports and denied IP literals with 403 before
choosing a route. For direct connections it also checks every resolved IP
immediately before dialing. IPv4-mapped addresses match IPv4 networks.
Use network prefixes without host bits and include both address families.

For a hostname routed upstream, the relay sends the name to the upstream
without resolving it locally. **Configure destination checks on the upstream**
to control the addresses it resolves. The local list does not restrict the
address of the proxy itself. A refusal never changes the selected route.
These rules apply only to requests sent through the relay. A browser following
a PAC `DIRECT` instruction bypasses it.

## PAC and routing

`proxy_client` serves all three formats on the proxy port by default. With the
[client example](examples/Caddyfile.client), use one of these URLs directly.

| URL | Format | Rules |
| --- | --- | --- |
| `http://localhost:3128/pac` | Browser PAC | JavaScript selects the advertised proxy or `DIRECT` for domains and IP networks |
| `http://localhost:3128/auto-proxy` | AutoProxy 0.2.9 | Domain and TLD rules only. IP and CIDR rules are omitted |
| `http://localhost:3128/yellow-dogxy` | YellowDogxy Conditions | Plain text with `!Ip:` and `!Suffix:` exceptions, then `Ip:` and `Suffix:` proxy rules for IPv4, IPv6 and domains |

Only direct GET and HEAD requests to these exact paths select a file. Query
strings are allowed. Other site requests pass to the next handler. Requests
sent through the proxy with an absolute URL such as `http://example.org/pac`
still go to that destination. All three downloads follow `trusted_clients`.

The browser PAC advertises the local IP and port that accepted the request,
for example `PROXY 127.0.0.1:3128`. If clients need a different address, set
`pac_proxy "PROXY gateway.example.com:3128"` inside `proxy_client` or set
`"pac_proxy": "PROXY gateway.example.com:3128"` in JSON. For AutoProxy and
YellowDogxy, select the proxy separately in the subscribing client. Both
lists use UTF-8 text without Base64 encoding.

For example, put `example.org` in `domains.txt` and `direct.example.org`
in `noproxy.txt`. AutoProxy emits `@@||direct.example.org` before
`||example.org`. YellowDogxy emits `!Suffix: direct.example.org` before
`Suffix: example.org`. A custom `192.0.2.0/24` proxy rule also produces
`Ip: 192.0.2.0/24` in YellowDogxy.

By default the relay sends all proxied requests upstream. Add `pac_routing`
inside `proxy_client` to route them using the same rules as the downloads.
The `gfwlist`, `domains` and `noproxy` paths default to `gfwlist.txt`,
`domains.txt` and `noproxy.txt` in the working directory. A missing default
gfwlist uses the embedded copy, and the two custom lists are optional.
Changed rule files are reloaded on use.

For a separate listener, the standalone `proxy_pac` directive still accepts
the same rule paths and `proxy "PROXY host:port"` (default
`PROXY 127.0.0.1:3128`). It serves the two lists on their exact paths and
browser PAC on all other paths, including `/` and `/proxy.pac`. Restrict
access separately because the files expose your routing rules.

The no-proxy list takes priority, followed by custom proxy rules, gfwlist,
then direct access. Domain suffixes, TLDs and IP/CIDR custom rules are
supported. Browser PAC generation for IPv6-only CIDR configurations has an
inherited issue; relay-side matching works independently.
[Upstream issue](https://github.com/gsmlg-ci/proxy-server/issues/1)

The relay, generated-PAC logic and rule snapshot are ported from
[gsmlg-ci/proxy-server v0.1.5](https://github.com/gsmlg-ci/proxy-server/tree/17896166bae37145321e621d54a8dbe7a212e405).
The AutoProxy and YellowDogxy generators are from
[gsmlg-ci/proxy-server v0.1.7](https://github.com/gsmlg-ci/proxy-server/commit/10a4385190b3764c8de10fe186144a7ee2860912).
See the [component licenses](../LICENSES.md).
