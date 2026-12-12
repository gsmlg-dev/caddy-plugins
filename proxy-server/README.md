# Proxy server

Run Caddy on the client to accept ordinary HTTP proxy requests and HTTPS
CONNECT from local applications. With an `h3://` upstream, the relay opens
streams on a shared QUIC connection to the proxy domain. The remote Caddy
authenticates the relay, then opens a TCP connection to the requested
destination. The application still verifies the destination's HTTPS certificate.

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
handler delegates HTTP and CONNECT to Caddy's forwardproxy with target-address
checks on DNS results, and accepts destination TCP ports 80 and 443 by default.
Use `ports 80 443 8443` to replace the list. Run the remote with direct egress:
ordinary HTTP requests that would select an environment-provided proxy are
rejected so the destination checks apply to the actual origin.

An existing Caddy HTTPS forward proxy that supports HTTP/3 and Basic proxy
authentication can also serve as the upstream. A host that already routes
TCP and UDP 443 by SNI can keep that routing and terminate the proxy domain on
its own Caddy listener.

## Local

Use the same credentials and change the upstream in the
[client Caddyfile](examples/Caddyfile.client). Start it with:

```sh
./caddy run --adapter caddyfile --config proxy-server/examples/Caddyfile.client
curl --noproxy '' --proxy http://127.0.0.1:3128 http://example.org/
curl --noproxy '' --proxy http://127.0.0.1:3128 https://example.org/
```

`proxy_client` accepts proxy traffic from loopback peers. Use a catch-all site
address and `bind 127.0.0.1`; a site matching only Host `localhost` would miss
requests for other destinations. The listener accepts HTTP/1.1, including
CONNECT. Supported upstream schemes are `h3://`, `h2://`, `https://` and
`http://`. The optional `protocol` setting selects `auto`, `h1`, `h2` or
`h3`. Protect upstream credentials with TLS. The client validates the proxy
certificate against its trust store. H3 uses UDP directly and does not fall
back to TCP. For a successful request the relay log includes `route=upstream`,
`proto=h3` and the status. Check these fields for both GET and CONNECT.

For an H3 upstream that accepts only CONNECT, add `tunnel_http` to
`proxy_client`. Ordinary HTTP then travels inside an authenticated H3
CONNECT stream to the origin's port. The relay reuses these connections
per origin. The default sends ordinary HTTP requests natively over H3.

## PAC and routing

Point a browser at `http://127.0.0.1:1080/` to use `proxy_pac`. It advertises
`PROXY 127.0.0.1:3128` for matching hosts. Set `proxy "PROXY host:port"`
inside `proxy_pac` to change the advertised directive.

By default every request explicitly sent to `proxy_client` goes upstream. To
apply the PAC rules inside the relay too, add `pac_routing` inside
`proxy_client`. Both handlers accept `gfwlist`, `domains` and `noproxy` file
paths. Defaults are `gfwlist.txt`, `domains.txt` and `noproxy.txt` in the
working directory. A missing default gfwlist uses the embedded copy, and the
two custom lists are optional. Changed rule files are reloaded on use. Use
the same file paths in both handlers to keep their routing decisions aligned.

The no-proxy list takes priority, followed by custom proxy rules, gfwlist,
then direct access. Domain suffixes, TLDs and IP/CIDR custom rules are
supported. Browser PAC generation for IPv6-only CIDR configurations has an
inherited issue; relay-side matching works independently.
[Upstream issue](https://github.com/gsmlg-ci/proxy-server/issues/1)

The relay, generated-PAC logic and rule snapshot are ported from
[gsmlg-ci/proxy-server v0.1.5](https://github.com/gsmlg-ci/proxy-server/tree/17896166bae37145321e621d54a8dbe7a212e405).
See the [component licenses](../LICENSES.md).
