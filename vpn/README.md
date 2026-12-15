# VPN application for Caddy

This plugin adds an authenticated VPN server and Go VPN client runtime to
Caddy. This is an initial implementation; built-in system TUN setup targets
Linux, and the platform/packet-routing limits are listed in [CLIENTS.md](CLIENTS.md).
A single binary can run either role or both roles. The Go client is also
available as `cmd/caddy-vpn-client`; the independent Rust client lives in
[`../rust/vpn-client`](../rust/vpn-client).

The wire protocol is described in [`spec/PROTOCOL.md`](spec/PROTOCOL.md).
Client configuration, policy routing, node groups and local proxy use are
documented in [`CLIENTS.md`](CLIENTS.md).

## Transports and capabilities

| Transport | Wire data | Public destination |
| --- | --- | --- |
| Native QUIC, ALPN `gsmlg-vpn/1` | IP/UDP DATAGRAM associations; independent TCP streams | UDP 443 |
| HTTP/3 | CONNECT-IP / CONNECT-UDP with HTTP Datagrams or an explicitly selected Capsule session; duplex POST for TCP | UDP 443 |
| HTTP/2 | CONNECT-IP / CONNECT-UDP Capsules; duplex POST for TCP | TCP 443 |

HTTP/3 runs on QUIC. Switching from native QUIC to H3 changes the application
protocol; it does not solve a network blocking UDP. HTTP/2 is the TCP fallback.
Transport fallback establishes a new session; it does not transparently replay
application TCP bytes already sent through a failed tunnel.

IP mode transports complete IPv4 and IPv6 packets through a TUN interface.
It does not depend on translating every connection into a SOCKS flow. TCP and
UDP association modes additionally support local application proxies.

**HTTP/2 Extended CONNECT requires an explicit process startup setting with the
Go 1.26 / Caddy 2.11.9 baseline:**

```sh
GODEBUG=http2xconnect=1 caddy run --config Caddyfile
```

For systemd, add `Environment=GODEBUG=http2xconnect=1` to the service and restart
it. Go reads this switch at package initialization; changing the environment
inside an already running process or merely reloading Caddy cannot enable it.
The TCP POST tunnel does not require Extended CONNECT, but IP and UDP over H2 do.

## Build

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/vpn
```

The repository's `all` package includes this plugin as well. Registered modules:

| Module ID | Role |
| --- | --- |
| `vpn` | Owns named servers, named clients, sessions and resource leases |
| `http.handlers.vpn` | Dispatches HTTP tunnel requests to a named VPN server |
| `caddy.packetconns.vpn` | Shares an existing Caddy HTTP/3 UDP socket by SNI/ALPN |

## Serve VPN and ordinary websites on port 443

Use a dedicated VPN hostname. Set a unique, random token for each device; the
following environment variable must contain at least 16 bytes. The client
verifies the certificate for `vpn.example.com` even when dialing a numeric IP.

```caddyfile
{
    vpn {
        server home {
            server_names vpn.example.com
            mtu 1280

            identity laptop {
                token {env.VPN_LAPTOP_TOKEN}
                modes ip tcp udp
                allowed_cidrs 10.0.0.0/8
                addresses 10.77.0.2/32
                routes 10.0.0.0/8
                dns 10.0.0.53

                device {
                    name vpn-laptop
                    addresses 10.77.0.1/30
                    routes 10.77.0.2/32
                    configure
                }
            }
        }
    }

    servers {
        packet_conn_wrappers {
            vpn home
        }
    }
}

vpn.example.com {
    vpn home
    respond "VPN gateway"
}

www.example.com {
    respond "Ordinary site"
}
```

Caddy continues to own the public UDP socket. The packet wrapper recognizes
QUIC v1/v2 Initial packets, reassembles ClientHello CRYPTO fragments, and sends
the configured VPN SNI with `gsmlg-vpn/1` or `h3` to the VPN engine. Unmatched
packets continue to Caddy's ordinary HTTP/3 server. Established VPN packets are
routed by server-generated connection IDs, including after a source-port change;
they are not identified solely by a UDP source address.

The VPN SNI's H3 connections terminate at the VPN engine. Other hostnames retain
their normal Caddy H3 routes. The normal HTTP handler provides H2 on the same
TCP port. SNI and HTTP authority must agree; neither SNI nor a URL is an
authentication credential.

Native QUIC has no URL. Its authenticated `Open` frame contains the mode and
destination. HTTP endpoints are:

| Operation | Endpoint |
| --- | --- |
| Whole IP tunnel | `CONNECT /.well-known/masque/ip/*/*/`, protocol `connect-ip` |
| UDP association | `CONNECT /.well-known/masque/udp/{host}/{port}/`, protocol `connect-udp` |
| TCP stream | `POST /.well-known/gsmlg/tcp/{host}/{port}/`, `application/octet-stream` |

The short `/.well-known/udp/{host}/{port}` and
`/.well-known/tcp/{host}/{port}` paths are accepted aliases. Percent-encode the
host as one path segment, including IPv6 colons. TCP POST is a private protocol
profile; it is not presented as an IETF CONNECT-TCP standard.

## Server configuration

The native JSON app shape is `apps.vpn.servers.<name>` and
`apps.vpn.clients.<name>`. A Caddyfile server or client block can alternatively
load its complete JSON object using `config /path/to/file.json`. The global
`vpn` block also accepts `config /path/to/vpn-app.json` for an entire app object.

| Server field | Behavior |
| --- | --- |
| `server_names` | Required exact SNI names. Wildcard routing is not accepted. |
| `listen` | Optional dedicated UDP address. Omit when using the shared packet wrapper. |
| `certificate_file`, `key_file` | Optional explicit PEM pair. Otherwise use Caddy TLS management. |
| `mtu` | Inner MTU, default 1280. Native/H3 DATAGRAM sessions cap this at 1280. |
| `max_connections` | Accepted QUIC connections, default 256. |
| `idle_timeout` | Duration in nanoseconds in JSON; the Caddyfile accepts duration strings. Default two minutes. |
| `identities` | Required map of explicitly authenticated capability grants. |

A standalone UDP `listen` is useful for an embedding or separate port, but it
does not create the H2 HTTP listener. Configure an HTTP site with the VPN handler
to provide the H2 fallback. A named server cannot simultaneously configure a
dedicated `listen` and a shared packet wrapper.

Each identity has the following fields:

| Identity field | Behavior |
| --- | --- |
| `token` | Required unique secret, 16–8192 bytes; Caddy environment placeholders are supported. |
| `modes` | Explicit list drawn from `ip`, `tcp`, `udp`. |
| `allowed_cidrs` | Required explicit destination networks. There is no default allow-all. |
| `allowed_ports` | Optional TCP/UDP port allowlist. Omission permits all ports within allowed CIDRs. An empty directive or empty JSON array fails validation. |
| `addresses` | Client-owned source addresses, each `/32` or `/128`; required for IP mode. |
| `routes`, `dns` | Network configuration advertised to this client. |
| `device` | Server-side TUN configuration; distinct from the client's assigned addresses. |
| `max_flows` | Concurrent TCP/UDP/IP associations for this identity, default 256. |

For a full Internet exit, explicitly allow `0.0.0.0/0` and/or `::/0`, advertise
the desired default routes, and configure host forwarding/NAT or routed return
paths. The plugin does not silently change the host's forwarding sysctls or
install a universal NAT rule. Destination policy is checked on each incoming IP
packet, including source ownership. TCP/UDP DNS resolution is followed by an IP
ACL check, and only the checked numeric address is dialed. Source-routing headers
are rejected; port-restricted IP identities also reject fragmented traffic that
cannot be safely checked against a port allowlist.

Caddy opens one TUN per identity with `ip` mode when the VPN server starts,
even before a client connects. The interface stays up across disconnects
and transport changes. A new authenticated association replaces the old
association on the same interface. Packets arriving without an attached
client are discarded. The last active server configuration releases the TUN
on shutdown. TCP/UDP-only identities need no TUN or network administration
privileges.

Use a different identity and assigned address for each device. For a pair of
interfaces on the same subnet, the server's `device.addresses` and the client's
`tun.addresses` can use a subnet prefix such as `/24`. The server's identity
`addresses` still authorizes the individual client address as a `/32`. Linux
installs the connected subnet route when it adds the interface address, so
omit that prefix from the explicit route lists.

## TUN and MTU

The built-in OS backend uses Linux `/dev/net/tun`. `device.configure` optionally
applies the explicit interface addresses, routes and DNS configuration. TUN
creation and host networking changes occur during execution, never while merely
validating Caddy configuration. The backend requires the corresponding Linux
network privileges. Other platforms can embed the packet interface backed by
their OS VPN API; they do not silently substitute a nonfunctional TUN.

Native and H3 DATAGRAM transports use an initial QUIC UDP packet size of 1400
and an inner MTU of at most 1280. IPv6 requires at least 1280. If a path cannot
carry the negotiated packet size, a DATAGRAM association fails explicitly so a
client can establish an entire H2/Capsule session. Individual oversized IP
packets are not silently moved into a reliable byte stream. Routing, external
firewalls, ICMP packet-too-big delivery and actual path MTU still need validation
on the deployment network, especially after migration.

## Reload and shutdown

The application uses shared resource leases because Caddy starts the new
configuration before stopping the old one. An unchanged client is started once
and retained across the overlap; the old configuration does not cancel the new
owner's TUN or proxy listeners. A shared server engine outlives the configuration
generation that first created its UDP wrapper and follows the physical socket's
lifetime.

Token or ACL changes revoke existing authenticated sessions so the new policy
applies on reconnect. Unrelated reloads preserve the interfaces and sessions.
Changing the set of IP identities, their TUN configuration, the server MTU
for those interfaces, or listener/SNI ownership requires a restart. Changing
the packet wrapper's server selection also requires a restart because Caddy
retains wrappers for a reused UDP socket.
Changing an existing client's resource configuration requires removing that
client before loading its replacement, or restarting Caddy. This prevents two
configurations from simultaneously owning the same TUN/default route.

Provisioning failures and repeated cleanup are safe. The final owner closes
listeners, cancels sessions, and releases device resources. Caddy app startup
order is not assumed: the HTTP app's wrapper can attach before or after the VPN
app starts.

## Validation

Focused validation:

```sh
go test -mod=readonly -race ./vpn/...
go vet -mod=readonly ./vpn/...
VPN_CADDY_BINARY="$PWD/bin/caddy-vpn" go test -mod=readonly -race ./vpn/integration -run TestCaddyBinarySharedPortAndReload
```

The suite uses actual QUIC v1/v2 and HTTP transports with authenticated local
TLS. It covers native packet forwarding, ordinary H3 on the same UDP socket,
active QUIC path migration, static-address reconnect replacement, ACL rejection,
Caddyfile adaptation and overlapping resource ownership. The optional binary
test starts the built Caddy plugin, checks native QUIC/H3/H2 TCP and UDP traffic
alongside an ordinary H3 site, then reloads the configuration while keeping an
existing tunnel usable. Integration tests use
an injected packet backend so they do not require root or alter the test host's
network. A separate opt-in Linux test exercises the real TUN backend when run
with the required privileges. The unprivileged integration results do not
establish that host routes, DNS or forwarding work in a deployment environment.

Primary protocol references: [QUIC](https://www.rfc-editor.org/rfc/rfc9000),
[HTTP Datagrams and Capsules](https://www.rfc-editor.org/rfc/rfc9297),
[CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298),
[CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484), and
[Caddy module lifecycle](https://caddyserver.com/docs/extending-caddy#module-lifecycle).
