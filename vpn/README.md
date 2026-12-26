# VPN application for Caddy

This plugin adds an authenticated VPN server and Go VPN client runtime to
Caddy. Built-in TUN support covers Linux and [FreeBSD split tunnels](CLIENTS.md#freebsd-and-opnsense).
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

To include changes in the current checkout, run from the repository root:

```sh
mkdir -p bin
xcaddy build v2.11.9 --output ./bin/caddy-vpn \
  --with github.com/gsmlg-dev/caddy-plugins/vpn \
  --replace "github.com/gsmlg-dev/caddy-plugins=$PWD"
go build -mod=readonly -o ./bin/caddy-vpn-client ./cmd/caddy-vpn-client
```

The repository's `all` package includes this plugin as well. Registered modules:

| Module ID | Role |
| --- | --- |
| `vpn` | Owns named servers, named clients, sessions and resource leases |
| `http.handlers.vpn` | Dispatches HTTP tunnel requests to a named VPN server |
| `caddy.packetconns.vpn` | Shares an existing Caddy HTTP/3 UDP socket by SNI/ALPN |

## Serve VPN and ordinary websites on port 443

Use a dedicated VPN hostname. The client verifies the certificate for
`vpn.example.com` even when dialing a numeric IP. Choose one authentication
mode per named VPN server. Both protect discovery and every tunnel request.

### Two nodes with mTLS

The complete [mTLS Caddyfile](examples/mtls.Caddyfile) serves a VPN on
`vpn.example.com` and ordinary HTTPS on `www.example.com`. Both use TCP and
UDP 443. [server-mtls.json](examples/server-mtls.json) contains the equivalent
`apps.vpn.servers.office` object. The following variant loads that object:

```caddyfile
{
    vpn {
        server office {
            config /etc/caddy/vpn/server-mtls.json
        }
    }
    servers {
        packet_conn_wrappers {
            vpn office
        }
    }
}

vpn.example.com {
    tls {
        protocols tls1.3
        client_auth {
            mode verify_if_given
            trust_pool file /etc/caddy/vpn/nodes-ca.pem
        }
    }
    vpn office
    respond "Bad Request" 400
}

www.example.com {
    respond "Ordinary HTTPS"
}
```

Issue a separate private key and leaf certificate per node from a dedicated
client CA. Use one exact DNS SAN and the explicit `clientAuth` extended key
usage. If key usage is present it must allow digital signatures. The node
names need no DNS records. Keep the CA signing key off the gateway.

| Identity | Client DNS SAN | Allowed destinations |
| --- | --- | --- |
| `laptop` | `laptop.nodes.example.com` | TCP and UDP to `10.20.0.0/16` on ports 22, 53 and 443 |
| `router` | `router.nodes.example.com` | TCP to `10.30.0.0/16` on port 443 |

Give each device its own copy of [client-mtls.json](examples/client-mtls.json)
with the matching cert and key paths. For IP tunnels also configure
`modes ip`, a different `addresses` and `device` per node (or DHCP), and the
corresponding [client TUN](CLIENTS.md#tun-and-routing). SANs are matched
case-insensitively with one optional trailing dot. Missing or multiple DNS
SANs, wildcards, IP literals, CA leaves and duplicate mappings are rejected.
The subject CN and forwarded identity headers never grant access.

**Configure both TLS endpoints.** H2 uses the Caddy site's `client_auth`.
Keep its trust pool scoped to the VPN hostname and set `client_ca_file` to
the same PEM CA bundle. Without site verification, the handler rejects even
a presented certificate. The VPN engine configures H3 and native QUIC itself
on both dedicated and shared UDP sockets, with manual or Caddy-managed server
certificates. The engine requests and verifies client certificates there.
For every request or native Open it checks the verified peer against the
current VPN CA bundle, validity period, SNI and identity map. An HTTP
connection cannot switch to a different mapped identity on reload.

| Request | Result |
| --- | --- |
| VPN HTTP request without an authorized identity, including `GET /.well-known/vpn`, or with an SNI/authority mismatch | Plain `400 Bad Request` and `Bad Request\n`, without VPN headers, challenge, discovery or forwarding |
| Valid identity with a denied mode or destination | HTTP 403 or a native refusal |
| Invalid chain, expired certificate or incompatible TLS usage | TLS can reject before HTTP exists |
| Native QUIC admission failure | TLS failure or connection close without a successful Open |

`verify_if_given` allows a missing certificate to reach the HTTP check.
Use `require_and_verify` on the H2 site to reject missing certificates at
the handshake instead. Caddy can reject mismatched hostnames before the
handler, including with HTTP 421 under strict SNI checking. Keep the site's
normal TLS protections. A separate proxy SNI retains its own authentication
and routing. Never use a proxy's destination authority as the VPN SNI.

### Token authentication and migration

Existing servers default to `auth_mode token`. Set a unique random secret
of at least 16 bytes per device. Clients still send Bearer credentials on
HTTP and a token in native Open. Anonymous discovery is now closed in this
mode too. Update health checks to authenticate or check an ordinary site.
Failed VPN HTTP authentication now returns 400, including for a bad token.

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
    respond "Bad Request" 400
}

www.example.com {
    respond "Ordinary site"
}
```

To migrate in stages:

1. Upgrade the gateway and Go clients while the existing Token configuration
   is still in place. Inventory each device's modes, routes, ACLs and TUN.
2. Prepare an mTLS server on a separate exact SNI. During coexistence give
   it a dedicated UDP `listen` on another port or a separate listener address
   and configure its H2 site. One shared UDP wrapper selects one named VPN
   server. Avoid assigning the same TUN or address to both servers.
3. Move one Go outbound at a time to its cert/key pair, removing both token
   fields. Check discovery, allowed traffic and cross-node denial. Leave
   Token-only clients on the existing endpoint while needed.
4. Retire the old credentials and move the wrapper to the mTLS server on
   443 at a planned restart. Alternatively, switch one existing server and
   all its clients together. A server never accepts both mechanisms.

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
| `auth_mode` | `token` (default) or `mtls`. |
| `client_ca_file` | Required in mTLS mode only. PEM certificate authorities for VPN client verification. |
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
| `token` | Token mode only. Required unique secret, 16–8192 bytes. Caddy environment placeholders are supported. |
| `client_dns_name` | mTLS only. Required unique exact DNS SAN for this identity. |
| `disabled` | mTLS only. Bare Caddyfile flag or JSON `true` denies this node while retaining the device configuration. |
| `modes` | Explicit list drawn from `ip`, `tcp`, `udp`. |
| `allowed_cidrs` | Required explicit destination networks. There is no default allow-all. |
| `allowed_ports` | Optional TCP/UDP port allowlist. Omission permits all ports within allowed CIDRs. An empty directive or empty JSON array fails validation. |
| `addresses` | Client-owned source addresses, each `/32` or `/128`. IP mode requires addresses or `dhcp`. |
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
`addresses` still authorizes the individual client address as a `/32`. Each OS
installs the connected subnet route when it adds the interface address, so
omit that prefix from the explicit route lists.

## Optional IP session extensions

[extensions.Caddyfile](examples/extensions.Caddyfile) and
[client-extensions.json](examples/client-extensions.json) show a matching pair.
Replace the host, interface names, networks and script paths before use.
All three features are independent and disabled by omission. A named IP
identity can combine any of them. Validation opens no devices or sockets,
runs no programs and requests no leases.

### Local notifications

`on_connect` and `on_disconnect` each take one absolute local executable
path. Set either or both. Caddy starts the program directly under its service
account with closed input and discarded output. Protect executable files and
their parent directories against modification by untrusted users. Use absolute
paths inside scripts. No arguments, tokens, HTTP headers or inherited service
environment are supplied.

| Environment variable | Value |
| --- | --- |
| `VPN_EVENT`, `VPN_ROLE` | `connect` or `disconnect`, and `server` or `client` |
| `VPN_SESSION_ID`, `VPN_INTERFACE` | Authenticated association ID and actual local TUN name |
| `VPN_CLIENT_ID` or `VPN_OUTBOUND` | Local identity on the server or local outbound on the client |
| `VPN_CLIENT_IP` | Primary assigned address without prefix, retained for disconnect |
| `VPN_REMOTE_ADDR`, `VPN_PROTOCOL` | Observed peer socket address and `quic`, `h3` or `h2` |
| `VPN_DISCONNECT_REASON` | On disconnect, one of `local_close`, `peer_close`, `timeout`, `transport_error`, `replaced`, `policy_revoked`, `lease_expired`, `shutdown` or `unknown` |

The server queues connect after authentication, device attachment and the
success reply, including HTTP configuration capsules. A takeover queues the old
disconnect first. Transport migration, renewal and unrelated reloads preserve
the session. Silent loss is detected when the transport times out. A server
can observe an authenticated IP probe even though the local CLI probe does
not run client scripts. Proxy streams and failed opens produce no events.

Go serializes events per local name, runs at most eight scripts concurrently
and reserves both notifications at admission. A full queue of 128 outstanding
sessions rejects new hooked associations. Execution is limited to three
seconds per program with five seconds to drain at shutdown. Failures are
logged and do not delay packet forwarding. Use the session ID for idempotency.
Crashes, forced termination or an exhausted shutdown deadline may lose events.

### Existing DHCPv4 server

Replace the identity's static IPv4 `addresses` with a `dhcp` block. Static
IPv6 /128 addresses can remain. A named, running server TUN must have the
specified `relay_address` in `device.addresses`. Reserve it outside the pool.
The gateway binds that local address on UDP 67 and sends unicast relay
requests to the numeric `server` on UDP 67. Configure the DHCP scope for
`subnet` using `giaddr` and a route back to the relay. Allow UDP 67 in both
directions. Linux may require `CAP_NET_BIND_SERVICE` in addition to
`CAP_NET_ADMIN` and access to `/dev/net/tun`. There is no client broadcast
or local address pool. The first configured server hostname and the identity
name determine the stable client identifier, independently of the token.

Only a validated ACK grants the lease address as a /32. With `configure`,
Caddy installs a host return route unless one already exists, verifies its
device and deletes only a route it created. Without it, provide the return
path yourself. For multiple identities in one scope, use distinct TUN names,
distinct gateway /32 addresses and one dynamic /32 return route per lease.
Overlapping connected gateway prefixes are rejected. Provide LAN return
routes through the VPN gateway and enable host forwarding separately.

Identity `routes` and `dns` take priority over DHCP. To accept specific
classless routes or DNS servers when the corresponding identity setting is
absent, add `allowed_routes 192.168.50.0/24` or `allowed_dns 192.168.50.53`
inside `dhcp`. Both default to empty. Router and default-route options are
ignored. DHCP DNS is session metadata and never implicitly changes the
client system resolver. Only clients offering `dhcp-options-v1` receive
these learned options. Older clients still receive their leased /32 and
explicit identity settings. These options grant no new ACL access.

A rapid reconnect can reuse a valid binding for three seconds after
disconnect. Renewal and rebinding retry the configured server only. A NAK,
expiry or changed assignment ends the association. A new handshake applies
the fresh configuration. Acquisition or routing failure refuses the IP
association with `lease_unavailable` or a transport timeout. See the
[DHCP relay guide](dhcp/README.md) for option handling and live tests.
To disable DHCP, restore a static /32 and remove the block.

### mDNS and DNS-SD

Both ends must opt in. Specify `interfaces <tun> <lan>` and one or both of
`ipv4` and `ipv6`. Use local names and an up, multicast-capable LAN.
Linux needs permission to bind the interface and share UDP 5353, typically
`CAP_NET_RAW`. Check the reported socket error for exclusive local listeners.
Each reflector joins only the selected groups (`224.0.0.251` and `ff02::fb`)
and emits with TTL or Hop Limit 255. The [protocol](spec/PROTOCOL.md)
defines session-scoped capsules and the bounded QU reply window.

The intersection of both family and service lists applies. An omitted
`services` allows all supported DNS-SD services and standalone `.local`
lookups on that side. An explicitly empty list is invalid. A service filter
limits address records and hostname lookups to associated SRV targets.
An empty intersection or an older peer leaves discovery off. Removing
either block disables reflection. The last local subscriber releases the
membership and socket. Discovery is separate from unicast DNS, routing,
firewall policy and actual service access. IPv6 link-local addresses do
not become routable. Check the target address, route and authorized port
separately. No NAT or destination access is added.

## TUN and MTU

Set `device.configure` to apply interface addresses and routes. Linux uses
`/dev/net/tun` and optionally configures DNS with `resolvectl`. FreeBSD uses
a transient `tun(4)` clone and requires externally managed DNS. TUN creation
and host networking changes require network privileges and occur only when
Caddy runs. Validation opens no device. Other platforms can embed the packet
interface backed by their OS VPN API.

Native and H3 DATAGRAM transports use an initial QUIC UDP packet size of 1400
and an inner MTU of at most 1280. IPv6 requires at least 1280. If a path cannot
carry the negotiated packet size, a DATAGRAM association fails explicitly so a
client can establish an entire H2/Capsule session. Individual oversized IP
packets are not silently moved into a reliable byte stream. Routing, external
firewalls, ICMP packet-too-big delivery and actual path MTU still need validation
on the deployment network, especially after migration.

## Reload and shutdown

Each named VPN client runs in its own background goroutine. An unreachable
gateway, a pending TLS handshake or a failed client device does not block
Caddy startup, other clients or HTTP reloads. Caddy still validates client
configuration during provisioning. VPN server startup, including ownership
of its listeners and devices, remains synchronous. See [embedded client
startup and recovery](CLIENTS.md#embedded-client-startup-and-recovery) for
retry limits, readiness and host routing considerations.

The application uses shared resource leases because Caddy starts the new
configuration before stopping the old one. An unchanged client is started once
and retained across the overlap; the old configuration does not cancel the new
owner's TUN or proxy listeners. A shared server engine outlives the configuration
generation that first created its UDP wrapper and follows the physical socket's
lifetime.

Token, identity, ACL or VPN client CA changes revoke active sessions across
the named server. Unrelated reloads preserve interfaces and sessions. To
withdraw a node, set `disabled` on its identity or remove its SAN grant.
Use `disabled` for an IP identity when retaining its running device. After
reload, new sessions must pass the current policy. A CA bundle replaced at
the same path needs a forced reload (`caddy reload --force`) so both TLS
endpoints read the new contents. If activation fails, the previous server
generation restores its validated CA pool and policy from memory. It does
not reread the replacement file during rollback. Sessions already revoked
during activation must reconnect.

To rotate a node certificate, replace its chain and key together on the
client. The next dial reads the files. A previously issued certificate for
the same SAN remains eligible until expiry or a trust or mapping change.
For a lost key, disable that grant or assign a new DNS SAN and reissue.
There is no per-serial CRL/OCSP check or automatic teardown of an active
stream at leaf expiry. New requests and Opens recheck the certificate.

Changing the set of IP identities, their TUN configuration, the server MTU
for those interfaces, or listener/SNI ownership requires a restart. Changing
the packet wrapper's server selection also requires a restart because Caddy
retains wrappers for a reused UDP socket.
Changing an existing client's resource configuration requires removing that
client before loading its replacement, or restarting Caddy. This prevents two
configurations from simultaneously owning the same TUN/default route.

Provisioning failures and repeated cleanup are safe. The final owner cancels
pending handshakes, retries and sessions, then waits for the client to release
its listeners, device and routes. The HTTP app's wrapper can attach before or
after the VPN app starts.

## Validation

Focused validation:

```sh
go test -mod=readonly -race ./vpn/...
go vet -mod=readonly ./vpn/...
GODEBUG=http2xconnect=1 VPN_CADDY_BINARY="$PWD/bin/caddy-vpn" \
  VPN_GO_CLIENT="$PWD/bin/caddy-vpn-client" \
  go test -count=1 -mod=readonly -race ./vpn/integration -run TestCaddyBinary -v
```

The mTLS tests create temporary CAs and separate node certificates. They
exercise real handshakes, credential failures, ACL isolation, reloads,
the standalone Go CLI (with `VPN_GO_CLIENT`) and embedded Go clients.
For a Linux test on port 443 with kernel TUN devices and a Basic proxy,
build `bin/caddy-all` with `./scripts/check-builds.sh`, then run in a private
network namespace:

```sh
unshare -Urn sh -ec '
  ip link set lo up
  export GODEBUG=http2xconnect=1 VPN_TEST_PORT_443=1 VPN_PRIVILEGED_TUN=1
  export VPN_CADDY_BINARY="$PWD/bin/caddy-all" VPN_GO_CLIENT="$PWD/bin/caddy-vpn-client"
  go test -count=1 -mod=readonly -race ./vpn/integration -run TestCaddyBinaryMTLS -v
'
```

The suite uses actual QUIC v1/v2 and HTTP transports with authenticated local
TLS. It covers native packet forwarding, ordinary H3 on the same UDP socket,
active QUIC path migration, static-address reconnect replacement, ACL rejection,
Caddyfile adaptation and overlapping resource ownership. The optional binary
test starts the built Caddy plugin, checks native QUIC/H3/H2 TCP and UDP traffic
alongside an ordinary H3 site, then reloads the configuration while keeping an
existing tunnel usable. A second process test stalls a VPN handshake and checks
the ordinary site and a separate local proxy through reload, retry and client
removal. The transport tests use an injected packet backend so they do not
require root or alter the test host's network. Separate
[opt-in device tests](CLIENTS.md#verification) exercise real Linux and
FreeBSD interfaces. The unprivileged integration results do not
establish that host routes, DNS or forwarding work in a deployment environment.

Primary protocol references: [QUIC](https://www.rfc-editor.org/rfc/rfc9000),
[HTTP Datagrams and Capsules](https://www.rfc-editor.org/rfc/rfc9297),
[CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298),
[CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484), and
[Caddy module lifecycle](https://caddyserver.com/docs/extending-caddy#module-lifecycle).

### Isolated extension checks

Run from the repository root on Linux with user, mount and network namespaces,
`ip`, `nsenter`, `mount`, `tc`, `ping`, OpenSSL, Python 3.12+, dnsmasq and TUN support.
Set `VPN_DHCP_DNSMASQ` if dnsmasq is outside PATH. Build `bin/caddy-vpn`
with `./scripts/check-builds.sh` before running the combined check.

```sh
go test -mod=readonly -race ./vpn/...
go build -mod=readonly -o bin/caddy-vpn-client ./cmd/caddy-vpn-client
cargo build --locked --manifest-path rust/Cargo.toml -p gsmlg-vpn-client
./vpn/dhcp/run-live.sh
./vpn/mdns/test-network.sh
python3 vpn/integration/extensions_linux.py
unshare -Urn sh -c 'ip link set lo up && VPN_PRIVILEGED_TUN=1 go test -count=1 -race -mod=readonly ./vpn/device'
```

The combined check runs the real gateway, both clients and dnsmasq across
veth links, including separate LANs. It forces each transport and blocks
outer UDP for fallback. It checks event counts, unrelated reload, address
and route replacement on the same TUN, simultaneous return routes, packet
ACLs, filtered discovery and cleanup. A private resolver configuration
checks real system lookups against an isolated dnsmasq before, during and
after the tunnel. A recording `resolvectl` stand-in checks explicit DNS
changes, rollback on exit and suppression of DHCP DNS. These namespaces
have no host LAN attached and leave the host resolver alone.

Set `VPN_TEST_AVAHI=1` for the combined check to run `avahi-daemon` alongside
the client reflector. This requires an existing `/run/avahi-daemon` directory,
`unshare --map-auto` and subordinate user and group IDs. The test mounts
a private temporary filesystem over the daemon directory. Set
`VPN_TEST_LEGACY_CLIENT=/absolute/path/to/older/caddy-vpn-client` to connect
an older second peer over QUIC, H3 and H2 and check the assigned address,
explicit routes, port policy and absence of DHCP DNS changes.
