# Go and Rust VPN clients

Both clients support Token authentication and the same routing model.
Per-outbound mTLS is available in the standalone and embedded Go clients.
The Rust VPN client currently requires a Token server.
The Go core can run independently or inside the Caddy `vpn` application. The
Rust core has its own implementation and CLI; it does not invoke the Go binary.
See [PROTOCOL.md](spec/PROTOCOL.md) for wire framing and shared fixtures.

## Build and entry points

The Go toolchain follows the root module's Caddy baseline. From the repository:

```sh
go build -o bin/caddy-vpn-client ./cmd/caddy-vpn-client
cargo build --locked --release --manifest-path rust/Cargo.toml -p gsmlg-vpn-client
```

The Rust executable is `rust/target/release/gsmlg-vpn`. Both accept this form:

```sh
bin/caddy-vpn-client --config vpn/examples/client-proxy.json validate
bin/caddy-vpn-client --config vpn/examples/client-proxy.json run
rust/target/release/gsmlg-vpn --config vpn/examples/client-proxy.json validate
rust/target/release/gsmlg-vpn --config vpn/examples/client-proxy.json run
```

For Token configurations, set the configured environment variable before validation or execution.
Use a separate, sufficiently random token/identity for each device. Client
configuration and tokens should be readable only by their service account.

For Caddy embedding, use `vpn { client workstation { config /path/client.json } }`
in the global options block. A server and a client can exist in the same Caddy
process. See the [server guide](README.md) for the complete Caddyfile shape.

### Go clients with mTLS

Start with [client-mtls.json](examples/client-mtls.json). Use a separate
key pair for each device. For example, the `laptop` grant in the
[two-node gateway](examples/mtls.Caddyfile) expects the single DNS SAN
`laptop.nodes.example.com` and explicit `clientAuth` usage. The `router`
device needs its own certificate with `router.nodes.example.com`, a
different private key and the same gateway name.

```json
{
  "outbounds": {
    "office": {
      "address": "192.0.2.10:443",
      "server_name": "vpn.example.com",
      "client_certificate_file": "/etc/caddy/vpn/laptop-chain.pem",
      "client_key_file": "/etc/caddy/vpn/laptop.key",
      "protocols": ["h3", "quic", "h2"]
    }
  },
  "default_outbound": "office",
  "http_listen": "127.0.0.1:8080"
}
```

Replace the example address. `server_name` selects the gateway SNI,
certificate name and HTTP authority. Put the node leaf first in the PEM
chain followed by intermediates. Protect the PEM private key so only the
service account can read it. For a privately issued **server** certificate
add `"ca_file": "/etc/caddy/vpn/gateway-ca.pem"` to the outbound.
The gateway's `client_ca_file` is a separate trust decision.

```sh
bin/caddy-vpn-client --config /etc/caddy/vpn/client-mtls.json validate
bin/caddy-vpn-client --config /etc/caddy/vpn/client-mtls.json run
```

For the embedded Go client, load the same file in the global options:

```caddyfile
{
    vpn {
        client workstation {
            config /etc/caddy/vpn/client-mtls.json
        }
    }
}
```

Each outbound accepts a cert/key pair or one token source. Mixing them
fails validation. Certificate mode sends neither a Bearer header nor an
Open token. A gateway that skips the TLS certificate request is rejected
before Open. A disconnect between client authentication and the first H2
server data leaves authentication unconfirmed and stops fallback.
Each new dial reads the files again. Rotate the pair together
and reconnect existing sessions when the new identity must take effect.
If the paths change, remove and reload the embedded client before adding
its replacement, or restart Caddy. See [gateway rotation and revocation](README.md#reload-and-shutdown).

## Embedded client startup and recovery

Caddy validates each `apps.vpn.clients.<name>` configuration before accepting
it. Missing credentials, an unreadable CA file or an invalid rule can still
reject a configuration. Each valid client starts in the background. Caddy can
serve HTTP and accept reloads while a gateway is offline. The standalone Go
and Rust commands retain their own startup and exit behavior.

- **Proxy only** (omit `tun`). Local listeners can start without connecting to
  a gateway. A request or a configured health check can trigger a connection.
- **With a TUN**, including `configure: false`. The Go client spends up to
  three seconds resolving gateway names in parallel. It can start with a
  reachable VPN member of the primary group even if other names fail.
  Unresolved nodes remain unavailable until a retry succeeds and their
  routes are protected. DNS failure alone cannot select DIRECT. With no
  usable primary, the embedded client retries startup. The standalone
  command returns an error. The client opens its own SOCKS, HTTP and DNS
  listeners after it establishes the primary IP session and prepares the
  device. Other named clients start independently.
- **Recovery.** DNS and pre-Open transport failures, temporary DHCP lease
  unavailability and local runtime failures trigger retries after 1, 2, 4, 8,
  16 and then 30 seconds. A successful start resets the delay. After a
  disconnect the client keeps its TUN and listeners and tries to restore the
  primary session even when idle. New traffic shares the same outbound worker.
- **Terminal failures.** A certificate error, authentication or policy denial,
  or an Open without a definite result stops automatic retries for that
  attempt. The client never replays the request over another transport or
  silently switches to DIRECT. After a terminal startup failure, correct the
  cause and reload once with that client removed, then load it again. An
  unchanged client retains its current state across unrelated reloads.

For a router that boots before the WAN is ready, load the site and all named
clients in one configuration. Background startup is automatic. No extra
switch or staged admin API calls are needed. Use a distinct TUN name and
non-overlapping split routes for each managed client. The log entry
`VPN client unavailable, retrying` includes the client name and `retry_in`.
Check the named client's `VPN client ready` log for successful startup. Use
`on_connect` and `on_disconnect` to track individual IP sessions. A successful
`caddy validate` or HTTP response alone does not establish VPN connectivity.

**Host routing still applies to web traffic.** A managed TUN can change the
host's routes and resolver settings. Keep web return paths and required DNS
reachable outside the tunnel. Use split routes or isolate the client in a
separate network namespace when the VPN must own a default route.

## Configuration

[client-proxy.json](examples/client-proxy.json) runs SOCKS5, HTTP CONNECT/forward
HTTP, and a DNS listener without changing OS routes. It is useful for initial
end-to-end checks and for platforms without a built-in TUN adapter.

[client-tun.json](examples/client-tun.json) adds a Linux TUN and consumes the
assigned addresses, routes and DNS settings from the server. The examples use
`vpn.example.com` and require replacing it with an actual configured VPN site.

| Field | Meaning |
| --- | --- |
| `outbounds` | Named endpoints, each with `address`, `server_name`, credentials and an ordered `protocols` list |
| `address` | Actual dial destination, explicitly including the port |
| `server_name` | Certificate name, SNI, and HTTP authority; required even when dialing a numeric IP |
| `token_env` / `token` | Token mode uses exactly one source. Prefer an environment variable. |
| `client_certificate_file` / `client_key_file` | Go mTLS mode requires both PEM files and a DNS `server_name`. Applies to all protocols on this outbound. |
| `ca_file` | Optional additional PEM CA roots; public roots remain enabled; certificate validation cannot be disabled |
| `allow_ping_from` | Optional single peer IP on an outbound. Permits that peer to initiate ICMP echo requests to an explicitly configured local TUN address assigned by the same session. |
| `protocols` | Defaults to `quic`, `h3`, `h2` in that order |
| `dial_timeout_ms` | Handshake timeout per attempted transport; default 3000 |
| `groups` | Flat `select`, `fallback`, and `url-test` groups of named endpoints or `direct` |
| `rules` / `rule_sets` | Ordered rules and reusable matcher-only sets |
| `default_outbound` | Required fallback rule action |
| `socks_listen` | Optional numeric loopback address; supports TCP CONNECT and UDP ASSOCIATE |
| `http_listen` | Optional numeric loopback address; supports CONNECT and ordinary forward HTTP |
| `dns_listen` | Optional UDP and TCP DNS listener on the same loopback address |
| `dns_upstream` / `dns_outbound` | Upstream DNS target and optional outbound override for the local DNS listener |
| `tun` | Optional device configuration on Linux or on FreeBSD with the Go client. Omit for proxy mode. |
| `direct_device` | Explicit packet backend for TUN `DIRECT`; see the routing requirements below |
| `egress_interface` | Linux physical interface for direct sockets; inferred before installing configured TUN routes when absent |

For each Go client, use numeric loopback addresses and distinct fixed
ports for listeners on the same address. Port zero requests an available
port. The DNS listener binds the same port for UDP and TCP, so a resolver
can retry a truncated UDP response over TCP.

Device objects contain `name`, `mtu`, `addresses`, `routes`, `dns`, and
`configure`. `configure: false` means the operator or embedding application
configures the interface and routing. It does not create a fake packet backend.

## IP sessions, dynamic addresses and discovery

[client-extensions.json](examples/client-extensions.json) is shared by Go
and Rust. Replace its example host, script paths and interface names. An
active IP tunnel in Caddy or the standalone `run` command executes the
outbound's local `on_connect` and `on_disconnect` programs. Use absolute
executable paths without a shell or arguments. The
[event variables](README.md#local-notifications) include the
outbound, actual transport, peer, assigned address, TUN and session ID.
Scripts run with a minimal environment and bounded time, concurrency and
queues. Handle disconnects idempotently, including takeover and shutdown.
Remove either path to stop receiving that event. A failed script cannot
change the forwarding decision.

Go uses the [server dispatcher limits](README.md#local-notifications). Rust
admits 64 sessions, runs up to eight programs at a time, discards output and
allows five seconds per program and 15 seconds for shutdown. Both report
disconnect reasons from local observations. A remote policy change or lease
withdrawal can look like an ordinary close or `unknown` on the client.
QUIC timeout logs measure elapsed time since the last observed session data.

For server-managed DHCPv4, omit the local IPv4 address. The client receives a
/32 in its authenticated IP configuration. No local DHCP client is required.
A conflicting local IPv4 address fails the session. Local IPv6 settings can
be retained. Explicit `tun.routes` and `tun.dns` override advertised values
independently. DHCP-learned routes cannot cover the VPN endpoint or replace
the default route. DHCP DNS remains informational. Set `tun.dns` to choose
the resolver explicitly. Updated clients advertise support for these option
rules independently of mDNS. Older clients receive only the leased address
and explicit identity settings.
Set `configure` to apply and replace negotiated settings automatically.
On reconnect the primary TUN must be updated before packets use the new
lease. Go retries a lost dynamic primary with backoff. Rust opens a new
association on demand when a flow needs it. Both discard old flow mappings.
Rust keeps IP connections separate from proxy connections, so retiring the
native IP datagram context leaves proxy streams intact. Correct any rejected
configuration before retrying. Proxy credentials and destination policy still
apply.

An outbound can include `mdns` with `interfaces` ordered as the named local
TUN then LAN, selected family flags and optional `services`. Both ends
must negotiate it. Removing the block disables reflection. A service list
limits discovery to the common set. Omission permits independent `.local`
lookups if the other side also permits them. Empty lists are invalid. Linux
requires multicast support and permission to share UDP 5353 on the chosen
interface. See [server requirements](README.md#mdns-and-dns-sd) and
[isolated tests](README.md#isolated-extension-checks). Reflected records
do not change routes, NAT, port ACLs or peer ping permission.

## Rules and connection ownership

The first matching rule chooses an action. Supported types are `DOMAIN`,
`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `SRC-IP-CIDR`, `DST-PORT`, `NETWORK`,
`INBOUND`, `RULE-SET`, and `MATCH`. The action is `DIRECT`, `REJECT`, a named
endpoint, or a named group. Matching and compilation are pure operations;
socket opening, DNS, and health checks run outside the rule engine.

Rule-set members contain matchers only. A top-level `RULE-SET` rule supplies
their action. Missing sets, cycles, invalid types and unknown outbounds fail
validation. Inbound names are `socks`, `http`, `dns`, and `tun`.

Go embedders can pass the original inbound peer as a `netip.AddrPort` to
`DialContextFrom` or `DialUDPFrom` for `SRC-IP-CIDR` matching. Use the
observed socket peer. The older `DialContext` and `DialUDP` methods supply
no source address, so source rules cannot match those calls.

`select` uses its configured `selected` member. `fallback` selects the first
eligible member. `url-test` requires an explicit HTTP(S) probe URL; there is no
implicit request to a third-party connectivity service. Probes use each node's
TCP proxy stream. Health influences new flows; existing flows keep their node.
An authenticated request already sent to a server is not replayed elsewhere.

DNS answers observed by the local DNS listener or matched UDP DNS flows through
the TUN provide a bounded, expiring
domain-to-IP mapping for TUN rules. If several live names share an IP, neither
client guesses which name a packet belongs to: IP and other available metadata
determine the rule. This version does not implement fake-IP DNS or promise to
recover domain names from arbitrary encrypted traffic. Applications using
independent DoH may therefore match IP rules rather than domain rules. The local
DNS listener does not automatically become the host resolver; the TUN may use
server-assigned DNS through its IP session. An explicit `dns_outbound` overrides
the rules for the local DNS listener. Otherwise each query uses the normal
rules with inbound `dns`, the query name, the listener protocol and the
upstream address and port. The Go client budgets connection setup separately
from its five-second DNS response timeout so H2 can follow two UDP timeouts.
Hostname resolution for a `DIRECT` SOCKS/HTTP socket
uses the physical network's resolver (or a numeric `dns_upstream`); it does not
inherit that tunnel DNS policy. A loopback resolver stub is contacted locally.

For L3 tunnels the complete original IP packet travels through DATAGRAM,
including packets carrying TCP. TCP-over-stream is a separate proxy mode used
by the local SOCKS/HTTP interfaces. Different VPN nodes may assign different
addresses; the clients pin flows and perform checked source/reverse address
translation. ICMP errors and Packet Too Big messages use the quoted original
flow and receive corresponding checksum/address updates. Unsupported fragmented
or authenticated/source-routed address transformations are rejected explicitly.
The rule-driven TUN router currently rejects all fragmented IP packets in both
directions (including IPv6 atomic fragments), because it does not yet maintain a
fragment-ID association table. This prevents later fragments, which lack ports,
from selecting a different outbound. Avoid applications that depend on IP
fragmentation until that capability is implemented.

## Transport and fallback behavior

| Selected transport | IP/UDP data | TCP proxy data |
| --- | --- | --- |
| `quic` | Native QUIC DATAGRAM, ALPN `gsmlg-vpn/1` | QUIC bidirectional stream after authenticated Open/Reply |
| `h3` | HTTP/3 DATAGRAM with request-scoped context | Private duplex POST body |
| `h2` | Reliable DATAGRAM Capsules in the HTTP body | Private duplex POST body |

HTTP/3 still uses QUIC and UDP. Trying H3 can help when an endpoint or middlebox
supports HTTP/3 but not the native ALPN. A network blocking UDP requires H2.
Fallback is selected before opening an authenticated flow. Certificate,
authentication, and destination-policy failures are terminal for that request.
This includes remote TLS client-certificate alerts, local key loading
errors, HTTP 400/403 and native authentication refusal. These errors do
not promote a fallback member such as DIRECT. An unsupported ALPN or a
blocked UDP path can still select another configured transport before Open.

The default inner MTU is 1280 and the QUIC initial packet size is 1400. A path
must support the chosen DATAGRAM payload. Oversized packets are never silently
sent on a reliable stream. The H2 transport is explicitly reported as a Capsule
fallback. Reconnection can restore service for subsequent flows; it does not
guarantee that established TCP connections survive an address/transport change.

The default Go 1.26 and 1.27 client builds both support `h2-capsule` without
extra build tags. On both versions the IP and UDP client checks the gateway's
Extended CONNECT setting before sending a Bearer token or a request on a
dedicated HTTP/2 connection. TLS client certificates are exchanged in the
preceding handshake. A missing reply after CONNECT never triggers a second attempt
over another transport.

On the **Caddy server**, Go's Extended CONNECT implementation requires the
process to start with `GODEBUG=http2xconnect=1` for CONNECT-IP/CONNECT-UDP over
H2. Setting the variable after process initialization is insufficient. The
private TCP POST endpoint does not need Extended CONNECT.

Upgrade both clients and gateways for TCP uploads that continue after the
target has finished sending. H2 and H3 negotiate response framing for this
case. Older peers retain the raw response format and its half-close limitation.

The initial Go implementation opens a transport connection per association.
That makes lifetime and queue ownership explicit; it does not yet pool many
associations into a single connection. Native wire contexts support pooling
without changing the protocol.

## TUN and routing

Both clients support Linux, with `/dev/net/tun`,
`CAP_NET_ADMIN`, and `iproute2`. Interface-bound sockets may also require
`CAP_NET_RAW`. Configured per-interface DNS uses `resolvectl` and needs a host
running systemd-resolved. Omit interface DNS configuration or use operator-managed
setup on systems with a different resolver manager.

For a point-to-point link, set the server's device address to `10.100.24.1/24`,
its identity's assigned address to `10.100.24.17/32`, and the client's
`tun.addresses` to `["10.100.24.17/24"]`. The OS installs the connected route
on both interfaces. Give the identity access to `10.100.24.1/32` without a
port restriction if the client should be able to ping the gateway.

By default the client drops incoming packets without a matching outbound flow.
To let the gateway initiate a ping, set `"allow_ping_from": "10.100.24.1"`
on that outbound. The exception covers only unfragmented ICMP echo requests
without IP options or extension headers. Both the local address and the
session assignment must name the exact destination. This grants no access to
other hosts on the subnet or to TCP or UDP listeners.

Before installing configured TUN routes, clients resolve and pin VPN endpoints.
On Linux they preserve host routes to the physical gateway. Default VPN routes on Linux are split
into two `/1` prefixes, preserving the existing physical default route. Only
routes/interfaces created by this client are removed on shutdown. Partial setup
failure rolls back owned resources. Names of already-owned interfaces are not
silently reused.

On Linux, `DIRECT` from a SOCKS/HTTP input uses a socket bound to the physical
interface when TUN routing is active. A full IP packet arriving from TUN needs
an actual packet egress backend. For that case, configure `direct_device` and
the corresponding host policy routing, forwarding, source validation and NAT
or routed return path. A second TUN by itself does **not** create a direct
Internet route. This advanced configuration remains operator-managed. The
clients reject a TUN configuration referencing `DIRECT` without that backend.

Similarly, the server's TUN requires a routed return path or deliberate NAT to
reach the Internet/LAN. Neither side silently changes global firewall or
forwarding policy. The provided TUN example routes through the VPN endpoint and
does not require a client-side direct backend.

Go's exported `BackendFactory`/`device.PacketConn` permits an embedding program
to provide another platform's VPN API. Rust separates its device adapter from
packet routing as well. macOS utun, Windows Wintun, Android VpnService, iOS
NetworkExtension, a graphical application, and a Clash-compatible REST API are
not included in this first version. The local proxy paths are independent of
the TUN adapter. Clash-style routing does not mean complete Mihomo YAML,
subscription, provider, or controller API compatibility.

### FreeBSD and OPNsense

The Go client, including Caddy's embedded client, uses FreeBSD `tun(4)`.
Run with permission to create interfaces, open `/dev/tunN` and configure
routes. The system needs `if_tuntap` with `TUNSTRANSIENT`, `/sbin/ifconfig`
and `/sbin/route`.
Choose an unused name and subnet. Caddy creates a fresh transient device,
even with `configure: false`. Closing the device removes it.

For a Linux gateway at `192.0.2.1/24`, authorize `192.0.2.2/32` on its
`ip` identity and include `192.0.2.1/32` in `allowed_cidrs`. Use this
client configuration with a trusted certificate for the VPN hostname.

```json
{
  "outbounds": {
    "cloud": {
      "address": "vpn.example.com:443",
      "server_name": "vpn.example.com",
      "token_env": "CADDY_VPN_TOKEN",
      "allow_ping_from": "192.0.2.1"
    }
  },
  "default_outbound": "cloud",
  "tun": {
    "name": "caddyvpn0", "mtu": 1280,
    "addresses": ["192.0.2.2/24"], "configure": true
  }
}
```

The address installs the connected `192.0.2.0/24` route. Omit that prefix
from `routes`. Use additional, non-conflicting prefixes for remote networks.
Automatic setup rejects default routes, `/1` routes and prefixes covering any
resolved VPN endpoint, including routes offered on reconnect. Leave
`egress_interface` unset. Manage DNS and firewall policy in FreeBSD or
OPNsense and omit interface DNS on both sides. The Rust TUN backend remains
Linux-only.

Check `ifconfig caddyvpn0`, `route -n get 192.0.2.1` and `route -n get default`.
Ping the gateway from FreeBSD, then ping `192.0.2.2` from Linux. For the
second direction OPNsense also needs a firewall rule allowing ICMP Echo
Requests on `caddyvpn0` from `192.0.2.1` to `192.0.2.2`. Caddy leaves PF
unchanged. Omit `allow_ping_from` to deny unsolicited ping by default.

## Verification

The following commands cover the Go suite, shared Rust fixtures, and actual
Go-server/Rust-client native QUIC, H3, and H2 traffic:

```sh
go test -mod=readonly -race ./...
cargo test --locked --manifest-path rust/Cargo.toml --workspace
cargo build --locked --manifest-path rust/Cargo.toml -p gsmlg-vpn-client
VPN_RUST_CLIENT="$PWD/rust/target/debug/gsmlg-vpn" go test -race -count=1 ./vpn/integration
```

Transport tests include real TLS certificates, authentication failure,
UDP-blocked H2 fallback, 1280-byte IP packets, and a memory-backed TUN pipeline.
The server suite also exercises native QUIC v1/v2 coexisting with a real HTTP/3
site on one UDP socket, QUIC path migration, identity takeover and cleanup.
Protocol/routing fixtures are shared between languages, including byte-exact
ICMP quote/checksum transformations.

The privileged Linux device test is separate:

```sh
go test -c -o /tmp/vpn-device.test ./vpn/device
sudo env VPN_PRIVILEGED_TUN=1 /tmp/vpn-device.test -test.run TestLinuxTUNLifecycle -test.v
```

It creates a temporary interface, exchanges a real ICMP packet with the kernel,
then verifies cleanup. It does not change global forwarding/NAT. Running the
ordinary test suite without privileges skips the privileged tests. CI also
cross-compiles the FreeBSD client and tests. On an isolated FreeBSD host
with a default route and the test subnets free, run the device suite as root.

```sh
VPN_PRIVILEGED_TUN=1 go test -count=1 -mod=readonly ./vpn/device ./vpn/client
```

On an isolated Linux or FreeBSD test system, also run the following as root
with a built VPN-enabled Caddy. The test uses `10.254.226.0/30` and
`10.254.227.0/30` for two temporary TUNs and loopback for the gateways. It
checks HTTP availability, automatic recovery, 1280-byte IP exchanges over H2,
reload and interface removal. CI runs this in a fresh Linux network namespace.

```sh
GODEBUG=http2xconnect=1 VPN_PRIVILEGED_TUN=1 VPN_CADDY_BINARY="$PWD/bin/caddy-vpn" \
  go test -mod=readonly -count=1 -run '^TestCaddyBinaryOfflineTUNRecovery$' ./vpn/integration
```

Performance, sustained production load, arbitrary
network MTUs, and real mobile/desktop VPN integration need separate validation.
