# Independent Rust VPN client

This workspace consumes the language-neutral [VPN v1 protocol](../vpn/spec/PROTOCOL.md). It does not embed Go or depend on Caddy internals.

| Crate | Responsibility |
| --- | --- |
| `gsmlg-vpn-protocol` | Bounded control frames, QUIC varints, datagrams, capsules, IP metadata, address translation and ICMP error quotations. No runtime or network I/O. |
| `gsmlg-vpn-rules` | Immutable first-match rules and bounded, cycle-checked rule sets. No I/O. |
| `gsmlg-vpn-client` | Tokio transport adapters, routing and DNS state, Linux TUN, SOCKS5/HTTP/DNS inbounds, CLI and embedding API. |

## Build and run

Use Rust 1.88 or newer. The checked-in lockfile is tested with Rust 1.100.1. TLS uses rustls with AWS-LC; building its native dependency requires a C compiler and CMake.

```sh
cargo build --locked --release --bin gsmlg-vpn
export VPN_TOKEN='your-device-token'
./target/release/gsmlg-vpn --config examples/client.json validate
./target/release/gsmlg-vpn --config examples/client.json run
```

`validate` performs no network access and makes no operating-system changes. `run` starts the configured listeners, schedules explicit URL health probes, and shuts down on Ctrl-C. `RUST_LOG=info` enables status logs on stderr; probe output is JSON on stdout. Credentials are never included in logs.

`examples/client.json` enables loopback SOCKS5, HTTP proxy and UDP/TCP DNS listeners. `examples/client-tun.json` adds a Linux IP VPN. Replace the endpoint and server name; use a separate token and assigned address set for each device. The Rust and Go clients use the same JSON field names and rule fixtures.

## Transport behavior

The configured order defaults to `quic`, `h3`, `h2`:

1. Native QUIC uses ALPN `gsmlg-vpn/1`, a reliable authenticated control stream, and QUIC DATAGRAM for full IP packets or UDP associations. TCP inside an IP packet remains an unreliable IP datagram. The separate TCP proxy API uses an independent reliable QUIC stream.
2. HTTP/3 uses Extended CONNECT `connect-ip` / `connect-udp`, standard HTTP Datagrams and capsules. The client verifies both DATAGRAM and Extended CONNECT settings, waits for ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT, sends ADDRESS_REQUEST, and checks the effective address set against session metadata. It never moves an individual IP packet to a reliable H3 capsule.
3. HTTP/2 carries IP/UDP DATAGRAM capsules on Extended CONNECT. It is a reliable whole-session fallback and therefore has TCP head-of-line blocking.

H2/H3 TCP proxy streams use the documented private full-duplex POST profile under `/.well-known/gsmlg/tcp/{host}/{port}/`. This is distinct from standard MASQUE CONNECT-IP/CONNECT-UDP. Both HTTP transports keep the VPN endpoint as authority; IPv6 colons in target path variables are percent encoded.

Fallback applies before an authenticated association request is sent. TLS certificate or trust configuration failures are terminal across transports and outbound groups. Authentication and ACL rejections are terminal for that operation. A sent TCP stream/request is never replayed. An existing IP association closing causes subsequent flows to reconnect; it does not migrate TCP stream state.

The IP profile uses inner MTU 1280 and initial QUIC packet size 1400. A path or peer without enough datagram capacity fails the association; it does not silently change reliability semantics. UDP datagrams also have to fit the selected transport's datagram capacity. This implementation does not fragment arbitrary application UDP datagrams into a proprietary wire format.

## Embedding a host-managed IP session

Create a per-client `dialer::Dialer` with a synchronous socket callback and
pass it to `Engine::with_dialer(config, dialer)`. The callback borrows a
`Socket::Udp` or `Socket::Tcp` and receives the numeric peer. On Android use
`std::os::fd::AsRawFd` and return an I/O error if `VpnService.protect(fd)`
returns false. Do not close or retain the descriptor. The callback runs before
the first QUIC packet or TCP connect, including H3 to H2 fallback, independent
proxy connections and explicit direct TCP/UDP sockets. A refusal produces
`ProtectionFailed` and stops both transport and group fallback. OS resolver
sockets belong to the platform. Resolve and pin numeric endpoint addresses
before taking over routing, retaining the certificate name in `server_name`.

```rust,ignore
let dialer = Dialer::new(move |socket, peer| host.protect(socket.as_raw_fd(), peer));
let engine = Engine::with_dialer(config, dialer)?;
let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
let session = tokio::spawn(tun::run_embedded(
    engine.clone(),
    |assignment| async move {
        // Check the peer's Reply and effective addresses, routes and DNS.
        open_approved_device(assignment).await
    },
    None,
    async { let _ = stopped.await; },
));
// On host shutdown or replacement, signal first and wait for cleanup.
let _ = stop.send(());
let end = session.await??;
```

`run_embedded` opens the selected primary once and passes the actual outbound,
protocol, raw reply and effective TUN settings to the host. Return an owned
`Arc<dyn PacketDevice>` only after approval. The setup future and device I/O
must be cancellation-safe. Put interface cleanup in the device's `Drop` and
release any other strong references. Awaiting the session returns
`SessionEnd::Cancelled` or `SessionEnd::PrimaryClosed(reason)` after the
primary packet tasks stop. Handshake, setup and device errors return `Err`.
No traffic triggers a new primary. Call again to approve a new assignment.
HTTP and SOCKS listeners sharing the engine retain independent connections.

For hosts already using `Engine::ip`, pass the approved tunnel and concrete
node name to `tun::route_until_closed` for the same manual lifecycle. The
lower-level `tun::route` keeps its on-demand reconnect behavior. A change to
effective addresses, routes or DNS must pass `PacketDevice::reconfigure`
before any packet reaches the replacement. Its default rejects changes.

## Embedding an HTTPS forward proxy

Use `gsmlg_vpn_client::forward_proxy::ForwardProxy` for the separate
[Caddy forward proxy](../forwardproxy/). It needs a proxy address, a TLS
server name and its own Basic credentials. The local listeners accept either
an `Arc<ForwardProxy>` or an `Arc<Engine>`. A VPN token, TUN interface and
VPN association are unnecessary for the forward proxy.

```rust,ignore
use gsmlg_vpn_client::{forward_proxy::{Config, ForwardProxy}, inbound};
use std::sync::Arc;

let mut config = Config::new(address, server_name, username, password);
config.ca_file = ca_path; // Optional PEM roots in addition to public roots.
let proxy = Arc::new(ForwardProxy::new(config, dialer)?);
let mut outcomes = proxy.subscribe();
tokio::try_join!(
    inbound::http_proxy(proxy.clone(), http_listener),
    inbound::socks(proxy, socks_listener),
)?;
```

For an individual tunnel use `proxy.connect("example.org:443").await`. The
returned `Tunnel` includes the bidirectional stream and a `Selection` with
the negotiated transport and optional fallback reason. Drop the future to
cancel setup or the stream to cancel an active tunnel. A write shutdown
allows the peer to finish sending. Dropping a listener future cancels its
connections. After stopping the listeners and dropping active tunnels,
await `proxy.close()` before runtime shutdown to send the QUIC close.
Use `subscribe()` to observe completed attempts from either
listener, including typed `ConnectError` failures, without logging credentials.

- Standard CONNECT uses HTTP/3 first. Only pre-request transport unavailability
  or timeout permits HTTP/2 over TLS. The H3 handshake deadline defaults to
  two seconds. Both sockets use the supplied `Dialer`. Certificate, name,
  protection and protocol errors are terminal. Submitted requests are never
  retried. HTTP/1.1 and direct connections are excluded as upstream options.
- Basic credentials go only on the proxy CONNECT. A local HTTP request uses
  one tunnel with an origin-form path. The relay removes proxy and hop-by-hop
  headers, keeps origin authorization and closes after one response. HTTPS
  CONNECT and SOCKS5 CONNECT carry opaque TCP streams.
- Upstream 403 gives local HTTP 403. A 407 gives local 502 and
  `Failure::Rejected(407)` in the host's event stream. The local client
  never receives the proxy challenge. `ProxyOutbound::supports_udp()` is
  false for this backend. SOCKS5 UDP ASSOCIATE gets code 7 before any relay
  is bound.

With `PROXY_USER` and `PROXY_PASSWORD` supplied through the environment,
run the [example](vpn-client/examples/forward_proxy.rs) from this directory.
It prints the HTTP and SOCKS5 loopback addresses in that order. An optional
third argument supplies a PEM file. Set `PROXY_H3_TIMEOUT_MS` to adjust the
H3 handshake deadline. Press Ctrl-C to stop both listeners.

```sh
cargo run --locked -p gsmlg-vpn-client --example forward_proxy -- 192.0.2.10:443 proxy.example.org
```

## Observing HTTP proxy requests

Use `inbound::http_proxy_with_events` with an `Arc<Engine>` or
`Arc<ForwardProxy>`. The original `inbound::http_proxy` needs no channel.
Allocate a separate channel for each listener whose traffic you want to
observe. Treat destination names as sensitive data.

```rust,ignore
use gsmlg_vpn_client::inbound::{self, HttpProxyEvent};
use tokio::sync::broadcast::{self, error::RecvError};

let (tx, mut rx) = broadcast::channel::<HttpProxyEvent>(256);
let serve = inbound::http_proxy_with_events(outbound, listener, tx);
let observe = async {
    loop {
        match rx.recv().await {
            Ok(event) => record_open(event),
            Err(RecvError::Lagged(count)) => record_missed_requests(count),
            Err(RecvError::Closed) => break,
        }
    }
};
let (result, ()) = tokio::join!(serve, observe);
result?;
```

Each valid request produces one event when its upstream open completes,
including failures and simultaneous requests to the same destination.
The event carries the parsed host (bare IPv6), effective port (80 by default
for HTTP), `HttpRequestKind`, `Option<TcpTransport>`, a typed
`Result<(), HttpProxyFailure>` and a monotonic `Duration`. The duration
includes routing, handshakes and fallback. It ends before HTTP forwarding
or CONNECT relay. A successful open says nothing about the origin response.

`H3`, `Quic`, `H2` and `Direct` identify the route used for that open.
An early failure can leave the transport `None`. A rejected forward proxy
CONNECT retains its HTTP status in `HttpProxyFailure::Forward(Failure::Rejected(status))`.
The event contains no headers, credentials, path, query, body or error text.
Probes, SOCKS, other listeners, malformed requests and cancelled pending
opens do not emit events here. Slow readers get a missed count and can
resume at the oldest retained event. Dropping the receiver leaves traffic
unaffected. Keep blocking log output off the listener runtime.

## Rules, groups and DNS

Supported matchers are `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `SRC-IP-CIDR`, `DST-PORT`, `NETWORK`, `INBOUND`, `RULE-SET`, and `MATCH`. Rules are evaluated in order. `direct` and `reject` are reserved case-insensitive actions; named outbounds retain case. Rule sets contain matchers only. Cycles, excessive nesting, invalid domains and malformed port lists are rejected during validation.

Groups support:

- `select`: use `selected`, or the first member.
- `fallback`: try available connections in configured order, deprioritizing members known to be unhealthy.
- `url-test`: perform an HTTP GET through each member to the explicit configured `url`, then prefer healthy members with lower observed latency. No third-party probe URL is implicit. The server ACL must allow the chosen probe target.

The local DNS listener supports UDP and TCP, routes requests through `dns_outbound` or the ordinary rules, and caches observed A/AAAA answers up to their TTL. Cached addresses supply domains for later IP-based requests. A shared IP can map to only the most recently observed domain; domain rules are therefore an aid to routing, not an authenticated statement about every connection to that IP. Encrypted DNS and traffic without an observed answer use the available IP/port/network rules.

The TUN router also reads ordinary UDP/53 questions and answers on matched flows, so DNS answers received through the assigned VPN DNS server can supply domain rules. Cache updates require a pending query with the same DNS ID, questions and original source/destination addresses and ports, checked after reverse address translation. CNAME answers use the minimum TTL of the complete alias chain and address record; zero TTL answers are not retained. It does not inspect encrypted DNS.

`dns_outbound` applies to the local DNS listener. DIRECT hostname resolution uses the system resolver when no physical interface is selected, or the pinned `dns_upstream` through `egress_interface` when physical binding is active. TUN DNS packets follow the ordinary packet routing rules.

## Linux TUN

`tun.configure: true` requires `/dev/net/tun`, `CAP_NET_ADMIN`, and `iproute2`. It creates an exclusive, nonpersistent interface, sets its MTU, installs assigned addresses and routes, and uses `resolvectl` for interface-scoped DNS if DNS addresses are configured or assigned by the server. Forwarding/NAT on the VPN server remains an explicit administrator responsibility.

Before TUN routes are installed, the CLI resolves endpoint/DNS names, retains numeric endpoint addresses, captures the physical egress interface, and installs only missing endpoint host bypasses. Default VPN routes use two `/1` routes so the original default route stays intact. Cleanup removes only resources created by this process. Set `egress_interface` explicitly for a host whose route discovery would select different physical interfaces for the configured endpoints.

Endpoint lookup has a shared three-second startup budget. Numeric addresses remain usable even if DNS is down. A failed standby is marked unavailable, and fallback can try another VPN node without promoting a later DIRECT exit. A selected node must still resolve before it can connect.

The client retries unresolved endpoints on demand and in the background after 1, 2, 4, 8, 16 and then 30 seconds between attempts. It uses the pinned `dns_upstream` on the physical interface and binds new outer sockets to that interface before connecting to the recovered IP. The original TLS server name stays unchanged. When route discovery is disabled (`configure: false`) or cannot infer an interface, set `egress_interface` explicitly to enable recovery. Without it an unresolved node stays unavailable.

Each transport attempt keeps its own `dial_timeout_ms` budget. A multi-protocol or multi-node selection may continue past 30 seconds. Queued TUN packets expire individually at 30 seconds. Fresh packets may join an ongoing selection, and expired packets are discarded.

DIRECT TCP/UDP sockets and their DNS resolution bind to that physical interface. Loopback destinations, including a local resolver stub, stay local. Bound DNS uses the pinned numeric `dns_upstream`; it does not recursively call the system resolver after TUN setup.

The packet router maintains bounded flow bindings and one IP association per selected remote. Each flow keeps its selected node. If another node assigns a different host address, the client changes the packet source and transport checksum and restores them on replies. IPv4 and IPv6 ICMP errors are looked up using the quoted original flow; Packet Too Big, unreachable and time-exceeded messages preserve the quotation and receive corrected outer/inner checksums. Addresses inside an assigned delegated prefix are preserved. A delegated prefix without a matching local source cannot be used as an invented host assignment.

The TUN rule router rejects all fragmented IP packets until fragment-to-flow association is implemented. This prevents later fragments, which lack transport ports, from accidentally selecting another outbound. The lower-level packet transport API can still carry fragments unchanged. Other full IP packets can cross the primary tunnel without address changes. Address translation rejects packets whose integrity cannot be preserved with the available state, including source-routing/authentication headers and unsupported transport pseudoheaders. A flow collision during translation is rejected rather than assigning a different source port implicitly.

For TUN rules selecting DIRECT, configure `direct_device` as a second packet device and provide the corresponding administrator-managed policy routing/NAT. Validation rejects a TUN configuration that can select DIRECT without this backend. It does not convert raw IP packets into TCP proxy streams. With `configure: false`, the operator owns interface addressing and routes.

The built-in device implementation is Linux-only. The transport, proxy listeners and pure crates are platform-independent Rust code; macOS/Windows/mobile TUN integration should supply the `tun::PacketDevice` trait. `tun::route` and `tun::memory_pair` expose the same packet boundary for embedded VPN extensions and integration tests.

## Diagnostics and verification

```sh
./target/release/gsmlg-vpn --config client.json --outbound edge --protocol h3 probe
./target/release/gsmlg-vpn --config client.json --outbound edge --protocol quic packet-probe --mode udp --target 127.0.0.1:9000 --packet 68656c6c6f
./target/release/gsmlg-vpn --config client.json --outbound edge --protocol h2 tcp-probe --target 127.0.0.1:9001 --data 68656c6c6f
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

`packet-probe --mode ip --packet HEX` injects one complete IP packet through the IP association. `tcp-probe` reads the number of bytes sent unless `--receive-bytes` specifies another limit. Probes report the actual negotiated protocol and use verified TLS, including optional `ca_file` trust roots; there is no insecure verification flag.

The test suite includes shared Go/Rust rule and wire fixtures, byte-exact IPv4/IPv6 ICMP translations, multiple packet outbounds through an in-memory device, SOCKS TCP/UDP and HTTP CONNECT half-close, and UDP/TCP DNS caching. The repository's Go integration suite can run the compiled Rust CLI against its real native QUIC/H3/H2 server:

```sh
cd ..
VPN_RUST_CLIENT="$PWD/rust/target/debug/gsmlg-vpn" go test -race -count=1 -run TestRustTransports -v ./vpn/integration
cargo build --locked --manifest-path rust/Cargo.toml -p gsmlg-vpn-client --example forward_proxy
export FORWARD_PROXY_RUST="$PWD/rust/target/debug/examples/forward_proxy"
HTTP_EVENTS_RUST=$(cargo test --locked --manifest-path rust/Cargo.toml --test http_events --no-run --message-format=json |
  jq -er 'select(.target.name == "http_events" and .executable != null) | .executable')
export HTTP_EVENTS_RUST
go test -race -count=1 -run '^TestRust(ForwardProxy|HTTPProxyEvents)$' -v ./forwardproxy/handler ./vpn/integration
```

Kernel TUN setup and administrator firewall/NAT behavior require a privileged host test. The in-memory device tests exercise the actual packet router without pretending to validate host routing or network privileges.
