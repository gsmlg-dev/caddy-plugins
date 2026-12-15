# External DHCPv4 relay client

`Acquire` runs after VPN authentication. It uses a stable SHA-256-derived Client
Identifier and locally administered hardware address based on the configured VPN
server name and identity name. Token changes do not change either identifier.

The client binds the configured, locally assigned `relay_address` on UDP port 67
and sends only unicast DHCP messages to `server:67`. The external DHCP server must
have a scope matching `subnet`, select that scope using `giaddr`, and route replies
to `relay_address:67`. Permit that traffic in both host firewalls. Binding port 67
requires the operating system's low-port bind permission, typically
`CAP_NET_BIND_SERVICE` on Linux. The VPN process also needs its existing TUN and
route configuration permissions. An existing local DHCP service occupying the
relay address produces a bind error.

Concurrent identities share a relay socket. Transactions have random IDs, bounded
queues, and reply source, server identifier, hardware address and relay checks.
Replies may omit Client Identifier as permitted by RFC 2131. An echoed identifier
must match exactly. Addresses must be usable hosts within the configured scope
and cannot be the gateway, DHCP server, or any current local interface address.
The caller additionally reserves each accepted `/32` atomically across identities
and manages its return route before forwarding traffic.

`allowed_routes` permits explicit IPv4 destination prefixes from DHCP option 121.
Default routes are always discarded. The DHCP next hop must be a usable host in
the configured scope or the RFC 3442 zero address for an on-link destination. `allowed_dns` permits exact IPv4 DNS server addresses from
option 6. Both lists default to empty. DHCP router option 3 is ignored. Server
identity configuration and explicit client configuration retain their higher
precedence. No route or system DNS changes occur in this package.

Acquisition retries with bounded exponential backoff for at most 20 seconds or
the caller's shorter context. A successful lease has an independent lifetime.
Owners may reuse it across VPN reconnects and must call `Close` when releasing
the final owner. T1 renewal and T2 retries use the configured server exclusively.
The implementation preserves `ciaddr` and `giaddr` during these requests and does
not broadcast to discover another DHCP server. Loss of this server therefore
invalidates the binding at expiry. A NAK invalidates immediately. A changed
address, route list or DNS list invalidates with `ErrChanged` so the VPN owner can
stop forwarding and establish a new session. `Done` closes once on invalidation.
`Close` cancels pending renewal, sends DHCPRELEASE, and releases the shared socket
when its last owner exits. Repeated and concurrent `Close` calls are safe.

## Tests

Run `go test -mod=readonly -race ./vpn/dhcp` for bounded UDP test servers, malformed
and wrong-source replies, concurrent transaction isolation, and deterministic
clock tests for renewal, rebinding, NAK, configuration changes, and expiry.

With Linux user/network namespaces, `ip`, `nsenter`, and dnsmasq available, run
`VPN_DHCP_DNSMASQ=/absolute/path/to/dnsmasq ./vpn/dhcp/run-live.sh`. It creates two
isolated namespaces connected by a veth pair and tests UDP port 67 relay exchange
against the actual dnsmasq process. Two identities acquire distinct leases,
receive only approved options, renew, and release. The host LAN is never attached.
The script verifies DHCPRELEASE in the server log and cleans up its processes.
This package's live test does not exercise VPN TUN return routing or client
transports. Those checks belong to the server and VPN integration suites.
