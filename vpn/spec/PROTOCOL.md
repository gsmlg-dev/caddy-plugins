# GSMLG VPN wire protocol, version 1

This document defines the contract shared by the Go/Caddy implementation and
the Rust client. Caddy configuration, Go structures, and Rust types are not the
protocol. `../testdata/wire.json` and `../testdata/rules.json` are executable
cross-language examples.

## 1. Roles and profiles

An endpoint can run as a server, client, or both. The data model has three
separate modes:

| Mode | Forwarded data | Reliable control | Preferred payload transport |
| --- | --- | --- | --- |
| `ip` | Complete IPv4/IPv6 packets, including inner TCP | Address, route, session and lifetime control | QUIC DATAGRAM |
| `udp` | UDP payloads to one authorized target | Target and association lifetime | QUIC DATAGRAM |
| `tcp` | A TCP connection's byte stream | Open and error response | Reliable stream |

The `tcp` mode is a layer-4 proxy, not an alternative representation of a full
IP tunnel. All complete IP packets use the IP data path, regardless of their
inner transport protocol.

Transport profiles are:

* Native QUIC, negotiated by TLS ALPN `gsmlg-vpn/1`.
* HTTP/3, negotiated by ALPN `h3`, with MASQUE CONNECT-IP/CONNECT-UDP.
* HTTP/2 over TLS, negotiated by ALPN `h2`, carrying packet payloads in Capsules.

HTTP/3 uses QUIC too. A blocked UDP path requires a TCP-based profile. Moving
from native QUIC to H3 is a change of application protocol; H3 DATAGRAM retains
unreliable delivery. H2 is explicitly a reliable packet transport fallback.
Profile fallback must not bypass authentication, certificate validation, or
destination policy. A flow request that has been sent must not be replayed
automatically on another profile.

TLS certificates are verified against the configured server name. SNI selects
the TLS service; HTTP authority selects the HTTP service. Neither is client
authentication. Early data does not authorize forwarding before validation.

Each server selects exactly one credential mechanism. Token mode uses a
Bearer token on HTTP and a token in native Open. In mTLS mode the verified
leaf must chain to the configured client CA, be valid for client authentication
and have exactly one DNS SAN mapped to an enabled identity. The application
requires explicit clientAuth EKU. Each request or stream rechecks the current
grant. A client cannot supply a Token to an mTLS server or override its
identity with a header. Go supports both modes. Rust supports Token mode.

## 2. Native association streams

Each association starts on a client-initiated bidirectional stream. It begins
with one Open frame. An admitted stream receives a Reply. The first successful
Open binds the connection identity. All subsequent Opens must be authorized
for that same identity. An unverified or unmapped mTLS peer can fail TLS or
receive a QUIC application close (code 4) without a Reply. This refusal is
terminal. No data is forwarded before authorization.

A control frame is a four-byte unsigned big-endian JSON byte length followed
by exactly that many UTF-8 bytes. Valid lengths are 1 through 65,536. The JSON
root is an object. Top-level field names use lowercase ASCII snake_case.
Duplicate object keys, invalid UTF-8, excessive nesting (over 32 levels), and
trailing JSON values are rejected. Unknown lowercase fields are ignored for
forward compatibility. Integers are decoded as integers, never through an
intermediate floating-point representation. JSON object field order has no
semantic significance; fixture encodings use the Go declaration order.

### Open

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Required; exactly `1` |
| `token` | string | Required in Token mode, maximum 8192 bytes. Omitted in mTLS mode. |
| `mode` | string | Required; `ip`, `udp`, or `tcp` |
| `target` | string | Required for UDP/TCP; `host:port`, bracketed IPv6; absent for IP |
| `context_id` | integer | Zero or omitted; the server assigns native UDP IDs |
| `mtu` | integer | Desired IP MTU, or zero/omitted for the server default |
| `capabilities` | string array | Optional supported mode names; not a substitute for transport negotiation |

Targets contain a nonempty hostname/IP address and decimal port 1..65535.
Scoped IPv6 addresses and URL userinfo, path or query components are not targets.
The server resolves names and checks the resulting destination before dialing.

### Reply

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Required; exactly `1` |
| `status` | string | Required; `ok` or `error` |
| `code`, `message` | strings | Error classification and diagnostic; `code` is required on error |
| `session_id` | string | Opaque authenticated session identifier; not a QUIC connection ID |
| `context_id` | integer | Native UDP: nonzero server-assigned ID; IP/TCP: zero |
| `mtu` | integer | Effective IP tunnel MTU, no larger than a nonzero requested MTU |
| `addresses` | string array | Assigned source IP prefixes; individual addresses use `/32` or `/128` |
| `routes` | string array | Destination prefixes offered by the remote peer |
| `dns` | string array | Optional DNS server IP addresses; this is a profile extension |
| `capabilities` | string array | Selected supported modes |

Error replies never establish an association. Callers retain error classes
such as authentication failure, permission denial, unsupported protocol, invalid
request and resource exhaustion; they do not treat authorization errors as a
reason to retry a different transport.

### Stream lifetime

For IP and UDP, keep the association stream open for the association's lifetime.
Closing or resetting it removes the association and its queued data. A native
connection permits at most one active IP association (context zero) and multiple
UDP associations. Nonzero UDP context IDs are assigned monotonically or otherwise
without reuse during that connection's lifetime. A reopened IP association needs
a new connection if stale context-zero data could be confused with the new
session. Unknown/closed association datagrams are dropped.

After a successful TCP Reply, all remaining stream bytes are raw TCP payload.
Readers must not buffer bytes past the control frame and lose the beginning of
that payload. Preserve directional FIN/half-close and reset semantics.

## 3. Native datagrams

Native QUIC DATAGRAM application data consists of a QUIC variable-length
integer context ID followed by the payload, without another length prefix.
The QUIC datagram boundary is the application message boundary.

* Context `0`: one complete IP packet.
* Nonzero context: one UDP payload belonging to the authorized association.
* An empty UDP payload is valid. An empty IP packet is invalid.
* Context IDs range from 0 through 2^62-1. Encoders use the shortest width;
  decoders accept all legal QUIC integer widths, including nonminimal widths.
* The bounded implementation accepts at most 65,535 payload bytes. The actual
  DATAGRAM capacity and negotiated IP MTU impose lower limits.

Native IDs are connection-scoped. They are not the same namespace as MASQUE's
per-request context IDs.

## 4. HTTP profiles

Every VPN request, including `GET /.well-known/vpn`, requires a matching
SNI and authority and either one `Authorization: Bearer <token>` in Token
mode or an authorized TLS peer without an Authorization header in mTLS mode.
The VPN handler returns HTTP 400 with plain `Bad Request\n` for admission
failures, without a challenge or VPN metadata. TLS or the HTTP router may
reject a connection before dispatch. Authenticated mode and destination
denials return 403. HTTP/1.x is outside this tunnel profile.

| Mode | Request | Path |
| --- | --- | --- |
| IP | Extended CONNECT, `:protocol=connect-ip` | `/.well-known/masque/ip/*/*/` |
| UDP | Extended CONNECT, `:protocol=connect-udp` | `/.well-known/masque/udp/{target_host}/{target_port}/` |
| TCP | Private full-duplex POST, no `:protocol` | `/.well-known/gsmlg/tcp/{target_host}/{target_port}/` |

The authority is the VPN service's hostname, not the target. `target_host`
supports DNS, IPv4 and IPv6; IPv6 colons are percent-encoded during URI-template
expansion. Short `/.well-known/udp/{host}/{port}/` and
`/.well-known/tcp/{host}/{port}/` aliases are accepted by the server helper.

The private TCP POST profile uses `Content-Type: application/octet-stream`.
After a 200 response, the request body carries raw TCP bytes to the target.
Request EOF closes the target's write side and leaves the response readable.

Clients offer `X-VPN-TCP-Framing: length16` on TCP POST over H2 and H3.
When the server echoes this header, each response frame contains a two-byte
unsigned big-endian length and exactly that many bytes. Lengths 1–65535 carry
TCP data. A zero length signals target FIN, so the client can report EOF while
continuing to upload. The server ends the HTTP response after it has forwarded
the request body and both directions have finished. Missing FIN, truncated
frames and data after FIN are errors. Clients bound the wait for HTTP EOF to
ten seconds once both directions have finished.

When either peer omits the header, the response carries raw TCP bytes for
compatibility. In that mode an early target FIN can end the whole exchange.
Native QUIC streams use their own directional FIN without this framing.

H2/H3 extended CONNECT requires `SETTINGS_ENABLE_CONNECT_PROTOCOL`. H3 packet
transport additionally requires both QUIC DATAGRAM support and negotiated
`SETTINGS_H3_DATAGRAM`. Merely registering a Caddy route does not enable either.
Packet requests and replies identify the Capsule Protocol with
`Capsule-Protocol: ?1`. Optional request headers `X-VPN-Version: 1` and
`X-VPN-MTU` carry native-profile preferences.

A successful reply includes `X-VPN-Config`: unpadded base64url of a JSON Reply
object, bounded to 8192 decoded bytes. HTTP Reply context IDs are always zero,
including UDP. The metadata is authenticated by the HTTPS connection and is
validated against the standard IP configuration capsules before applying it.
It does not replace those capsules.

### Packet mapping

For both CONNECT-IP and CONNECT-UDP, the HTTP Datagram payload is a QUIC varint
context `0` followed by one packet/payload. H3 adds its standard Quarter Stream
ID outside that payload; the H3 library manages this field. Native connection
context IDs must never be inserted in its place.

H2 carries the same HTTP Datagram payload inside a DATAGRAM Capsule (type 0).
A capsule is QUIC-varint type, QUIC-varint payload length, then payload bytes.
The implementation bounds capsule payload allocation to 65,543 bytes. Unknown
capsule types are ignored after safely consuming their bounded payload.

### IP configuration

Use RFC 9484 ADDRESS_ASSIGN (1), ADDRESS_REQUEST (2), and
ROUTE_ADVERTISEMENT (3). Address assignment entries contain a QUIC-varint request
ID, one-byte IP version (4/6), 4/16 address bytes, and one-byte prefix length.
Shorter prefixes have all host bits clear. Each assignment capsule replaces the
entire previous assignment snapshot; an empty snapshot withdraws all addresses.

A client requiring assigned addresses sends ADDRESS_REQUEST with unique nonzero
request IDs. An unspecified address requests any address of its family. The
server answers each request ID with an assignment or all-zero host prefix
(`0.0.0.0/32` or `::/128`) to indicate refusal. Refusals do not become source
addresses. Static servers keep their configured assignments and respond with a
matching-family address, treating a requested address as a preference. Responses
can contain repeated prefixes with different request IDs; clients compare their
effective assigned-prefix set. Identical snapshots are harmless.

Route entries contain IP version, inclusive start and end addresses, and an
IP protocol byte (0 means all protocols). Sort by address family, protocol, then
start address. Ranges of the same family and protocol must not overlap. An
all-protocol range must not overlap another protocol's range. Every route capsule
replaces the complete previous route snapshot. A client may require reconnection
for actual address/route changes, but must not confuse an identical request
response with a change.

## 5. MTU, reliability and address mapping

DATAGRAM is unreliable but remains subject to congestion control, scheduling
and bounded queues. It does not provide fragmentation. Use an effective tunnel
MTU supported by the complete outer path, including QUIC/H3/context overhead.
IPv6 requires at least 1280 bytes of IP tunnel payload capacity. Native/H3
endpoints start QUIC with a 1400-byte Initial packet to accommodate the baseline
1280-byte inner MTU; a path that cannot support this must fail rather than
silently advertise an unusable IPv6 link.

Do not move an oversized IP packet to a reliable capsule while continuing to
advertise an unreliable DATAGRAM link. Report the MTU problem, apply appropriate
Packet Too Big handling, or terminate/reestablish the whole association with an
explicit reliable H2 profile. This does not resume existing TCP sessions.

A full IP tunnel preserves IP framing. Multiple exits with different source
addresses require explicit source mapping and inverse reply mapping, or a
compatible routed address topology. The stateless Go helper copies packets and
updates IPv4 headers and TCP/UDP/ICMPv6 pseudo-header checksums. ICMPv4 errors
3/11/12 and ICMPv6 errors 1..4 are routed using their quoted original flow.
Address translation also updates matching quoted addresses, quoted IPv4 header
checksums, visible transport checksums, and the outer ICMP checksum. Truncated
quotations retain their original IP length and are never padded; the IP header
and TCP/UDP ports must be available. A partially visible checksum byte cannot be
safely translated and is rejected. The helper rejects address rewrites of
fragmented or authenticated/source-routed outer packets. Callers must drop/report
unsupported mappings or use a more capable network stack, never forward a
partially rewritten packet.
Packets needing no address rewrite can still be transported unchanged.

## 6. Rule policy model

Rules are ordered objects with `type`, optional `value`, and `outbound`.
The first matching rule wins. Reserved actions normalize to `direct` and
`reject`; other names preserve case and refer to configured outbounds or groups.
The application validates those references. The pure matcher does not resolve,
probe, dial or mutate selection state.

| Rule | Value semantics |
| --- | --- |
| `DOMAIN` | Exact canonical ASCII/punycode hostname |
| `DOMAIN-SUFFIX` | Root hostname or subdomain at a label boundary |
| `DOMAIN-KEYWORD` | Case-insensitive ASCII substring in a known hostname |
| `IP-CIDR` | Destination IPv4/IPv6 prefix |
| `SRC-IP-CIDR` | Source IPv4/IPv6 prefix |
| `NETWORK` | Inner `tcp`, `udp`, `icmp`, or `icmpv6` |
| `INBOUND` | Exact local inbound name, such as `socks`, `http`, `tun`, or `dns` |
| `DST-PORT` | Port, comma-separated ports, or inclusive ranges; TCP/UDP only |
| `RULE-SET` | Name of an immutable local matcher set, OR across its members |
| `MATCH` | Unconditional; value must be empty |

`rule_sets` maps names to matcher-only Rule arrays. Members have no `outbound`;
the referring RULE-SET rule supplies the action. Nested sets are permitted,
cycles and excessive nesting are rejected. Unknown rule types and malformed
values are configuration errors. This is a documented subset, not compatibility
with every Clash/Mihomo rule or configuration field.

Metadata has `domain`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `network`, and
`inbound`. A missing domain never matches a domain rule. DNS names are normalized
to lowercase with one trailing dot removed; IPv4-mapped IPv6 addresses normalize
to IPv4 for CIDR matching. Invalid hostnames do not match domain rules.

The decision reports outbound, rule index (`-1` for default), rule type, and
normalized rule value. A compiled policy owns its predicates and remains
unchanged if the caller edits the source map/slices. Hot reload swaps a complete
compiled policy; existing flow decisions remain pinned to their original exit.

DOMAIN rules do not recover names from arbitrary IP packets. DNS correlation,
fake-IP translation and optional sniffing belong to the client dataplane. An
unknown or ambiguous name must not be invented. DIRECT means local client egress,
not direct egress from the remote VPN server. Outer QUIC/H3/H2 profile selection
is separate from the rule's inner network and selected outbound.

## 7. Interoperability checks

Both implementations consume the same fixtures. Verify control frame boundaries,
integer widths, DATAGRAM contexts, address/route capsules, malformed/truncated
inputs, IPv4/IPv6 metadata, rule ordering, suffix boundaries, normalization and
invalid-policy rejection. Run real Go-to-Rust transport tests separately: TLS,
QUIC and HTTP wire records are not deterministic golden fixtures.

The integration contract includes TCP half-close, empty UDP payloads, request
cancellation, bounded queues, packet sizes, source-prefix validation, mixed web
traffic on port 443, handshake profile fallback and authorization failures.

## References

* [RFC 9000: QUIC](https://www.rfc-editor.org/rfc/rfc9000.html)
* [RFC 9221: QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html)
* [RFC 9297: HTTP Datagrams and Capsules](https://www.rfc-editor.org/rfc/rfc9297.html)
* [RFC 9298: CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html)
* [RFC 9484: CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html)
* [RFC 8441: HTTP/2 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc8441.html)
* [RFC 9220: HTTP/3 Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html)

## 8. Optional IP extensions

An IP Reply with capability `dhcpv4` assigns a leased IPv4 /32 as the first
address. The server owns renewals. A withdrawn or changed lease closes the IP
association and requires a fresh handshake. Clients that can distinguish
learned options offer `dhcp-options-v1` in native IP Open capabilities or
`X-VPN-DHCP-Options: 1` on CONNECT-IP. Without this offer, send only the
leased address and explicitly configured identity settings. With the offer,
`dhcp-routes` and `dhcp-dns` identify snapshots learned from explicitly
allowed DHCP options when the corresponding identity setting is absent.
Reject learned routes covering the outer peer. Never install DHCP DNS in the
system resolver implicitly. Configuration capsules still match the Reply
exactly. Lease failure is `lease_unavailable` (HTTP 403 with X-VPN-Error of
that value). No fallback.

### mDNS version 1

Only a running TUN client offers one capability string of the form
`mdns-v1/46/_ipp._tcp,_ssh._tcp` in native Open capabilities or the
`X-VPN-MDNS` CONNECT-IP request header. Family digits are 4, 6 or 46.
The final component is * for unrestricted local discovery or a comma-separated
list of lowercase DNS-SD service types without .local. Bound the string to
1024 ASCII bytes. The server returns the intersection in Reply capabilities,
omitting it if empty, unsupported or disabled. Clients reject an expanded
selection. Older peers ignore the offer. Neither side sends or processes mDNS
without a selection. Interface names, script paths and credentials are local.

After the successful Reply (and initial HTTP configuration capsules), both
directions of the authenticated IP association stream carry QUIC-varint
Capsules. Native uses the Open stream for these capsules. H2 and H3 use
the existing CONNECT-IP stream even when IP packets use H3 DATAGRAM.
Private type 0x47534d carries exactly one message. Its payload is

| Bytes | Meaning |
| --- | --- |
| 0 | IP family 4 or 6 |
| 1 | 0 for ordinary multicast, 1 for a QU query, 2 for its unicast reply |
| 2..9 | Big-endian u64 request ID, zero for multicast, nonzero for QU |
| 10..end | One complete DNS message, 12..9000 bytes |

The origin assigns an opaque ID to a QU query and retains the local source
address on its configured LAN for at most five seconds. Return an answer only
to that source on UDP 5353 for a matching live query, family and session.
The remote endpoint associates answers with the original questions. No
forwarding target address is supplied by the peer. Check QR, family, scope,
record policy and query association locally. Suppress reflected copies and
bound queues, rates and cached queries per association. Count and discard
oversize messages without truncation. Ignore unsupported capsules and discard
invalid mDNS messages. Framing or stream failure closes the association.
No IP or UDP datagram context, general packet ACL, route or port changes.
