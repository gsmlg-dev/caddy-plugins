# Shared Go/Rust fixtures

`wire.json` contains plaintext application protocol vectors. QUIC varint values
are decimal strings to avoid losing 62-bit integer precision in tools that parse
JSON through floating point. Other IDs are small exact integers. Hex fields are
lowercase byte encodings, without a `0x` prefix.

`controls` includes the four-byte length prefix. `datagrams` excludes HTTP/3's
Quarter Stream ID. `capsules` includes type and length. `addresses` and `routes`
contain capsule payloads only. `ip_packets` includes valid independently computed
IPv4/IPv6 UDP packets and checksums. `icmp_errors` includes complete ICMP packets
with truncated and complete TCP/UDP quotations, plus independently computed
address-mapped bytes. The embedded original IP length remains unchanged even
when its quotation is truncated. `invalid` contains inputs that must fail.

`rules.json` has successful `cases` and rejected `invalid` configurations. Each
case has `rules`, `rule_sets`, `default_outbound`, `metadata`, and an expected
outbound/rule index. Test programs must read the fixtures directly; maintaining
separate translated copies would defeat their interoperability purpose.

All addresses and credentials in these files are synthetic test data.

The `lease-with-mdns` Reply advertises a DHCPv4 host and negotiated service.
The `mdns-ipv6-qu` capsule carries a unicast-response PTR question for
`_ssh._tcp.local.` with opaque request ID 1234. Both language suites verify
the complete control frame and capsule bytes.
