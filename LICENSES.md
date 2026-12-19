# Component licenses and provenance

The consolidation preserves existing source licenses. It does not assign a new
blanket license to all imported code.

| Component | License present in source snapshot | Preserved file |
| --- | --- | --- |
| Handler plugin | MIT | [handlerplugin/LICENSE](handlerplugin/LICENSE) |
| Proxy dump | GNU General Public License v3.0 text | [proxydump/LICENSE](proxydump/LICENSE) |
| Route53 | MIT; Copyright (c) 2022 caddy-dns | [dns/route53/LICENSE](dns/route53/LICENSE) |
| Admin UI | No repository-level LICENSE found | Source and embedded asset notices retained |
| S3 storage | No repository-level LICENSE found | Source retained with original provenance |
| OAuth2 | No repository-level LICENSE found | Source retained with original provenance |
| IP Location draft | No repository-level LICENSE found | Historical source retained |
| Proxy server relay and rule generators | MIT, copyright 2026 GSMLG CI | [proxy-server/LICENSE](proxy-server/LICENSE), [source snapshot](https://github.com/gsmlg-ci/proxy-server/tree/17896166bae37145321e621d54a8dbe7a212e405), [AutoProxy and YellowDogxy generators](https://github.com/gsmlg-ci/proxy-server/commit/10a4385190b3764c8de10fe186144a7ee2860912) |
| Embedded gfwlist rules | LGPL 2.1, as stated in the decoded list header | [license](proxy-server/LICENSE.gfwlist), [original list and notices](proxy-server/gfwlist.txt) |
| VPN protocol, server, Go client and adapters | MIT; original code in this repository | [vpn/LICENSE](vpn/LICENSE) |
| Rust VPN protocol, rules and client | MIT; independent implementation in this repository | [rust/LICENSE](rust/LICENSE) |

Third-party Go and frontend dependencies retain their respective licenses.
See [docs/MIGRATION.md](docs/MIGRATION.md) for the exact repository snapshots.
