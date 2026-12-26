# Caddy Plugins

GSMLG's Caddy plugins, maintained in one Go module with independently selectable packages.

## Plugins

| Plugin | Package directory | Caddy module ID | Description |
| --- | --- | --- | --- |
| Admin UI | [adminui](adminui/) | `http.handlers.caddy_admin_ui` | Embedded web interface for the Caddy admin API |
| S3 storage | [storage/s3](storage/s3/) | `caddy.storage.s3` | S3-compatible certificate and Caddy storage |
| OAuth2 | [oauth2](oauth2/) | `http.handlers.caddy_oauth2` | OAuth2 authorization-code client and token forwarding |
| Handler plugin | [handlerplugin](handlerplugin/) | `http.handlers.handler_plugin` | External handler processes using HashiCorp go-plugin |
| Proxy dump | [proxydump](proxydump/) | `http.handlers.reverse_proxy_dump` | Bounded request/response capture for proxy debugging |
| Route53 | [dns/route53](dns/route53/) | `dns.providers.route53` | Route53 DNS provider for ACME DNS challenges |
| IP Location | [ip-location](ip-location/) | `ip_location`, `http.handlers.ip_location` | Match and log client locations using a shared, automatically updated DB-IP database or a local MMDB |
| Forward proxy | [forwardproxy](forwardproxy/) | `http.handlers.forward_proxy` | Authenticated forward proxy with HTTP/3 and HTTP/2, TLS SNI routing, and destination checks |
| Proxy server | [proxy-server](proxy-server/) | `http.handlers.proxy_client`, `http.handlers.proxy_pac`, `http.handlers.proxy_server` | HTTP and CONNECT relay with trusted client CIDRs, destination policies, [PAC, AutoProxy and YellowDogxy](proxy-server/#pac-and-routing), and a TLS SNI-selected remote proxy with HTTP/3 support |
| VPN | [vpn](vpn/) | `vpn`, `http.handlers.vpn`, `caddy.packetconns.vpn` | Authenticated L3 VPN and TCP/UDP proxy, native QUIC DATAGRAM, HTTP/3 and HTTP/2 fallback, Go and Rust clients |

Each plugin can be selected separately. The [all](all/) package imports all ten.

Each plugin's README describes its configuration and inherited limitations.
Migration does not imply a new production-readiness or external-service audit.

## Baseline and dependencies

- Go **1.26.0**, matching the minimum in [Caddy v2.11.9's go.mod](https://github.com/caddyserver/caddy/blob/v2.11.9/go.mod).
- Caddy **v2.11.9**, the latest stable release verified on 2026-12-10.
- One root `go.mod` and `go.sum`; plugin directories are Go packages, not nested modules.
- Go requirements follow the latest stable Caddy release. Update the baseline,
  dependency and development/CI configuration together when adopting a newer release.

## Build

Install the tested xcaddy version:

```sh
go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
```

This repository is public. Remote builds do not require GitHub credentials or
`GOPRIVATE` for this module.

Select a plugin, several plugins with repeated `--with`, or the aggregate package:

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/adminui@v0.7.1
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/all@v0.7.1
```

For development, run from the repository root and replace the **root module**:

```sh
xcaddy build v2.11.9 \
  --with github.com/gsmlg-dev/caddy-plugins/all \
  --replace github.com/gsmlg-dev/caddy-plugins=.
```

Keep Admin UI's committed `adminui/build/` assets: remote Go/xcaddy builds use
them directly and do not require a frontend build.

Do not combine an original plugin package with its migrated replacement in one
Caddy binary: they retain the same Caddy module IDs. This also applies to the
upstream Route53 plugin and this repository's Route53 package. The standalone
`forwardproxy` package registers `forward_proxy`, which also belongs to
`github.com/caddyserver/forwardproxy`. Select one implementation per binary.
The [forward proxy guide](forwardproxy/) describes the configuration differences.

## Development and verification

```sh
go test -race ./...
go vet ./...
./scripts/check-builds.sh
```

The build check compiles each plugin separately and then `all`,
checks registration, and checks that single-plugin binaries do not pull in the
other plugins. It uses the Caddy version selected by the root module.

The VPN also has an independent [Rust client workspace](rust/) and
[cross-language/privileged verification instructions](vpn/CLIENTS.md#verification).

## Migration

See [docs/MIGRATION.md](docs/MIGRATION.md) for old-to-new paths and exact source
commits. Original repositories retain their existing code, tags and history;
their READMEs point here for continued development.

The migration changes Go import/build paths while preserving existing Caddyfile
directives, JSON fields and registered module IDs for the six plugins that were
buildable at migration time. The original IP Location draft is preserved under
[`experimental/ip-location/`](experimental/ip-location/).

## Releases

v0.7.1 restores the previous VPN trust roots on failed reloads and improves
QUIC, HTTP/3 and HTTP/2 fallback. The Go and Rust TUN clients can use a
healthy VPN fallback when a gateway name fails to resolve. Before upgrading,
check the [client settings](vpn/CLIENTS.md) for local listeners. The Go client
requires numeric loopback addresses and rejects conflicting fixed ports.

The [Rust HTTP listener](rust/README.md#observing-http-proxy-requests) in
v0.7.0 optionally reports each VPN or forward proxy TCP open. Pin the Git
tag or revision when embedding `gsmlg-vpn-client`. Its workspace package
version remains `0.1.0`.

[VPN node certificates](vpn/README.md#two-nodes-with-mtls) are available in v0.6.0
for the server, standalone Go client and embedded Caddy client. Token endpoints
remain compatible with existing authenticated clients, including Rust clients.
Discovery now requires authentication in both modes. Unauthenticated requests
reaching the VPN handler receive HTTP 400. Update anonymous health checks before
upgrading and review the [Token migration guide](vpn/README.md#token-authentication-and-migration).

Repository-level tags such as [v0.7.1](https://github.com/gsmlg-dev/caddy-plugins/releases/tag/v0.7.1)
version the entire Go module. The release workflow checks the local source
before tagging, then builds the archives from the published module. Run
`./scripts/check-builds.sh v0.7.1` to verify the tagged builds and their
embedded plugin version. Omit the version to test the local checkout.

## Licenses

Imported component licenses and notices are retained in their directories.
See [LICENSES.md](LICENSES.md) for the source license inventory.
