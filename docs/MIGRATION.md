# Migration to caddy-plugins

Migration date: 2026-12-10.

This repository consolidates the GSMLG Caddy plugins as packages in
`github.com/gsmlg-dev/caddy-plugins`. Source snapshots are pinned below; original
repository history remains available at those repositories.

## Source inventory and path mapping

| Original repository | Source branch and commit | New directory |
| --- | --- | --- |
| [caddy-admin-ui](https://github.com/gsmlg-dev/caddy-admin-ui) | main, `616d1e77939291c1df7ec6a310ea05ec3fa2d2bf` | [adminui](../adminui/) |
| [caddy-storage-s3](https://github.com/gsmlg-dev/caddy-storage-s3) | main, `c4216e1323bff77643de2f4a40748ae5ff74a9a1` | [storage/s3](../storage/s3/) |
| [caddy-oauth2](https://github.com/gsmlg-dev/caddy-oauth2) | main, `f4f01197de701c7a07509de284c5aa64eddf4cc4` | [oauth2](../oauth2/) |
| [caddy-handler-plugin](https://github.com/gsmlg-dev/caddy-handler-plugin) | main, `f0e4b1afb5f02f743a789dc14679b6409c874057` | [handlerplugin](../handlerplugin/) |
| [caddy-reverse-proxy-dump](https://github.com/gsmlg-dev/caddy-reverse-proxy-dump) | main, `03bac211eb81c9b048cc8d493f04e3f6233e27fd` | [proxydump](../proxydump/) |
| [route53](https://github.com/gsmlg-dev/route53) | master, `7b6ad1579a25333095a481d5d1bf5f4d8fa364f2` | [dns/route53](../dns/route53/) |
| [caddy-geoip-location](https://github.com/gsmlg-dev/caddy-geoip-location) | dev, `8351acca015581bd1649409aeb8bcc33ea790278` | [experimental/ip-location](../experimental/ip-location/) |

Migrated plugin import paths consist of the root module path followed by the directory
in the table. For example, `github.com/gsmlg-dev/caddy-plugins/storage/s3`.
The IP Location entry identifies the archived draft. Use
`github.com/gsmlg-dev/caddy-plugins/ip-location` for the working plugin.

The Elixir integration library `gsmlg-dev/elixir_caddy` is not a Go/Caddy plugin
and remains a separate project.

## Admin UI source and assets

The imported frontend source is `web/` from
`gsmlg-dev/caddy-admin-ui@9ab9fbf460a233758036272e945ee5ca3166846e` (dev).
The original deployment commit
[`23fe58115d53ff6a263dabcf15bc953fb9efba02`](https://github.com/gsmlg-dev/caddy-admin-ui/commit/23fe58115d53ff6a263dabcf15bc953fb9efba02)
identifies that commit as the source of the main branch's generated assets.

Published Go implementation, embedded `build/` files and screenshots are copied
from main. Unpublished dev optimization implementations are not mixed into the
plugin. The original source had no frontend dependency lockfile; migration keeps
the existing generated assets rather than claiming a byte-reproducible rebuild.

## IP Location draft

The unfinished location source is renamed to **IP Location**:
directory `experimental/ip-location`, package `ip_location`, draft module ID
`http.handlers.ip_location`. Historical source repository links and the archived
`go.mod.txt` retain their original names for traceability.

The draft mixes incomplete Caddy v1 and v2 code, has missing types and functions,
and is not a working plugin. Its Go files are retained with `//go:build ignore`;
it is excluded from `all`, `go test ./...` and dependency resolution.
The [IP Location handler](../ip-location/) implements MMDB lookup for Caddy v2
under the reserved module ID and is included in the aggregate build.

## Route53

The imported repository is a fork of `caddy-dns/route53`. The pinned source
contains no fork-specific commits relative to upstream at the time of migration;
its MIT license and upstream notices are retained. The migration does not
silently update it to a different upstream source revision.

Its prior module declaration was `github.com/caddy-dns/route53`.
The new package is `github.com/gsmlg-dev/caddy-plugins/dns/route53`, while its
Caddy module ID remains `dns.providers.route53`.

## Compatibility and access

- Existing directives, JSON fields and IDs remain unchanged for buildable plugins.
- Replace old Go import and xcaddy paths with the new package paths.
- Handler implementations using the public `shared` and `server` packages must
  update those imports to `.../caddy-plugins/handlerplugin/shared` and
  `.../caddy-plugins/handlerplugin/server`.
- Do not compile old and new implementations of the same plugin together.
- There is no automatic redirect or compatibility shim for old Go module paths.
  Existing source and tags in original repositories remain available.
- The destination repository is public; remote fetches do not require repository
  access credentials or `GOPRIVATE` for this module.
- Repository-specific release/deployment/assistant workflows are not copied.
  The monorepo has its own tests and build checks.

## Verification scope

The migration is checked using the shared Go/Caddy baseline, the imported test
suites, targeted configuration/asset/RPC tests, and individual plus aggregate
xcaddy builds. Live AWS Route53 changes, ACME issuance, S3 backends and real OAuth
providers require deployment-specific integration validation; they are not
exercised by the migration test suite.

Inherited behavior and known limitations are documented in the relevant plugin
READMEs. This consolidation does not redesign those plugins.
