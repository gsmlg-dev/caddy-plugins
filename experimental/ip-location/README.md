# IP Location — unfinished source archive

**Source migrated; plugin not implemented or usable.** These files preserve the
unfinished code from
[`gsmlg-dev/caddy-geoip-location`](https://github.com/gsmlg-dev/caddy-geoip-location/tree/8351acca015581bd1649409aeb8bcc33ea790278),
default branch `dev`, at commit `8351acca015581bd1649409aeb8bcc33ea790278`.
They are not included in the monorepo's plugin bundle and cannot be selected
as a working `xcaddy --with` package.

The migrated project is named **ip-location**. Its draft package, module ID,
and Caddyfile directive have been renamed to `ip_location`,
`http.handlers.ip_location`, and `ip_location`, respectively. The original
repository name remains in source provenance links only.

## What is preserved

- `config.go`, `config_test.go`, and `setup.go` retain the original unfinished
  logic. Changes are limited to adding a `//go:build ignore` constraint and
  mechanically renaming the package, draft module/directive names, and
  location-related identifiers to `IPLocation` equivalents. Missing definitions
  and lookup behavior have not been implemented.
- `go.mod.txt` preserves the original module declaration and Go 1.19 directive
  verbatim as historical metadata. It is not an active module file. The current
  repository's Go 1.26.0 baseline is defined in its root `go.mod`.
- The source repository contains no license file. No new license is inferred
  or assigned by this migration.

The `ignore` constraints deliberately keep these drafts outside ordinary builds,
`go test ./...`, and dependency discovery by `go mod tidy`. They do not turn
the drafts into an implementation or establish that IP location functionality
works.

## Existing blockers

The preserved source mixes Caddy v1 middleware with an incomplete Caddy v2
registration. It cannot compile as originally committed:

- `Provider` is empty, while its methods reference `p.Provider.APIToken`.
- `Config`, `IPLocation`, `IPLocationRecord`, and `parseConfig` have no definitions.
- `maxminddb` is referenced without an import or implementation.
- `fetchIPLocationData` returns an undefined `record`; client IP parsing is incomplete.
- Several imports are unused, and the original `go.mod` declares no dependencies.
- The test targets the missing Caddy v1 parser rather than a Caddy v2 handler.

Completing IP location support requires a separate implementation and validation
task. This migration does not add a no-op handler, invent lookup behavior, or
expose `http.handlers.ip_location` as an available plugin.
