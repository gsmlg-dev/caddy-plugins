# Caddy Plugins

A shared repository for GSMLG's Caddy plugins.

## Status

Repository scaffold only. Existing plugins have not been migrated.
No plugin packages or releases are available from this repository yet.

## Organization

This repository uses one Go module:

`github.com/gsmlg-dev/caddy-plugins`

Each plugin will live in a separate Go package. Plugins can be selected
individually when building Caddy with xcaddy. All packages share the module's
dependency configuration and release version.

### Planned layout

| Directory | Purpose |
| --- | --- |
| `adminui/` | Caddy Admin UI |
| `storage/s3/` | S3-compatible storage |
| `oauth2/` | OAuth2 integration |
| `handlerplugin/` | External handler plugin support |
| `proxydump/` | Reverse proxy request and response capture |
| `geoip/` | Experimental GeoIP integration, pending implementation review |
| `internal/` | Shared implementation details |
| `examples/` | Configuration and integration examples |
| `all/` | Optional package importing an explicitly documented plugin set |

These directories will be added as their implementations are migrated.
The module root is not a plugin entry point.

## Development

The Go baseline follows the minimum Go version declared by the latest stable
Caddy release.

Current baseline (verified 2026-12-10): [Caddy v2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9)
requires [Go 1.26.0](https://github.com/caddyserver/caddy/blob/v2.11.9/go.mod).
The root `go.mod` uses the same `go 1.26.0` directive.

When adopting a newer stable Caddy release, update this baseline and any
development or CI toolchain configuration to match that release's requirements.

Caddy and other dependencies will be added when the first plugin is migrated.

Migration should preserve each plugin's existing Caddy module ID,
Caddyfile directives, and configuration contract. Go import paths will change.

Each plugin should be tested separately, alongside builds of supported
plugin combinations.

## Releases

Releases use repository-level semantic version tags, such as `v0.1.0`.
Each release covers the entire Go module. Release notes should identify
changes by plugin.

Plugin packages can be selected independently, but packages from this
module share one module version in a given build.
