# Caddy Admin UI

Serve a web interface for Caddy's admin API with the `caddy_admin_ui`
HTTP directive. The Caddy module ID remains
`http.handlers.caddy_admin_ui`.

## Build

Build Caddy with this package:

```sh
xcaddy build --with github.com/gsmlg-dev/caddy-plugins/adminui@main
```

The frontend is embedded from the checked-in `build/` directory. Building
the Go plugin does not require Node.js or Bun.

## Configuration

```caddyfile
{
    admin localhost:2021
}

:2022 {
    route {
        caddy_admin_ui
        reverse_proxy localhost:2021 {
            header_up Host localhost:2021
        }
    }
}
```

The existing directive, JSON fields, and HTTP asset paths are preserved.
The UI includes configuration, upstream, metrics, and web-shell pages.
This migration does not change how the original plugin provisions its
shell settings.

## Frontend development

The Next.js frontend source is in `web/`. From `adminui/web/`, run
`bun install`, then `bun run dev` for development or `bun run build` to
produce a static export in `out/`.

After a successful production build, replace `adminui/build/` with the
complete contents of `adminui/web/out/`, then review and commit the generated
files. Preserve the `_next/` directory and the Go embed pattern
`all:build/*`. Run `go test ./adminui` from the repository root to check
the configuration contract and embedded asset serving.

The original frontend snapshot contains no dependency lockfile. The
checked-in assets preserve the published upstream build; a fresh frontend
build is not guaranteed to reproduce those bytes.

## Source provenance

- Go implementation, embedded assets, and screenshots:
  [`caddy-admin-ui` main at `616d1e7`](https://github.com/gsmlg-dev/caddy-admin-ui/tree/616d1e77939291c1df7ec6a310ea05ec3fa2d2bf).
- Frontend source:
  [`caddy-admin-ui` dev at `9ab9fbf`](https://github.com/gsmlg-dev/caddy-admin-ui/tree/9ab9fbf460a233758036272e945ee5ca3166846e/web).
- The upstream [deployment commit](https://github.com/gsmlg-dev/caddy-admin-ui/commit/23fe58115d53ff6a263dabcf15bc953fb9efba02)
  identifies that dev commit as the source of the published assets.

The unpublished optimized Go implementations on the dev branch are not
part of this package. The original screenshots are retained in
`screenshots/`.

## Repository access

This monorepo is currently private. Remote xcaddy builds require GitHub Git credentials
and `GOPRIVATE=github.com/gsmlg-dev/caddy-plugins`. See the [root README](../README.md).
