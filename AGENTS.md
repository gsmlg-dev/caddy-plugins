# Repository Guidelines

## Project Structure

The root `go.mod` covers nine independently buildable Caddy plugins. HTTP handlers live in `adminui/`, `oauth2/`, `handlerplugin/`, `proxydump/`, `ip-location/`, `forwardproxy/`, and `proxy-server/`. The S3 storage backend lives in `storage/s3/` and the Route53 DNS provider in `dns/route53/`. Each plugin has its own README and package tests. The `all/` package imports all nine plugins for a combined binary. Keep the archived `experimental/ip-location/` draft excluded from builds.

## Build and Local Development

Run Go commands from the repository root. The current baseline is Go 1.26.0 and Caddy v2.11.9.

- Install the CI build tool with `go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7` and ensure `xcaddy` is on your `PATH`.
- Run `./scripts/check-builds.sh` to build each plugin separately and together. It checks which modules each binary registers and writes the binaries to `bin/`.
- For Admin UI work, run `bun install` and `bun run dev` in `adminui/web/`. After `bun run build`, copy the complete `out/` export, including `_next/`, into `adminui/build/`. Go embeds those checked-in assets.

## Coding Style and Naming

Format changed Go files with `gofmt`, which uses tabs for indentation. Follow the existing package and identifier names. Preserve registered module IDs, Caddyfile directives, and JSON field names when refactoring. For example, `adminui/` registers `http.handlers.caddy_admin_ui`.

## Testing Guidelines

Place standard Go `testing` tests beside the implementation in `*_test.go` files. Name functions for the behavior they verify, such as `TestRedactHeadersDoesNotMutateOriginal`. For Caddyfile changes, exercise the adapter and check the resulting JSON as in `oauth2/caddyfile_test.go`.

Run a focused package check with `go test ./oauth2`. Before submitting, run `go test -mod=readonly -race ./...` and `go vet -mod=readonly ./...`. CI also checks that `go mod tidy` leaves `go.mod` and `go.sum` unchanged.

## Commit and Pull Request Guidelines

Use a lowercase prefix and a short imperative subject, as in `chore: align Go baseline with Caddy v2.11.9`. History also uses `feat:` and `docs:`. In the PR description, name the affected plugins, explain any configuration or behavior changes, list the checks run, and link related issues when applicable.
