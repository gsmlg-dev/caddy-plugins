# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Caddy HTTP handler middleware plugin (`http.handlers.reverse_proxy_dump`) that captures full HTTP request/response data (headers + bodies) for traffic passing through a reverse proxy. Output is JSONL to file or stdout. Filtering uses Caddy's native matcher syntax — no custom filter fields.

Go package: `caddyreverseproxydump`

The PRD lives at `docs/PRD.md` and is the authoritative design reference.

## Build & Test

Run commands from the monorepo root.

```bash
# Build custom Caddy binary with this plugin
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/proxydump --replace github.com/gsmlg-dev/caddy-plugins=.

# Run all tests
go test ./proxydump/...

# Run a single test
go test -run TestHandlerServeHTTP ./proxydump/...

# Run bounded buffer tests
go test ./proxydump/internal/boundedbuffer/...

# Vet and lint
go vet ./proxydump/...
```

## Architecture

The plugin sits before `reverse_proxy` in Caddy's handler chain and tees request/response bodies into bounded buffers without altering the proxied traffic.

**Key flow:** Client → Caddy matcher → `reverse_proxy_dump` handler → tee request body → wrap ResponseWriter → next handler (`reverse_proxy`) → tee response body → async emit LogRecord to sink channel → background writer goroutine writes JSONL.

### Core files

- `handler.go` — Module registration, `ServeHTTP`, implements `caddy.CleanerUpper`
- `caddyfile.go` — Caddyfile directive parser (`UnmarshalCaddyfile`)
- `response_writer.go` — Tee ResponseWriter preserving `http.Flusher`, `http.Hijacker`, `io.ReaderFrom`, `Unwrap()`
- `types.go` — `LogRecord`, `RequestRecord`, `ResponseRecord` structs
- `sink.go` — `Sink` interface (`Write`, `Close`)
- `sink_jsonl.go` / `sink_console.go` — Async sinks with single background writer goroutine per sink
- `redact.go` — Header redaction (`[REDACTED]` replacement)
- `encoding.go` — Body encoding decision (text vs base64) based on Content-Type
- `internal/boundedbuffer/` — Bounded `io.Writer` with truncation tracking

### Caddyfile subdirectives

Parsed in `caddyfile.go`. `file` and `console` are mutually exclusive sink types:

```
reverse_proxy_dump {
    file <path>                    # JSONL output to file
    console                        # JSONL output to stdout (default)
    max_capture_bytes <int>        # default 1048576 (1 MiB)
    redact_headers <header>...     # default: Authorization, Cookie, Set-Cookie
    content_types <type>...        # body capture filter (empty = capture all)
}
```

### Key design invariants

- **Fail open**: capture/write failures never block or break proxying
- **Single writer goroutine per sink**: serializes writes, no file locking needed
- **Bounded memory**: one bounded buffer (default 1 MiB) per active request
- **Backpressure**: channel full (4096 buffer) → drop record + warn, never block request goroutine
- **Graceful shutdown**: `caddy.CleanerUpper` drains channel before closing file handle
- **No `http.Pusher`**: intentionally excluded (deprecated in browsers)

### Streaming (SSE)

For `text/event-stream` responses, two records are emitted sharing the same `request_id`:
1. `request` record — emitted when response begins
2. `response` record — emitted on stream close

### Body encoding

Text-safe types (`text/*`, `application/json`, `application/xml`, `application/*+json`, etc.) → raw UTF-8 (`body_encoding: "text"`). Everything else → base64.

### Request ID sourcing

`{http.request.uuid}` → `X-Request-Id` header → generated `uuid.New()` fallback.

## Caddy module interfaces implemented

- `caddy.Module` / `caddy.Provisioner` / `caddy.Validator` / `caddy.CleanerUpper`
- `caddyhttp.MiddlewareHandler` (`ServeHTTP`)
- `caddyfile.Unmarshaler` (Caddyfile parsing)

Handler order: `order reverse_proxy_dump before reverse_proxy`

Interface guards are at the bottom of `handler.go`.

## Git Commits

- Omit "Generated with Claude Code" from commit messages
- Omit "Co-Authored-By: Claude" trailer
