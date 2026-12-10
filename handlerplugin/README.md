# External Handler Plugin

Runs a separate handler executable through HashiCorp go-plugin and its Go RPC
transport. Caddy forwards requests to that process, which can return a response
or delegate to the next Caddy handler.

Migrated from [gsmlg-dev/caddy-handler-plugin](https://github.com/gsmlg-dev/caddy-handler-plugin),
commit `f0e4b1afb5f02f743a789dc14679b6409c874057`.

| Item | Value |
| --- | --- |
| Go package | `github.com/gsmlg-dev/caddy-plugins/handlerplugin` |
| Caddy module ID | `http.handlers.handler_plugin` |
| Caddyfile directive | `handler_plugin` |
| License | [MIT](LICENSE), retained from the original repository |

## Build

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/handlerplugin@main
```

The repository is private; see the root README for access requirements.
Use a release or commit instead of `main` when pinning a deployment.
Build this package instead of the former standalone package, since both register
the same Caddy module ID.

The included executable example can be built from the repository root:

```sh
mkdir -p bin
go build -o ./bin/static-plugin ./handlerplugin/examples/static_plugin
```

## Configure

```caddyfile
:8080 {
    route {
        handler_plugin * /absolute/path/to/static-plugin {
            index_names index.html index.txt
            file_suffix html txt
        }
    }
}
```

Use `*` before an absolute executable path; otherwise Caddy interprets a leading
`/` argument as a request-path matcher. The following argument is the executable
path. Block entries are forwarded to the
executable as `map[string][]string`; their meaning is defined by that executable.
The example supports `index_names`, `file_suffix`, and a `pass_next` flag.

Replace `*` with a Caddy request matcher when needed,
for example `handler_plugin @assets /absolute/path/to/static-plugin`.
An explicit `route` preserves handler order in combined configurations.

## Writing an executable

The public helper packages have moved with this plugin:

| Former import suffix | New import path |
| --- | --- |
| `/client` | `github.com/gsmlg-dev/caddy-plugins/handlerplugin/client` |
| `/server` | `github.com/gsmlg-dev/caddy-plugins/handlerplugin/server` |
| `/shared` | `github.com/gsmlg-dev/caddy-plugins/handlerplugin/shared` |

Implement `shared.Handler` (`SetConfig` and `Serve`) and pass the implementation
to `server.New`. The [static executable example](examples/static_plugin) includes
a complete implementation with embedded files. Keep application output on
stderr, since stdout is used for the go-plugin handshake and protocol.

## Existing limitations

This migration preserves the existing RPC and handler behavior. Requests and
responses are buffered, so this is not a streaming transport. The request body
is consumed before delegation and is not restored when the executable returns
`Done: false`. Explicit response statuses are written before reply headers in
the existing adapter. `HandlerServerDefault.SetConfig` assumes an initialized
logger; executable implementations should supply their own `SetConfig`, as the
included example does. These issues need separate fixes before relying on those
paths in production.
