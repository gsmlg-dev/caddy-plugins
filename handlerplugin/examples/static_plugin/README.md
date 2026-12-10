# Static Handler Executable

An external handler for the [handlerplugin](../..) Caddy module. It embeds the
files under `dist/`, serves matching requests, and optionally delegates missing
files to the next Caddy handler.

## Build from the repository root

```sh
mkdir -p bin
go build -o ./bin/static-plugin ./handlerplugin/examples/static_plugin
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/handlerplugin --replace github.com/gsmlg-dev/caddy-plugins=.
```

`main.BuildTime` can optionally be set with a Unix timestamp at build time to
enable the example's Last-Modified handling. Without it, that behavior is disabled.

## Caddyfile

```caddyfile
:8080 {
    route {
        handler_plugin * /absolute/path/to/static-plugin {
            index_names index.html index.txt
            file_suffix html txt
            pass_next
        }
        respond "No matching static file" 404
    }
}
```

`pass_next` is a presence-based flag in this example. Omit it to have the
executable return its own 404 response. See the parent README for the existing
request-body and response-header limitations of the RPC adapter.
