# Caddy OAuth2 Client

Starts an OAuth2 authorization-code flow, exchanges the callback code for a
token, and forwards that token as JSON in the `oauth2-token` request header to
the next handler. Other requests pass through unchanged.

Migrated from [gsmlg-dev/caddy-oauth2](https://github.com/gsmlg-dev/caddy-oauth2),
commit `f4f01197de701c7a07509de284c5aa64eddf4cc4`.

| Item | Value |
| --- | --- |
| Go package | `github.com/gsmlg-dev/caddy-plugins/oauth2` |
| Caddy module ID | `http.handlers.caddy_oauth2` |
| Caddyfile directive | `caddy_oauth2` |
| License | No license file was present in the source snapshot |

## Build

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/oauth2@main
```

The repository is private; see the root README for access requirements.
Use a release or commit instead of `main` when pinning a deployment.
Build this package instead of the former standalone package, since both register
the same Caddy module ID.

## Configure

```caddyfile
example.com {
    route {
        caddy_oauth2 {
            auth_path /oauth2/provider
            client_id "{$OAUTH_CLIENT_ID}"
            client_secret "{$OAUTH_CLIENT_SECRET}"
            auth_url https://identity.example.com/oauth2/authorize
            token_url https://identity.example.com/oauth2/token
            redirect_url https://example.com/oauth2/provider/callback
            scopes profile email
        }
        reverse_proxy localhost:4000
    }
}
```

Set the environment variables before starting Caddy, and use the URLs and scopes
required by your provider. Keep the directive inside `route`; this plugin does
not register a default Caddyfile directive order.

| Setting | Meaning |
| --- | --- |
| `auth_path` | Local path that starts the authorization flow |
| `client_id`, `client_secret` | OAuth2 client credentials |
| `auth_url`, `token_url` | Provider authorization and token endpoints |
| `redirect_url` | Registered callback URL; its path selects callback handling |
| `scopes` | Space-separated scopes requested from the provider |

The callback forwards the complete serialized OAuth2 token to the next handler.
The receiving application is responsible for its session and authorization logic.

## Existing limitations

This migration preserves the existing implementation. It uses a fixed OAuth2
`state` value without validating callback state, does not implement PKCE, and
logs the authorization code and token at debug level. It does not establish a
session, protect ordinary routes, or validate inbound `oauth2-token` headers.
Treat this module as experimental; its OAuth2 flow needs hardening before it is
used as an authentication boundary.
