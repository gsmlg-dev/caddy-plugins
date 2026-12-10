# S3 storage

S3-compatible storage for Caddy and certificate data, backed by the MinIO Go client.

- Go package: `github.com/gsmlg-dev/caddy-plugins/storage/s3`
- Caddy module ID: `caddy.storage.s3`
- Caddyfile global option: `storage s3`
- Migrated from [gsmlg-dev/caddy-storage-s3](https://github.com/gsmlg-dev/caddy-storage-s3).

## Build

```sh
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/storage/s3@main
```

For a local checkout, run from the monorepo root:

```sh
xcaddy build v2.11.9 \
  --with github.com/gsmlg-dev/caddy-plugins/storage/s3 \
  --replace github.com/gsmlg-dev/caddy-plugins=.
```

Remote builds require access to the private monorepo. See the [root README](../../README.md).

## Configuration

```caddyfile
{
    storage s3 {
        host s3.example.com
        bucket caddy
        access_id {$S3_ACCESS_ID}
        secret_key {$S3_SECRET_KEY}
        prefix ssl
        insecure false
    }
}
```

The configuration fields and environment fallback names are preserved:

| Field | Environment fallback | Purpose |
| --- | --- | --- |
| `host` | `S3_HOST` | S3 endpoint host |
| `bucket` | `S3_BUCKET` | Bucket name |
| `access_id` | `S3_ACCESS_ID` | Access key ID |
| `secret_key` | `S3_SECRET_KEY` | Secret access key |
| `prefix` | `S3_PREFIX` | Object key prefix |
| `insecure` | `S3_INSECURE` | Use plaintext HTTP when true |

JSON uses the same fields under the top-level `storage` object, with `"module": "s3"`.

## Migration and existing limitations

The storage implementation is preserved from source commit
`c4216e1323bff77643de2f4a40748ae5ff74a9a1`; dependencies are resolved through the
shared root module. The Caddyfile migration test checks configuration adaptation
without contacting an S3 endpoint.

The inherited `Lock`/`Unlock` implementation records keys in a process-local map;
it does not implement blocking key locks or distributed exclusion. This migration
does not validate concurrent certificate issuance across multiple Caddy instances.
Live storage operation and error semantics require separate integration checks
against the intended S3 backend.
