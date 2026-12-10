# IP Location

The `ip_location` HTTP handler looks up Caddy's resolved client IP in a local
MaxMind DB (MMDB) and makes the result available to downstream request matchers,
handlers, and access logs. Sites can share a DB-IP City Lite database managed
by the global `ip_location` app or use their own City or Country MMDB.

## Build

Build the plugin into Caddy from the repository root.

```sh
xcaddy build v2.11.9 \
  --with github.com/gsmlg-dev/caddy-plugins/ip-location \
  --replace github.com/gsmlg-dev/caddy-plugins=.
```

## Share DB-IP City Lite across sites

Configure the download once in Caddy's global options. Add the bare
`ip_location` directive in each site that needs location data.

```caddyfile
{
    ip_location {
        mmdb /var/lib/caddy/geo/dbip-city-lite.mmdb
        update_interval 24h
    }
}

example.com {
    log
    ip_location
    log_append client_country {http.vars.ip_location.country_code}

    @canada vars ip_location.country_code CA
    reverse_proxy @canada ca-app:8080
    reverse_proxy default-app:8080
}

api.example.com {
    ip_location
    reverse_proxy api:8080 {
        header_up X-Client-Country {http.vars.ip_location.country_code}
    }
}
```

`mmdb` is the destination **file**. It defaults to
`ip-location/dbip-city-lite.mmdb` under Caddy's application data directory.
Caddy needs write access to the destination directory. `update_interval`
controls how often the app checks DB-IP for changes and defaults to `24h`.
DB-IP publishes City Lite monthly.

Caddy opens an existing cache when loading the configuration. On first use
without a cache, it downloads the current UTC month's archive. If that release
returns 404, it tries the previous month. A failed first download prevents
the configuration from loading. Once running, the global app checks for updates
in the background. A successful update takes effect in every participating site
without a reload. A failed update leaves the working copy available and the app
tries again on its next check.

In JSON, configure the global app in `apps.ip_location` and use
`{"handler":"ip_location"}` in the site's HTTP route before handlers or matchers
that consume the result. For example, the global app object can be
`{"mmdb":"/var/lib/caddy/geo/dbip-city-lite.mmdb","update_interval":"24h"}`.

DB-IP distributes City Lite under CC BY 4.0 and requires a link to DB-IP on web
pages that display or use its results. Suggested attribution is “IP Geolocation
by DB-IP” linked to `https://db-ip.com`. [DB-IP City Lite download and terms](https://db-ip.com/db/download/ip-to-city-lite)

## Use a site-specific MMDB

Specify the path in the site to use an independently managed local database.

```caddyfile
example.com {
    ip_location /etc/caddy/GeoLite2-City.mmdb
    respond "{http.vars.ip_location.country_code}"
}
```

The JSON handler is `{"handler":"ip_location","mmdb":"/etc/caddy/GeoLite2-City.mmdb"}`.
A local file must be readable when Caddy loads the configuration. To refresh
it, atomically replace the file and run `caddy reload --force` with your
configuration.

On direct connections, the lookup uses the peer IP. Behind a reverse proxy,
configure Caddy's `trusted_proxies` and `client_ip_headers` for your proxy chain.

## Request variables

Use `ip_location.<field>` in a `vars` matcher and
`{http.vars.ip_location.<field>}` where Caddy accepts request placeholders.
All populated values are strings. The IP is available for any valid client
address, including one with no MMDB record. Geographic fields are populated
only when the database provides them.

| Field | Value |
| --- | --- |
| `ip` | Client IPv4 or IPv6 address |
| `country_code` | Two-letter country code, such as `CA` |
| `country` | Country name in English |
| `continent_code` | Two-letter continent code, such as `NA` |
| `subdivision_code` | ISO code of the broadest subdivision, such as `ON` |
| `city` | City name in English |
| `latitude`, `longitude` | Geographic coordinates in decimal degrees |
