# Route53 module for Caddy

This package contains a DNS provider module for [Caddy](https://github.com/caddyserver/caddy).
It lets Caddy read and manipulate DNS records hosted by Route53, to obtain TLS certificates
with the [DNS challenge](https://caddyserver.com/docs/automatic-https#dns-challenge).

## Repository and provenance

This package is maintained in `github.com/gsmlg-dev/caddy-plugins/dns/route53`.
It shares the repository's root `go.mod`, Go 1.26.0 minimum, Caddy v2.11.9
baseline, and repository-wide release tags. There is no separate Go module or
independent version series in this directory.

The implementation and tests were migrated from
[`gsmlg-dev/route53`](https://github.com/gsmlg-dev/route53/tree/7b6ad1579a25333095a481d5d1bf5f4d8fa364f2)
at commit `7b6ad1579a25333095a481d5d1bf5f4d8fa364f2`. That repository is a fork of
[`caddy-dns/route53`](https://github.com/caddy-dns/route53). This migration retains
the existing provider behavior and the upstream [MIT license](LICENSE),
including its `Copyright (c) 2022 caddy-dns` attribution.

Both this package and the upstream package register `dns.providers.route53`.
Select only one of them when building Caddy; including both causes duplicate
module registration. Existing Caddyfile and JSON provider names remain unchanged.

## Caddy module name

```
dns.providers.route53
```

See [the associated README in the libdns package](https://github.com/libdns/route53) for important information about credentials and an IAM policy example.

## Building

To compile this Caddy module, you can use [xcaddy](https://github.com/caddyserver/xcaddy) the following way:

```bash
xcaddy build v2.11.9 \
    --with github.com/gsmlg-dev/caddy-plugins/dns/route53@version
```

Replace `version` with a published `caddy-plugins` repository tag or commit.
The old standalone Route53 tags do not select versions of this new package.

To build the local checkout, run this from the **`caddy-plugins` repository root**:

```bash
xcaddy build v2.11.9 \
    --with github.com/gsmlg-dev/caddy-plugins/dns/route53 \
    --replace github.com/gsmlg-dev/caddy-plugins=.
```

The replacement points to the root module, while `--with` selects the plugin
package. Do not use `dns/route53` as a replacement module directory: it has no
`go.mod` of its own.

For manual builds, follow [Caddy's build instructions](https://caddyserver.com/docs/build)
and import `github.com/gsmlg-dev/caddy-plugins/dns/route53`.

## Authenticating

This module uses [libdns/route53](https://github.com/libdns/route53) which uses the [AWS SDK for Go v2](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/welcome.html) and supports all its authentication methods:
- Static credentials (directly in Caddy config)
- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`)
- EC2 instance roles
- Shared configuration files (`~/.aws/config`, `~/.aws/credentials`)

The following AWS IAM policy is a minimal working example to give `libdns` permissions to manage DNS records of hosted zone `ZABCD1EFGHIL` (replace with your own):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "",
      "Effect": "Allow",
      "Action": [
        "route53:ListResourceRecordSets",
        "route53:GetChange",
        "route53:ChangeResourceRecordSets"
      ],
      "Resource": [
        "arn:aws:route53:::hostedzone/ZABCD1EFGHIL",
        "arn:aws:route53:::change/*"
      ]
    },
    {
      "Sid": "",
      "Effect": "Allow",
      "Action": ["route53:ListHostedZonesByName", "route53:ListHostedZones"],
      "Resource": "*"
    }
  ]
}
```

## Configuration

To use this module for the ACME DNS challenge, configure the ACME issuer in your Caddyfile like so:

```caddy
tls {
  dns route53 {
    access_key_id "AKI..."        # required unless using EC2 Roles
                                  #   or $AWS_ACCESS_KEY_ID is defined

    secret_access_key "wJa..."    # required unless using EC2 Roles
                                  #   or $AWS_SECRET_ACCESS_KEY is defined

    region "us-east-1"            # optional in 1.6
                                  #   defaults to $AWS_REGION
                                  #   or us-east-1 (Route53 default)

    wait_for_route53_sync true    # optional, defaults to true in caddy-dns/route53 1.6+
                                  #   waits for internal AWS Route53 synchronization,
                                  #   consider switching off if using lots of zones

    skip_route53_sync_on_delete true
                                  # optional, defaults to true
                                  #   if true, skips waiting for Route53 sync on delete
                                  #   operations for better performance

    route53_max_wait 2m           # optional, defaults to 1m in libdns/route53 1.6+
                                  #   accepts Go duration format (e.g., "2m", "120s")
                                  #   or plain integers (seconds) for backward compatibility

    max_retries 5                 # optional, defaults to 5 in libdns/route53 1.6+
    profile "real-profile"        # optional, rarely needed, defaults to $AWS_PROFILE
    session_token "TOKEN..."      # optional, rarely needed, defaults to $AWS_SESSION_TOKEN

    hosted_zone_id ZABCD1EFGHIL   # optional
                                  # hosted_zone_id would be discovered from AWS otherwise
  }
}
```

> [!NOTE]
> As of 2025, the `region` option rarely needs to be changed because most AWS Route53 regions use [the same endpoints](https://docs.aws.amazon.com/general/latest/gr/r53.html) as `us-east-1`. It is only required for AWS GovCloud and the China Beijing and Ningxia regions.

### JSON configuration example (see above for comments):

```json
{
  "module": "acme",
  "challenges": {
    "dns": {
      "provider": {
        "name": "route53",
        "region": "us-east-1",
        "access_key_id": "AKI...",
        "secret_access_key": "wJa...",
        "max_retries": 10,
        "profile": "real-profile",
        "session_token": "TOKEN...",
        "route53_max_wait": "2m",
        "wait_for_route53_sync": false,
        "skip_route53_sync_on_delete": false,
        "hosted_zone_id": "ZABCD1EFGHIL"
      }
    }
  }
}
```

> [!NOTE]
> **Backward Compatibility**: Old field names are still supported in Caddyfile for backward compatibility:
> - `wait_for_propagation` → use `wait_for_route53_sync`
> - `max_wait_dur` → use `route53_max_wait`
> - `aws_profile` → use `profile`
> - `token` → use `session_token`

When using AWS EC2 instance roles, a minimal Caddy configuration may look like this:

```caddy
*.caddyexample.example.com {
  tls {
      dns route53 {
      }
  }
}
```

When using AWS access keys, the configuration becomes:

```caddy
*.caddyexample.example.com {
  tls {
      dns route53 {
        access_key_id "AKI..."
        secret_access_key "wJa..."
      }
  }
}
```

## More information

This module is extremely compact and primarily does configuration - the actual Route53 calls are made by [libdns/route53](https://github.com/libdns/route53). Refer to that project for more information.


## Contributing

Run checks from the **`caddy-plugins` repository root**:

1. Check formatting and static analysis as required by the root CI. To run a
   locally installed `golangci-lint` against this package:
   ```bash
   golangci-lint run ./dns/route53/...
   ```

2. Run the provider's parser tests:
   ```bash
   go test ./dns/route53/...
   ```

3. The optional [Docker integration example](docker-test/README.md) builds this
   package with Caddy and requests real certificates from Let's Encrypt staging
   using Route53. It requires your AWS credentials and a hosted zone you control;
   it is separate from the offline parser tests.

## Repository access

This monorepo is currently private. Remote xcaddy builds require GitHub Git credentials
and `GOPRIVATE=github.com/gsmlg-dev/caddy-plugins`. See the [root README](../../README.md).
