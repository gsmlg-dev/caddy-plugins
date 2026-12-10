# Route53 Docker integration example

This opt-in example builds Caddy v2.11.9 with the local
`github.com/gsmlg-dev/caddy-plugins/dns/route53` package, requests certificates
from Let's Encrypt staging, and exercises the resulting HTTPS endpoints.
It requires Docker, AWS credentials with Route53 access, and a hosted zone you
control. Running it creates and deletes ACME DNS challenge records in that zone.

The source is part of the **root `caddy-plugins` Go module**. This directory and
`dns/route53/` do not contain independent `go.mod` files.

## Run from the repository root

1. Create a local environment file:

   ```bash
   cp dns/route53/docker-test/.env.example dns/route53/docker-test/.env
   ```

2. Edit `dns/route53/docker-test/.env` with your AWS access key, secret key and
   `TEST_ZONE`. The environment file is ignored by Git and excluded from the
   Docker build context.

3. Start the example:

   ```bash
   ./dns/route53/docker-test/run.sh
   ```

The script resolves the repository root from its own location, so it also works
when invoked from a different working directory. It builds the image using the
root as context, then runs the container with the credentials supplied at runtime.
No host ports are exposed. Debug logs are written to
`dns/route53/docker-test/debug/`.

The Docker build command, when run manually from the repository root, is:

```bash
docker build -t caddy-route53-test -f dns/route53/docker-test/Dockerfile .
```

`Dockerfile.dockerignore` limits that context to the root dependency files and
the Route53 source and example. The image includes no `.env` file or debug logs.

## How the plugin is built

The Dockerfile copies the root `go.mod` and `go.sum` together with the Route53
package into `/build/caddy-plugins`. It then builds this command (shown on one
line for easy copying):

```bash
xcaddy build v2.11.9 --with github.com/gsmlg-dev/caddy-plugins/dns/route53 --replace github.com/gsmlg-dev/caddy-plugins=/build/caddy-plugins
```

`--with` names the plugin package; `--replace` names the root Go module. Pointing
a replacement at `/build/caddy-plugins/dns/route53` would be incorrect because
that directory has no `go.mod`.

Do not also include `github.com/caddy-dns/route53` in this build. The two packages
register the same Caddy module ID, `dns.providers.route53`.

## Runtime checks

The container starts Caddy with the Route53 DNS challenge provider and requests
certificates for `caddydns-wildtest.<TEST_ZONE>` and
`*.caddydns-wildtest.<TEST_ZONE>`. It waits up to three minutes, reports certificate
and HTTPS results, and then keeps Caddy running until you stop it. This is an
interactive integration example, not an unattended CI pass/fail gate.

Let's Encrypt staging root certificates are installed in the image, so `curl`
inside the container validates those certificates without `-k`. To inspect the
endpoints, use another terminal:

```bash
docker exec -it caddy-dns-route53-test sh
```

Then run inside that shell, replacing `example.com` with your test zone:

```bash
curl --resolve caddydns-wildtest.example.com:443:127.0.0.1 https://caddydns-wildtest.example.com
curl --resolve www.caddydns-wildtest.example.com:443:127.0.0.1 https://www.caddydns-wildtest.example.com
```

## Troubleshooting and cleanup

- For build failures, verify that you used the repository root as the Docker
  context and that its `go.mod` and `go.sum` are present.
- For certificate issuance failures, check the hosted zone, AWS permissions and
  logs in `dns/route53/docker-test/debug/`. See the
  [provider README](../README.md) for configuration and IAM information.
- For HTTPS failures after issuance, check the generated domains and Caddy logs.
- Stop the container with `Ctrl+C`; `--rm` removes it. Caddy normally cleans up
  ACME challenge records after issuance; if the process is interrupted, inspect
  the test records in your zone before rerunning.

The migration retains the original integration workflow. A successful offline
unit test or plugin build does not establish that this live AWS/ACME example
has been run successfully.
