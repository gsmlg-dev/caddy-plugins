FROM caddy:2.11.9-builder-alpine

# Build from the caddy-plugins repository root:
# docker build -f dns/route53/docker-test/Dockerfile .

# Install additional dependencies
RUN apk add --no-cache \
    bash \
    curl \
    gettext \
    ca-certificates \
    tini

# Install Let's Encrypt staging root certificate for testing
RUN curl -sL https://letsencrypt.org/certs/staging/letsencrypt-stg-root-x1.pem -o /usr/local/share/ca-certificates/letsencrypt-stg-root-x1.crt \
    && curl -sL https://letsencrypt.org/certs/staging/letsencrypt-stg-root-x2.pem -o /usr/local/share/ca-certificates/letsencrypt-stg-root-x2.crt \
    && update-ca-certificates

# Keep the root Go module layout; dns/route53 is a package, not a module.
WORKDIR /build
COPY go.mod go.sum /build/caddy-plugins/
COPY dns/route53/route53.go dns/route53/route53_test.go dns/route53/LICENSE /build/caddy-plugins/dns/route53/

RUN xcaddy build v2.11.9 \
    --with github.com/gsmlg-dev/caddy-plugins/dns/route53 \
    --replace github.com/gsmlg-dev/caddy-plugins=/build/caddy-plugins \
    && mv caddy /usr/bin/caddy \
    && caddy version

# Clean up build artifacts (keep module source for reference)
RUN rm -rf /tmp/buildenv_* /root/.cache/go-build

# Create working directory for runtime
WORKDIR /test

# Copy test scripts using paths relative to the repository root.
COPY dns/route53/docker-test/inside-docker.sh /test/
COPY dns/route53/docker-test/Caddyfile.template /test/
RUN chmod +x /test/inside-docker.sh

# Use tini as entrypoint to properly handle signals (Ctrl+C)
ENTRYPOINT ["/sbin/tini", "--"]

CMD ["/test/inside-docker.sh"]
