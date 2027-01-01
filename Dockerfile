# syntax=docker/dockerfile:1.7
# Matching musl/OpenSSL versions avoid copying a glibc-linked binary into Alpine.
FROM rust:1.101.0-alpine3.25@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997 AS build
WORKDIR /build
RUN apk upgrade --no-cache && apk add --no-cache build-base pkgconf openssl-dev cmake perl
# Database and webhook native TLS use the distro OpenSSL and musl.
# The optional SES SDK uses its Rustls/AWS-LC transport; build tools stay here.
ENV RUSTFLAGS="-C target-feature=-crt-static"
COPY Cargo.toml Cargo.lock openapi.json ./
COPY src/ src/
RUN cargo build --locked --release --features ses-email

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates curl libssl3 libcrypto3 libgcc \
    && addgroup -S -g 10001 bridge \
    && adduser -S -D -H -u 10001 -G bridge -s /sbin/nologin bridge \
    && install -d -m 0755 /opt/agent-bridge
COPY --from=build --chown=0:0 /build/target/release/agent-bridge /usr/local/bin/agent-bridge
# Fail the image build if an expected dynamic dependency is unavailable.
RUN ldd /usr/local/bin/agent-bridge
USER 10001:10001
WORKDIR /opt/agent-bridge
ENV PORT=8765
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 CMD curl --fail --silent --max-time 2 "http://127.0.0.1:${PORT}/healthz" > /dev/null || exit 1
STOPSIGNAL SIGTERM
CMD ["/bin/sh", "-c", "umask 077; exec /usr/local/bin/agent-bridge"]
