# syntax=docker/dockerfile:1.7
FROM rust:1.101.0-slim-bookworm@sha256:caa025454039d15b7ee1b7b546feda744fd691614fb9a9299c92b33459e0d7de AS build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock openapi.json ./
COPY src/ src/
RUN cargo build --locked --release

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl sqlite3 && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bridge && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin bridge \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/agent-bridge \
    && install -m 0600 -o 10001 -g 10001 /dev/null /var/lib/agent-bridge/.keep
COPY --from=build --chown=root:root /build/target/release/agent-bridge /usr/local/bin/agent-bridge
USER 10001:10001
WORKDIR /var/lib/agent-bridge
ENV PORT=8765 BRIDGE_DB=/var/lib/agent-bridge/bridge.sqlite3
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 CMD curl --fail --silent --max-time 2 "http://127.0.0.1:${PORT}/healthz" > /dev/null || exit 1
STOPSIGNAL SIGTERM
CMD ["/bin/sh", "-c", "umask 077; exec /usr/local/bin/agent-bridge"]
