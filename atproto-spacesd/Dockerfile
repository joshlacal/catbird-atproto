# syntax=docker/dockerfile:1.19

# ---------- builder ----------
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder

WORKDIR /build/catbird-atproto

COPY --from=petrel --exclude=target / /build/Petrel/rust

COPY Cargo.toml Cargo.lock ./
COPY src src
COPY atproto-spaces atproto-spaces
COPY atproto-spacesd atproto-spacesd

RUN CARGO_NET_GIT_FETCH_WITH_CLI=true \
    CARGO_NET_RETRY=10 \
    cargo build --locked --release -p atproto-spacesd --bin atproto-spacesd

# ---------- runtime ----------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/catbird-atproto/target/release/atproto-spacesd /usr/local/bin/atproto-spacesd

RUN groupadd --system spacesd \
    && useradd --system --gid spacesd --home-dir /app --shell /usr/sbin/nologin spacesd \
    && mkdir -p /app /var/lib/atproto-spacesd \
    && chown -R spacesd:spacesd /app /var/lib/atproto-spacesd

WORKDIR /app
EXPOSE 4100

ENV SPACESD_BIND=0.0.0.0:4100
USER spacesd
CMD ["atproto-spacesd"]
