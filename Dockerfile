# Multi-stage build so the runtime image carries only the compiled binary.
# Pinned to a modern Rust because this crate is edition 2024 (needs >= 1.85);
# the `1-bookworm` tag always tracks the latest stable 1.x.
FROM rust:1-bookworm AS builder
WORKDIR /app
# The whole source is needed: sqlx::migrate!() embeds ./migrations at compile
# time, and the queries are runtime-checked (no DATABASE_URL needed to build).
COPY . .
RUN cargo build --release --bin HieBackend

FROM debian:bookworm-slim AS runtime
# TLS roots for the outbound HTTPS calls (Neon, Linq, Stellar RPC).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/HieBackend /usr/local/bin/HieBackend
ENV RUST_LOG=info
# Railway (and most PaaS) inject PORT; main.rs binds 0.0.0.0:$PORT.
CMD ["HieBackend"]
