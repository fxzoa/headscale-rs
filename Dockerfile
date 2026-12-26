FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /var/lib/headscale-rs
COPY --from=builder /app/target/release/headscale-rs /usr/local/bin/headscale-rs
EXPOSE 8080
ENTRYPOINT ["headscale-rs"]
CMD ["--config", "/etc/headscale-rs/config.yaml", "serve"]
