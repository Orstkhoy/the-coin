FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
COPY .cargo/config.toml .cargo/config.toml
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY mobile/core ./mobile/core
COPY src ./src
COPY web ./web
RUN cargo build --release --locked --bin the-coin

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libstdc++6 && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin coin \
    && mkdir -p /data \
    && chown -R coin:coin /data
WORKDIR /app
COPY --from=builder /app/target/release/the-coin /usr/local/bin/the-coin
USER coin
EXPOSE 8080 8333
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1
ENTRYPOINT ["the-coin", "--data-dir", "/data"]
CMD ["--network", "mainnet", "serve"]
