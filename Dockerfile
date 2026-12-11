FROM rust:slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
COPY .cargo/config.toml .cargo/config.toml
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY mobile/core ./mobile/core
COPY src ./src
RUN cargo build --release --bins

FROM debian:bookworm-slim
RUN mkdir -p /data
WORKDIR /app
COPY --from=builder /app/target/release/the-coin /usr/local/bin/the-coin
EXPOSE 8080 8333
ENTRYPOINT ["the-coin", "--data-dir", "/data"]
CMD ["--network", "mainnet", "serve"]
