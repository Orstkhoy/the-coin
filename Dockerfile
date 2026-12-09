FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -m coin && mkdir -p /data && chown coin:coin /data
USER coin
WORKDIR /home/coin
COPY --from=builder /app/target/release/the-coin /usr/local/bin/the-coin
VOLUME ["/data"]
EXPOSE 8080 8333
ENTRYPOINT ["the-coin", "--data-dir", "/data"]
CMD ["--network", "mainnet", "serve"]
