FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -m coin
USER coin
WORKDIR /home/coin
COPY --from=builder /app/target/release/the-coin /usr/local/bin/the-coin
VOLUME ["/data"]
EXPOSE 8333 8332 8080
ENTRYPOINT ["the-coin", "--data-dir", "/data"]
CMD ["--network", "mainnet", "node", "--listen", "0.0.0.0:8333"]
