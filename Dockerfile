FROM rust:1.83-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl dnsutils ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/bahatech-x402-apify /usr/local/bin/bahatech-x402-apify
COPY .actor ./.actor
EXPOSE 8080
ENTRYPOINT ["bahatech-x402-apify"]
