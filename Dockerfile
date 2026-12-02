# Build: docker build -t aegisforge .
# Run:   docker run --rm -v "$PWD:/work" aegisforge --help
#
# The image ships the AegisForge binary and its manifests. Offensive tools
# (nmap, httpx, nuclei, ...) are intentionally not baked in: install the ones
# your engagement needs, or extend this image with your reviewed toolchain.

FROM rust:1.100-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY manifests ./manifests
RUN cargo build --release --locked -p aegis-cli

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/aegis /usr/local/bin/aegis
COPY --from=builder /src/manifests /opt/aegisforge/manifests
WORKDIR /work
ENTRYPOINT ["aegis"]
