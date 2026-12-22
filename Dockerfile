# Multi-stage clean-room verification & portable static runtime for Faraday
FROM rust:1-bookworm AS builder

RUN apt-get update \
 && apt-get install -y --no-install-recommends bubblewrap python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock faraday.yaml LICENSE README.md THREAT_MODEL.md ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release -j 4 \
 && cargo test --workspace -j 4 \
 && ./target/release/faraday tui --render-once --tab overview --width 120 --height 32 --no-color > /tmp/tui-smoke.txt \
 && grep -q "FARADAY" /tmp/tui-smoke.txt \
 && ./target/release/faraday mdm export --out /tmp/mdm-check

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends bubblewrap ca-certificates git python3 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/faraday /usr/local/bin/faraday
RUN faraday --version

ENTRYPOINT ["faraday"]
