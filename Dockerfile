# syntax=docker/dockerfile:1

# ------------------------------------------------------------------------------
# Base image pinning (roadmap 3k)
# Builder and runtime deliberately use the SAME Alpine release:
#   * The binary is linked against the builder's musl and libgcc (unwinding);
#     running it on an older runtime release (previously 3.20, EOL since
#     2026-04) risks ABI/symbol mismatches and ships unpatched packages.
#   * One release = one set of security updates to track.
# Pinned by patch tag AND multi-arch index digest so builds are reproducible
# and cannot silently change underneath us. Bump both together (Dependabot's
# "docker" ecosystem, see .github/dependabot.yml, proposes the updates).
# Alpine 3.24 ships rust/cargo 1.96 for amd64, arm64 and armv7.
# ------------------------------------------------------------------------------
ARG ALPINE_IMAGE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# ==============================================================================
# Stage 1: Frontend Builder (runs natively on build host for maximum speed)
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:20-alpine AS frontend-builder
WORKDIR /app/frontend

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Rust Backend Builder (linux/amd64, linux/arm64, linux/arm/v7)
# Note: Official rust:alpine images omit linux/arm/v7; Alpine 3.24 ships Rust
# 1.96+ natively across amd64, arm64, and armv7 with musl-dev & gcc.
# ==============================================================================
FROM ${ALPINE_IMAGE} AS backend-builder
RUN apk add --no-cache rust cargo build-base musl-dev

WORKDIR /app

# Copy workspace manifests & crates
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Place compiled SPA assets at ./frontend/dist so rust-embed in
# crates/api/src/routes.rs (#[folder = "../../frontend/dist"]) resolves cleanly.
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

# Build natively for the active Buildx target platform (no hardcoded --target)
RUN cargo build --release --locked --bin dns-blocker && \
    strip /app/target/release/dns-blocker

# ==============================================================================
# Stage 3: Minimal Alpine Runtime Image
# ==============================================================================
FROM ${ALPINE_IMAGE} AS runtime
RUN apk add --no-cache ca-certificates tzdata libgcc && \
    mkdir -p /data

COPY --from=backend-builder /app/target/release/dns-blocker /usr/local/bin/dns-blocker

WORKDIR /data
VOLUME ["/data"]

# DNS (UDP & TCP) and Embedded Web Dashboard / API
EXPOSE 53/udp 53/tcp 8080/tcp

ENTRYPOINT ["/usr/local/bin/dns-blocker"]
CMD ["--dns-port", "53", "--web-port", "8080", "--db-path", "/data/dns_blocker.db"]
