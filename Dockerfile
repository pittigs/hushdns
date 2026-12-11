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
# Stage 3: Minimal Alpine Runtime Image (non-root, roadmap 3i)
# ==============================================================================
FROM ${ALPINE_IMAGE} AS runtime

# Fixed, unprivileged UID/GID. A high, fixed ID keeps bind-mounted host
# directories predictable (`chown -R 10053:10053 ./data`) and avoids clashing
# with regular host users (1000+) if the volume is shared.
ARG APP_UID=10053
ARG APP_GID=10053

COPY --from=backend-builder /app/target/release/dns-blocker /usr/local/bin/dns-blocker

# Port 53 as non-root -- two cases:
#
# 1. Default bridge network (`ports:` mapping): Docker >= 20.10 sets
#    net.ipv4.ip_unprivileged_port_start=0 inside the container's own network
#    namespace, so any user may bind 53. No capability needed.
# 2. `network_mode: host`: the container shares the host's namespace and the
#    host sysctl (normally 1024) applies. The binary therefore carries the file
#    capability cap_net_bind_service=+ep, which the kernel grants to the
#    unprivileged process on exec -- and ONLY that capability.
#
# Consequences for runtime options (see docker-compose.yml):
#   * NET_BIND_SERVICE must stay in the container's bounding set. It is in
#     Docker's default set; with `cap_drop: [ALL]` add it back via
#     `cap_add: [NET_BIND_SERVICE]`, otherwise exec fails with EPERM.
#   * Do NOT combine host networking with `no-new-privileges`: it makes the
#     kernel ignore file capabilities, so binding 53 would fail.
#
# setcap runs here (not in the builder) so the security.capability xattr is
# created on the final layer instead of relying on COPY --from preserving
# xattrs. libcap-setcap is removed again in the same layer.
RUN apk add --no-cache ca-certificates tzdata libgcc && \
    apk add --no-cache --virtual .setcap libcap-setcap && \
    setcap cap_net_bind_service=+ep /usr/local/bin/dns-blocker && \
    apk del --no-cache .setcap && \
    addgroup -S -g "${APP_GID}" dnsblocker && \
    adduser -S -D -H -u "${APP_UID}" -G dnsblocker -h /data -s /sbin/nologin dnsblocker && \
    mkdir -p /data && \
    chown dnsblocker:dnsblocker /data && \
    chmod 0750 /data

USER dnsblocker:dnsblocker
WORKDIR /data
# A fresh named volume inherits /data's ownership from the image. Bind mounts
# and volumes created by the old root image keep their owner: chown them to
# 10053:10053 once (see docker-compose.yml).
VOLUME ["/data"]

# DNS (UDP & TCP) and Embedded Web Dashboard / API
EXPOSE 53/udp 53/tcp 8080/tcp

ENTRYPOINT ["/usr/local/bin/dns-blocker"]
CMD ["--dns-port", "53", "--web-port", "8080", "--db-path", "/data/dns_blocker.db"]
