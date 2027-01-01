# Cross-Platform Builds

hushdns compiles into a single binary (`hushdns`) with the web UI embedded.
The release targets are listed in the [README](README.md#cross-platform-build-matrix); this file explains how to build them.

## Before any build: build the frontend

The backend embeds `frontend/dist` at compile time (`rust-embed`, see `crates/api/src/routes.rs`), so the frontend must be built first:

```bash
cd frontend && npm ci && npm run build && cd ..
```

## Supported Target Platforms

| OS / Platform | Architecture | Rust Target Triple | Common Devices |
| :--- | :--- | :--- | :--- |
| **Linux (musl static)** | `x86_64` | `x86_64-unknown-linux-musl` | Servers, VPS, Proxmox, NAS |
| **Linux (musl static)** | `aarch64` | `aarch64-unknown-linux-musl` | Raspberry Pi 3/4/5, ARM cloud VMs |
| **Linux (musl static)** | `armv7` | `armv7-unknown-linux-musleabihf` | Raspberry Pi 2 / Zero 2 W, ARM routers |
| **macOS** | `aarch64` | `aarch64-apple-darwin` | Apple Silicon |
| **macOS** | `x86_64` | `x86_64-apple-darwin` | Intel Macs |
| **Windows** | `x86_64` | `x86_64-pc-windows-msvc` | Windows 10/11, Windows Server |

## 1. Multi-arch Docker image (recommended for servers)

The [`Dockerfile`](Dockerfile) builds the frontend, then the backend, natively for whatever platform Buildx targets. Multi-platform builds need Buildx (and QEMU for non-native platforms):

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64,linux/arm/v7 \
  -t hushdns:local .
```

For a single platform, add `--load` and omit the other platforms. For a published image, see the README (GHCR).

## 2. Cross-compiling with the `cross` CLI

For local builds without installing toolchains. `cross` runs each build inside a container with the right toolchain, so it needs Docker or Podman:

```bash
cargo install cross --git https://github.com/cross-rs/cross

# Raspberry Pi 3/4/5 (64-bit)
cross build --release --bin hushdns --target aarch64-unknown-linux-musl

# Linux x86_64 server
cross build --release --bin hushdns --target x86_64-unknown-linux-musl
```

Binaries end up in `target/<target-triple>/release/hushdns`.

## 3. Native builds

On the host itself (macOS, Windows, or Linux with the matching toolchain), no `--target` is needed:

```bash
cargo build --release --locked --bin hushdns
```
