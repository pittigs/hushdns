---
name: dns-blocker-teams
description: Expert teams and architectural blueprints for developing, packaging, and operating a high-performance Rust-based DNS blocker (Pi-hole alternative) with embedded UI, SQLite WAL, DoH/DoQ, IP+MAC bypasses, Local DNS, and multi-arch builds.
---

# DNS Blocker Project: Team Roles & Architecture Skill

This skill defines the 4 specialized development teams, responsibilities, architectural conventions, and workflows for building, shipping, and operating our high-performance Rust DNS Blocker (Pi-hole / AdGuard Home alternative).

---

## 🏗 Overall Architecture

```mermaid
flowchart TD
    Client[LAN Clients: PC, Phone, IoT] -->|DNS UDP/TCP :53 / :5335| CoreDNS[Team Backend: Core DNS & Filter Engine]

    subgraph Rust Unified Binary - dns-blocker
        CoreDNS -->|0. Local DNS A/AAAA| LocalDNS[LocalDnsStore]
        CoreDNS -->|1. IP + MAC Lookup| ARP[ArpTable 15s Refresh]
        CoreDNS -->|2. Bypass Check| Bypass[BypassManager IP+MAC]
        CoreDNS -->|3. Check Blocklist/Allowlist| Filter[FilterEngine]
        CoreDNS -->|4. Cache Check| Cache[Moka In-Memory TTL Cache]
        CoreDNS -->|5. Forward Misses| Upstream[UpstreamResolver: DNS.SB DoH / DoQ / UDP]
        CoreDNS -->|6. Broadcast Event| LogChannel[Async Channel / Buffer]

        LogChannel -->|WAL Batch Insert| Storage[Team Storage & API: SQLite DB]
        WebAPI[Axum Web API & WS] -->|Auth, Stats, Logs, Config| Storage
        WebAPI -->|Hot-Reload| Filter
        WebAPI -->|Hot-Reload| LocalDNS
        WebAPI -->|Hot-Reload| Bypass
        WebAPI -->|Hot-Reload| Upstream
        Maint[12h Sync & 24h Prune Task] --> Storage
    end

    subgraph Embedded Web UI via rust-embed
        Portal[User Portal /] -->|REST| WebAPI
        Admin[Admin Panel /admin] -->|REST + /api/ws| WebAPI
    end

    Browser[LAN Users & Admin] -->|HTTP :8080| Portal
```

---

## 👥 The 4 Specialized Teams

### 1. ⚙️ Team Backend (Core DNS & Filter Engine)
* **Crate:** `crates/core` (`dns-blocker-core`) + `crates/app` (`dns-blocker-app` / binary `dns-blocker`)
* **Focus:** Extreme low-latency packet processing, async concurrency, zero blocking on the DNS hot path, and encrypted upstream forwarding.
* **Tech Stack:**
  - `tokio` (Async runtime)
  - `hickory-proto` (RFC-compliant DNS packet encoding/decoding)
  - `moka` (Lock-free TTL cache, capacity `10_000`)
  - `reqwest` with `rustls-tls` + `quinn` (`rustls-ring`) for DoH (`https://`) and DoQ (`quic://` / `doq://`)
* **Key Deliverables:**
  - Dual UDP & TCP DNS listener (`--dns-port` / `DNS_PORT`, default `5335` for dev, `53` for Docker/systemd).
  - Priority upstream failover defaulting to **DNS.SB DoH** (`https://doh.dns.sb/dns-query` with bootstrap IPs `185.222.222.222` & `45.11.45.11`) + `udp://185.222.222.222:53`, plus RFC 9250 **DoQ** (`quic://`) and live runtime upstream reloading (`ArcSwap`).
  - `FilterEngine` supporting Hosts format (`0.0.0.0 domain`), plain domain lists, and Adblock syntax (`||domain^`), with allowlist-over-blocklist precedence and suffix/subdomain matching.
  - `LocalDnsStore` for instant `A` and `AAAA` LAN hostname overrides evaluated prior to blocklists/cache.
  - `ArpTable` (background 15s refresh reading `/proc/net/arp` on Linux, `arp -an` on macOS, `arp -a` on Windows) & `BypassManager` for per-client IP and/or normalized MAC blocklist bypasses.
  - Background maintenance scheduler (12h blocklist sync + 24h pruning of query logs >30 days and expired sessions).

---

### 2. 🗄️ Team Storage & API (Services, Metrics, Auth & Control Plane)
* **Crate:** `crates/api` (`dns-blocker-api`)
* **Focus:** High-throughput SQLite WAL persistence, PBKDF2 admin authentication, client bypass workflow, and real-time REST/WebSocket control plane.
* **Tech Stack:**
  - `axum` (REST & WebSocket server)
  - `rusqlite` (`bundled` SQLite in WAL mode, async batch logger via `spawn_logger`)
  - `ring` + `base64` (PBKDF2-HMAC-SHA256 password hashing with 100,000 iterations, `HttpOnly` session cookies `dns_blocker_session` + Bearer token support)
  - `rust-embed` (`#[folder = "../../frontend/dist"]`) + `mime_guess`
* **Key Deliverables:**
  - **Default Blocklist Seed:** Seeds `HaGeZi Multi PRO++ (Standard)` (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt`) enabled by default while migrating away legacy seed lists.
  - **Auth Endpoints:** `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/login`, `POST /api/auth/logout` (plus optional `DNS_ADMIN_PASSWORD` CLI/ENV override).
  - **Public User Portal API:** `GET /api/public/me` (client IP, ARP MAC, global pause status, active bypass, recent requests), `POST /api/public/bypass-requests`.
  - **Protected Admin API:**
    - `GET /api/stats`, `POST /api/pause`, `GET /api/queries`, `GET /api/ws` (live query stream).
    - `GET/POST /api/rules`, `DELETE /api/rules/:domain`.
    - `GET/POST /api/lists`, `POST /api/lists/refresh`, `POST /api/lists/:id/toggle`, `DELETE /api/lists/:id`.
    - `GET /api/admin/clients`, `GET /api/admin/bypass-requests`, `POST /api/admin/bypass-requests/:id/{approve,reject}`, `GET/POST /api/admin/bypasses`, `DELETE /api/admin/bypasses/:id`.
    - `GET/POST /api/admin/local-dns`, `DELETE /api/admin/local-dns/:id`.
    - `GET/POST /api/admin/upstreams`, `POST /api/admin/upstreams/test` (live upstream resolver tester with latency & answer inspection).

---

### 3. 🎨 Team Frontend (Embedded SPA: User Portal & Admin Dashboard)
* **Directory:** `frontend/`
* **Focus:** Fast, responsive, dark-mode-first single-bundle SPA embedded directly into the Rust binary.
* **Tech Stack:**
  - React 18 + TypeScript + Vite
  - TailwindCSS + Lucide Icons
* **Key Deliverables:**
  - **User Portal (`/` — `UserPortal.tsx`):** Self-service page showing client IP, detected MAC address, active bypass countdown timer, global protection status, and form to request temporary IP+MAC blocklist bypasses.
  - **Admin Auth (`AdminAuthView.tsx`) & Admin Panel (`/admin` — `AdminPanel.tsx`):**
    - **Dashboard:** KPI cards, interactive SVG donut chart (`QueryPieChart.tsx` breaking down *Blockiert*, *Cache-Hit*, *Upstream*, *Lokal-DNS*, *Bypass*, *Fehler*), 24h UTC stacked bar chart, Top Blocked/Allowed/Clients cards, and active upstreams list.
    - **Freigaben:** Pending user bypass requests (approve with custom duration or reject), direct IP+MAC temporary/permanent bypass creation, active bypasses, and known LAN clients table.
    - **Live Query-Log:** Real-time WebSocket stream with search, status filter, and 1-click Allow/Block buttons.
    - **Regeln & Blocklisten:** Custom allow/block overrides and blocklist feed management (HaGeZi Multi PRO++ enabled by default).
    - **Einstellungen (`SettingsTab.tsx`):** Upstream priority editor with presets, persistent save, **Live-Tester** per upstream, and Local DNS (`A`/`AAAA`) record CRUD.

---

### 4. 🚀 Team DevOps & Cross-Platform (Multi-Arch Docker, CI/CD, Systemd & Docs)
* **Owned Files:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.github/workflows/release.yml`, `deploy/dns-blocker.service`, `README.md`, `CROSS_PLATFORM.md`
* **Focus:** Reproducible multi-architecture builds, zero-dependency container images, automated release pipelines, hardened Linux service deployment, and accurate operational documentation.
* **Key Deliverables:**
  - **Multi-Stage, Multi-Arch `Dockerfile`:**
    - Stage 1 (`frontend-builder`, `--platform=$BUILDPLATFORM node:20-alpine`): builds `frontend/dist`.
    - Stage 2 (`backend-builder`, `alpine:3.24` with `rust`, `cargo`, `build-base`, `musl-dev`): builds native `--release --locked --bin dns-blocker` per target platform (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) with `frontend/dist` embedded via `rust-embed`.
    - Stage 3 (`runtime`, `alpine:3.20` with `ca-certificates`, `tzdata`, `libgcc`): exposes `53/udp`, `53/tcp`, `8080/tcp`, persists SQLite in `/data/dns_blocker.db` (`VOLUME ["/data"]`).
  - **`docker-compose.yml`:** Pre-configured service with `./data:/data`, matching CLI/ENV vars (`DNS_PORT`, `WEB_PORT`, `DNS_DB_PATH`, `DNS_UPSTREAMS`, optional `DNS_ADMIN_PASSWORD`), and guidance for `network_mode: host` (Linux/Raspberry Pi for real client IP + MAC ARP visibility) vs. `ports:` (macOS/Windows Docker Desktop).
  - **GitHub Actions Release Matrix (`.github/workflows/release.yml`):**
    - Triggered on `v*` tags and `workflow_dispatch`.
    - Shared `build-frontend` job -> 6-target `build-binaries` matrix (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`) with `taiki-e/setup-cross-toolchain-action` for Linux musl targets + SHA256 checksums -> Multi-arch GHCR Docker push -> GitHub Release publication.
  - **Hardened `systemd` Unit (`deploy/dns-blocker.service`):** Runs as non-root `dnsblocker` user with `CAP_NET_BIND_SERVICE`, `StateDirectory=dns-blocker`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/dns-blocker`, `NoNewPrivileges=true`, keeping `/proc/net/arp` readable for MAC detection.
  - **Documentation (`README.md`):** Comprehensive German documentation covering architecture, features, quickstart (binary, Docker Compose, systemd), CLI/ENV reference, and cross-platform build matrix.

---

## 📋 Workspace Project Structure

```text
dns_blocker/
├── Cargo.toml                         # Cargo workspace definition
├── Cargo.lock                         # Locked dependency graph (v4)
├── Dockerfile                         # Multi-stage, multi-arch Alpine image
├── .dockerignore
├── docker-compose.yml                 # Local & Raspberry Pi container setup
├── README.md                          # Comprehensive German user & ops guide
├── CROSS_PLATFORM.md                  # Cross-compilation notes
├── .github/
│   └── workflows/
│       └── release.yml                # 6-target binary matrix + GHCR multi-arch Docker
├── deploy/
│   └── dns-blocker.service            # Hardened systemd unit (non-root + CAP_NET_BIND_SERVICE)
├── crates/
│   ├── core/                          # Team Backend: DNS engine, filters, cache, DoH/DoQ, ARP, bypass, local DNS
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── server.rs              # UDP/TCP loop & packet pipeline
│   │       ├── filter.rs              # Whitelist/Blacklist & list parser
│   │       ├── cache.rs               # Moka TTL cache
│   │       ├── upstream.rs            # DNS.SB DoH, DoQ (quinn), UDP forwarder
│   │       ├── local_dns.rs           # Local A/AAAA overrides
│   │       ├── arp.rs                 # Cross-platform ARP -> MAC cache
│   │       └── bypass.rs              # Temporary & permanent IP+MAC bypasses
│   ├── api/                           # Team Storage & API: Axum web/WS server & SQLite WAL
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── auth.rs                # PBKDF2-HMAC-SHA256 & session tokens
│   │       ├── db.rs                  # SQLite WAL, HaGeZi seed, batch logger, maintenance
│   │       └── routes.rs              # Public portal, protected admin REST/WS & rust-embed
│   └── app/                           # Main binary entrypoint (dns-blocker)
│       ├── Cargo.toml
│       └── src/main.rs                # Clap CLI/ENV parsing & 12h/24h maintenance tasks
├── frontend/                          # Team Frontend: Embedded React + Tailwind SPA
│   ├── package.json
│   ├── vite.config.ts
│   └── src/
│       ├── App.tsx
│       ├── api.ts
│       └── components/
│           ├── UserPortal.tsx         # Public / portal (IP+MAC status & bypass requests)
│           ├── AdminAuthView.tsx      # First-run setup & login
│           ├── AdminPanel.tsx         # Protected /admin dashboard & management tabs
│           ├── QueryPieChart.tsx      # Interactive SVG donut chart
│           └── SettingsTab.tsx        # Upstreams + Live-Tester & Local DNS CRUD
└── .gemini/
    └── skills/
        └── dns-blocker-teams/
            └── SKILL.md
```

---

## 🔄 Interaction Guidelines Between Teams
1. **Core Engine never blocks on Disk/DB/Subprocesses:** All query logging is sent over bounded broadcast channels to the SQLite batch logger; ARP lookups read from an in-memory `ArpTable` refreshed asynchronously every 15 seconds.
2. **Hot-Reload Everything at Runtime:** Filter rules, HaGeZi/custom blocklists, Local DNS records, IP/MAC bypasses, and upstream resolvers update live in memory without dropping DNS listeners.
3. **Single-Binary & Multi-Arch Discipline:** Any new frontend asset must compile into `frontend/dist` so `rust-embed` packs it into `dns-blocker`; all new CLI flags/ENV vars in `crates/app/src/main.rs` must stay synchronized with `Dockerfile`, `docker-compose.yml`, `deploy/dns-blocker.service`, and `README.md`.
