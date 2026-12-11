---
name: dns-blocker-teams
description: Expert teams and architectural blueprints for developing, packaging, and operating a high-performance Rust-based DNS blocker (Pi-hole alternative) with embedded UI, SQLite WAL, DoH/DoQ, IP+MAC bypasses, Local DNS, and multi-arch builds.
---

# DNS Blocker Project: Team Roles & Architecture Skill

This skill defines the 4 specialized development teams, responsibilities, architectural conventions, and workflows for building, shipping, and operating our high-performance Rust DNS Blocker (Pi-hole / AdGuard Home alternative).

---

## 🏗 Architecture & Project Structure

The architecture diagram, request pipeline and workspace layout live in **one place only**: [`README.md`](../../../README.md) (sections *Architektur* and *Workspace-Struktur*). Read them there instead of duplicating them here, so this skill cannot drift from the code.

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
* **Owned Files:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.github/` (`workflows/ci.yml`, `workflows/release.yml`, `dependabot.yml`), `deploy/dns-blocker.service`, `README.md`, `CROSS_PLATFORM.md`
* **Focus:** Reproducible multi-architecture builds, minimal non-root container images, automated release pipelines, dependency auditing, hardened Linux service deployment, and accurate operational documentation.
* **Key Deliverables** (details are documented in the files themselves; keep this list short):
  - **Multi-stage, multi-arch `Dockerfile`:** frontend build on `$BUILDPLATFORM`, Rust build and runtime on the **same pinned Alpine release** (tag + digest), runtime as unprivileged UID/GID `10053` with `cap_net_bind_service` file capability for port 53, `HEALTHCHECK` on `GET /api/health`.
  - **`docker-compose.yml`:** `cap_drop: ALL` + `NET_BIND_SERVICE`, `network_mode: host` (Linux/Pi, real client IP + MAC) vs. `ports:` (Docker Desktop).
  - **CI (`ci.yml`):** frontend build + production `npm audit`, Rust fmt/clippy/test, blocking `cargo audit`.
  - **Release (`release.yml`):** 6-target binary matrix with per-archive `.sha256` + `SHA256SUMS.txt`, multi-arch GHCR image, pre-release handling for `v*-rc*` tags.
  - **Hardened `systemd` unit:** non-root `dnsblocker`, only `CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, syscall filter; `/proc/net/arp` must stay readable for MAC detection.
  - **Documentation (`README.md`, German):** architecture, quickstart, operations (setup token, password reset, reverse proxy, health check), CLI/ENV reference, build matrix.

---

## 🔄 Interaction Guidelines Between Teams
1. **Core Engine never blocks on Disk/DB/Subprocesses:** All query logging is sent over bounded broadcast channels to the SQLite batch logger; ARP lookups read from an in-memory `ArpTable` refreshed asynchronously every 15 seconds.
2. **Hot-Reload Everything at Runtime:** Filter rules, HaGeZi/custom blocklists, Local DNS records, IP/MAC bypasses, and upstream resolvers update live in memory without dropping DNS listeners.
3. **Single-Binary & Multi-Arch Discipline:** Any new frontend asset must compile into `frontend/dist` so `rust-embed` packs it into `dns-blocker`; all new CLI flags/ENV vars in `crates/app/src/main.rs` must stay synchronized with `Dockerfile`, `docker-compose.yml`, `deploy/dns-blocker.service`, and `README.md`.
