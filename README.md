# DNS Blocker

Ein extrem schneller, ressourcensparender **Rust-basierter DNS-Blocker** (Alternative zu Pi-hole / AdGuard Home) mit eingebetteter React-Weboberfläche, SQLite-WAL-Persistenz, **DNS-over-HTTPS (DoH)**, **DNS-over-QUIC (DoQ)**, lokalen DNS-Einträgen und **IP+MAC-basierten Client-Ausnahmen**.

Die gesamte Anwendung (DNS-Engine, REST/WebSocket-API und Frontend-SPA via `rust-embed`) wird in ein einziges statisches Binary (`dns-blocker`) kompiliert.

---

## Inhaltsverzeichnis

1. [Architektur](#architektur)
2. [Features](#features)
3. [Quickstart](#quickstart)
   - [Option A: Fertiges Binary / Source-Build](#option-a-fertiges-binary--source-build)
   - [Option B: Docker & Docker Compose](#option-b-docker--docker-compose)
   - [Option C: Raspberry Pi / Linux mit systemd](#option-c-raspberry-pi--linux-mit-systemd)
4. [CLI- & ENV-Referenz](#cli---env-referenz)
5. [Cross-Platform-Build-Matrix](#cross-platform-build-matrix)

---

## Architektur

```mermaid
flowchart TD
    Client["LAN-Clients (PC, Smartphone, IoT)"] -->|DNS UDP/TCP :53 / :5335| CoreDNS["DnsServer (crates/core)"]

    subgraph Rust Single Binary (dns-blocker)
        CoreDNS -->|0. Lokal-DNS A/AAAA| LocalDNS["LocalDnsStore (In-Memory)"]
        CoreDNS -->|1. IP + MAC Lookup| ARP["ArpTable (15s Background-Refresh)"]
        CoreDNS -->|2. Ausnahme prüfen| Bypass["BypassManager (IP/MAC)"]
        CoreDNS -->|3. Domain-Filter| Filter["FilterEngine (Allowlist vor Blocklist)"]
        CoreDNS -->|4. TTL-Cache| Cache["Moka In-Memory Cache (10.000 Einträge)"]
        CoreDNS -->|5. Failover-Forwarder| Upstream["UpstreamResolver (DoH / DoQ / UDP)"]
        CoreDNS -->|6. Broadcast-Event| LogChan["Asynchroner Batch-Logger"]

        LogChan -->|WAL Batch-Insert| DB["SQLite WAL-Datenbank (crates/api)"]
        WebAPI["Axum REST & WebSocket API"] -->|Auth, Stats, Config| DB
        WebAPI -->|Hot-Reload| Filter
        WebAPI -->|Hot-Reload| LocalDNS
        WebAPI -->|Hot-Reload| Bypass
        WebAPI -->|Hot-Reload| Upstream
        Maint["Background-Maintenance (12h Sync / 24h Prune)"] -->|Auto-Reload & Cleanup| DB
    end

    subgraph Eingebettetes Frontend (rust-embed)
        Portal["Nutzer-Portal (/)"] -->|REST| WebAPI
        Admin["Admin-Panel (/admin)"] -->|REST + /api/ws| WebAPI
    end

    Browser["Browser / Admin"] -->|HTTP :8080| Portal
```

### Workspace-Struktur

- `crates/core` (`dns-blocker-core`): UDP/TCP DNS-Server (`hickory-proto`), `FilterEngine` (Adblock `||domain^`, Hosts-Format und Plain-Domain-Listen mit Subdomain-Matching), `LocalDnsStore` (`A`/`AAAA`), `DnsCache` (`moka`), `UpstreamResolver` (`https://` DoH, `quic://`/`doq://` DoQ via `quinn`, `udp://`), `ArpTable` (`/proc/net/arp` unter Linux, `arp -an` unter macOS, `arp -a` unter Windows) und `BypassManager`.
- `crates/api` (`dns-blocker-api`): `axum`-Webserver, SQLite (`rusqlite` `bundled`) im WAL-Modus, PBKDF2-HMAC-SHA256-Passwort-Hashing (`ring`, 100.000 Iterationen) mit `HttpOnly`-Session-Cookies (`dns_blocker_session`) & Bearer-Support, WebSocket-Stream (`/api/ws`) sowie `rust-embed` für `frontend/dist`.
- `crates/app` (`dns-blocker-app` -> Binary `dns-blocker`): CLI/ENV-Konfiguration via `clap`, Start-Initialisierung und automatischer Background-Task (alle 12 Stunden Blocklisten-Sync, alle 24 Stunden Bereinigung von Query-Logs > 30 Tage und abgelaufener Sessions).
- `frontend`: React 18 + TypeScript + Vite + TailwindCSS + Lucide Icons.

---

## Features

- **HaGeZi Multi PRO++ als Standard-Blockliste:** Beim ersten Start wird automatisch `HaGeZi Multi PRO++ (Standard)` (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt`) in SQLite eingerichtet und aktiviert. Weitere Listen lassen sich im Admin-Panel unter **Blocklisten** hinzufügen, aktivieren/deaktivieren oder manuell aktualisieren (zusätzlich läuft alle 12 Stunden ein automatischer Refresh).
- **DNS.SB DoH + DoQ Upstream-Resolver & Live-Tester:** Vorkonfiguriert mit `https://doh.dns.sb/dns-query` (DNS-over-HTTPS mit Bootstrap-IPs `185.222.222.222` / `45.11.45.11`, damit DoH auch dann funktioniert, wenn `dns-blocker` selbst der primäre System-Resolver ist) und `udp://185.222.222.222:53` als Fallback. Unterstützt außerdem **DNS-over-QUIC** (`quic://...` / `doq://...`, RFC 9250). Im Tab **Einstellungen** lassen sich Upstreams per Prioritätsliste bearbeiten, persistent in SQLite speichern und per **Live-Tester** (`POST /api/admin/upstreams/test`) inklusive Latenzmessung direkt testen.
- **Nutzer-Portal (`/`) & geschütztes Admin-Panel (`/admin`):**
  - **`/` (Nutzer-Portal):** Zeigt die eigene Client-IP, erkannte MAC-Adresse, globalen Pause-Status sowie aktive Ausnahmen mit Live-Countdown. Nutzer können eine temporäre Blocklist-Freigabe anfragen (inkl. optionaler manueller MAC-Adresse in gerouteten Netzen).
  - **`/admin` (Admin-Panel):** Geschützt durch Passwort-Setup beim Erststart (abgesichert durch einen einmaligen **Einrichtungs-Token** aus dem Server-Log) oder per `DNS_ADMIN_PASSWORD`. Bietet die Bereiche **Dashboard**, **Freigaben** (Genehmigen/Ablehnen von Nutzer-Anfragen, direkte temporäre/unbefristete IP+MAC-Ausnahmen, Liste bekannter LAN-Clients), **Live Query-Log**, **Regeln**, **Blocklisten** und **Einstellungen**.
- **Lokale DNS-Einträge (`A` & `AAAA`):** Eigene lokale Hostnamen (z. B. `nas.local` -> `192.168.1.50`) mit konfigurierbarer TTL werden noch *vor* Blocklist und Cache aufgelöst (`LocalDnsStore`) und lassen sich im Tab **Einstellungen** verwalten.
- **Interaktives Donut/PieChart & 24h-Aktivitätschart:** Visualisierung der Query-Verteilung (*Blockiert*, *Cache-Hit*, *Upstream*, *Lokal-DNS*, *Bypass*, *Fehler*) per interaktivem SVG-Donut-Chart (`QueryPieChart`), kombiniert mit KPI-Karten, einem 24-Stunden-Aktivitätsdiagramm (UTC) sowie Top-Blockierten, Top-Erlaubten und Top-Clients.
- **Live Query-Log via WebSocket (`/api/ws`):** Echtzeit-Streaming aller DNS-Anfragen im Admin-Panel mit Textsuche, Status-Filter und 1-Klick-Aktionen zum sofortigen Blockieren oder Freigeben einer Domain.

---

## Quickstart

### Option A: Fertiges Binary / Source-Build

Lade das passende Archiv aus den [GitHub Releases](../../releases) herunter, prüfe die `.sha256`-Prüfsumme und starte `dns-blocker`:

```bash
tar -xzf dns-blocker-<version>-<target>.tar.gz
./dns-blocker --dns-port 5335 --web-port 8080
```

Oder lokal aus dem Quellcode bauen (Voraussetzungen: Node.js 20+ & Rust-Toolchain):

```bash
cd frontend && npm ci && npm run build && cd ..
cargo build --release --locked --bin dns-blocker
./target/release/dns-blocker --dns-port 5335 --web-port 8080
```

Danach sind erreichbar:
- **Nutzer-Portal:** `http://localhost:8080/`
- **Admin-Panel:** `http://localhost:8080/admin`

> **Erststart:** Solange kein Admin-Passwort existiert, schreibt `dns-blocker` beim Start einen einmaligen **Einrichtungs-Token** ins Log (`journalctl -u dns-blocker`, `docker logs dns-blocker` oder die Konsole). Nur mit diesem Token lässt sich unter `/admin` das erste Passwort festlegen. So kann niemand sonst im LAN das Admin-Konto einer frischen Installation übernehmen. Wer `DNS_ADMIN_PASSWORD` setzt, braucht keinen Token.
- **DNS-Test:** `dig @127.0.0.1 -p 5335 example.com`

---

### Option B: Docker & Docker Compose

Image lokal bauen und starten:

```bash
docker compose up -d --build
```

Alternativ das veröffentlichte Multi-Arch-Image aus der GitHub Container Registry (GHCR) verwenden (`linux/amd64`, `linux/arm64`, `linux/arm/v7`):

```bash
docker run -d \
  --name dns-blocker \
  --restart unless-stopped \
  --network host \
  -v $(pwd)/data:/data \
  -e DNS_UPSTREAMS="https://doh.dns.sb/dns-query,udp://185.222.222.222:53" \
  ghcr.io/<owner>/dns_blocker:latest
```

> **Wichtig zur Netzwerkkonfiguration (`network_mode: host` vs. `ports:`):**
> - **Linux / Raspberry Pi (Produktiv empfohlen):** Kommentiere `ports:` in [`docker-compose.yml`](docker-compose.yml) aus und aktiviere `network_mode: host`. Nur im Host-Netzwerk sieht der Container die echten LAN-Client-IPs sowie die MAC-Adressen aus `/proc/net/arp` (nötig für gerätebezogene IP+MAC-Ausnahmen).
> - **Hinweis für Ubuntu/Debian-Hosts:** Falls Port `53` bereits von `systemd-resolved` belegt ist, deaktiviere den Stub-Listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`) oder binde `dns-blocker` per `DNS_LISTEN_ADDR` an die spezifische LAN-IP.
> - **macOS / Windows Docker Desktop:** Hier ist in [`docker-compose.yml`](docker-compose.yml) standardmäßig das `ports:`-Mapping (`53/udp`, `53/tcp`, `8080/tcp`) aktiv, da Docker Desktop das physische LAN-Interface nicht direkt per Host-Netzwerk durchreicht.

---

### Option C: Raspberry Pi / Linux mit `systemd`

Die mitgelieferte Unit [`deploy/dns-blocker.service`](deploy/dns-blocker.service) führt `dns-blocker` gehärtet als unprivilegierter Systembenutzer `dnsblocker` aus und nutzt `CAP_NET_BIND_SERVICE`, um Port `53` ohne Root-Rechte zu binden:

```bash
# 1. Binary installieren (z. B. aarch64-unknown-linux-musl für Pi 3/4/5 oder armv7 für Pi 2/Zero 2W)
sudo install -m 0755 dns-blocker /usr/local/bin/dns-blocker

# 2. Dedizierten System-User anlegen
sudo useradd --system --no-create-home --shell /usr/sbin/nologin dnsblocker

# 3. Optional: Umgebungsvariablen hinterlegen (z. B. initiales Admin-Passwort oder Upstreams)
sudo tee /etc/default/dns-blocker >/dev/null <<'EOF'
DNS_UPSTREAMS=https://doh.dns.sb/dns-query,udp://185.222.222.222:53
# DNS_ADMIN_PASSWORD=dein-passwort
EOF
sudo chmod 600 /etc/default/dns-blocker

# 4. systemd-Unit installieren & starten
sudo cp deploy/dns-blocker.service /etc/systemd/system/dns-blocker.service
sudo systemctl daemon-reload
sudo systemctl enable --now dns-blocker

# Status & Logs prüfen
sudo systemctl status dns-blocker
sudo journalctl -u dns-blocker -f
```

Die Datenbank wird automatisch unter `/var/lib/dns-blocker/dns_blocker.db` abgelegt (`StateDirectory=dns-blocker`).

---

## CLI- & ENV-Referenz

Alle Optionen stammen direkt aus [`crates/app/src/main.rs`](crates/app/src/main.rs). CLI-Flags haben Vorrang vor Umgebungsvariablen.

| CLI-Flag | ENV-Variable | Standard (Binary) | Standard (Docker / systemd) | Beschreibung |
| :--- | :--- | :--- | :--- | :--- |
| `--listen-addr <IP>` | `DNS_LISTEN_ADDR` | `0.0.0.0` | `0.0.0.0` | Listen-IP für DNS-Server & Web-UI |
| `-d, --dns-port <PORT>` | `DNS_PORT` | `5335` | `53` | DNS-Port (UDP & TCP) |
| `-w, --web-port <PORT>` | `WEB_PORT` | `8080` | `8080` | HTTP-Port für Portal, Admin-Panel & API |
| `--db-path <PFAD>` | `DNS_DB_PATH` | `dns_blocker.db` | `/data/dns_blocker.db` (Docker)<br>`/var/lib/dns-blocker/dns_blocker.db` (systemd) | Pfad zur SQLite-Datenbankdatei (WAL-Modus) |
| `-u, --upstream <URL,...>` | `DNS_UPSTREAMS` | `https://doh.dns.sb/dns-query,udp://185.222.222.222:53` | `https://doh.dns.sb/dns-query,udp://185.222.222.222:53` | Kommagetrennte Upstream-Server (`https://` DoH, `quic://`/`doq://` DoQ, `udp://`). Bei bereits bestehender DB wird die im Admin-Panel gespeicherte Konfiguration (`upstreams_json`) bevorzugt. |
| `--admin-password <PW>` | `DNS_ADMIN_PASSWORD` | *nicht gesetzt* | *optional* | Initiales Admin-Passwort (PBKDF2-HMAC-SHA256). Wird **nur beim ersten Start** übernommen, solange noch kein Passwort existiert; bei späteren Starts wird es ignoriert. **Bevorzugt die ENV-Variable verwenden:** CLI-Argumente sind für alle Nutzer des Systems in der Prozessliste sichtbar. Fehlgeschlagene Logins und Einrichtungsversuche werden pro Client-IP nach 5 Versuchen für 15 Minuten gesperrt (HTTP 429). |
| `--reset-admin-password` | `DNS_RESET_ADMIN_PASSWORD` | `false` | `false` | Passwort-Wiederherstellung: überschreibt ein bestehendes Admin-Passwort mit `DNS_ADMIN_PASSWORD` und meldet alle Admin-Sitzungen ab. Nach dem Neustart wieder entfernen. |
| `--skip-initial-sync` | `DNS_SKIP_INITIAL_SYNC` | `false` | `false` | Überspringt den initialen sowie periodischen Blocklisten-Download (für Offline-Tests) |
| – | `RUST_LOG` | `dns_blocker=info,dns_blocker_core=info,dns_blocker_api=info` | – | Log-Level-Filter via `tracing-subscriber` |

---

## Cross-Platform-Build-Matrix

Über den GitHub-Actions-Workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) werden bei jedem Tag `v*` (oder manuell via `workflow_dispatch`) Single-Binary-Archive inklusive `.sha256`-Prüfsummen sowie Multi-Arch-Docker-Images gebaut:

### Release-Binaries (6 Targets)

| Plattform | Architektur | Rust Target Triple | Runner / Toolchain | Archivformat | Typische Geräte |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux (musl static)** | `x86_64` | `x86_64-unknown-linux-musl` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Linux-Server, VPS, Proxmox, NAS |
| **Linux (musl static)** | `aarch64` | `aarch64-unknown-linux-musl` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Raspberry Pi 3/4/5 (64-Bit), ARM64-VPS |
| **Linux (musl static)** | `armv7` | `armv7-unknown-linux-musleabihf` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Raspberry Pi 2 / Zero 2 W (32-Bit), ARM-Router |
| **macOS** | `aarch64` | `aarch64-apple-darwin` | `macos-latest` | `.tar.gz` | Apple Silicon (M1/M2/M3/M4) |
| **macOS** | `x86_64` | `x86_64-apple-darwin` | `macos-latest` | `.tar.gz` | Intel Macs |
| **Windows** | `x86_64` | `x86_64-pc-windows-msvc` | `windows-latest` | `.zip` | Windows 10/11, Windows Server |

### Multi-Arch Docker-Images (`ghcr.io/<owner>/dns_blocker`)

| Docker-Plattform | Architektur | Einsatzbereich |
| :--- | :--- | :--- |
| `linux/amd64` | 64-Bit x86 | Standard-Server, Mini-PCs, Intel/AMD Docker-Hosts |
| `linux/arm64` | 64-Bit ARM (`arm64v8`) | Raspberry Pi 3/4/5 (64-Bit OS), Apple Silicon Docker Desktop, ARM64-Cloud |
| `linux/arm/v7` | 32-Bit ARM (`arm32v7`) | Raspberry Pi 2 / 3 / Zero 2 W (32-Bit Raspberry Pi OS) |
