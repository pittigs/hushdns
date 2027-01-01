# hushdns

Ein extrem schneller, ressourcensparender **Rust-basierter DNS-Blocker** (Alternative zu Pi-hole / AdGuard Home) mit eingebetteter React-Weboberfläche, SQLite-WAL-Persistenz, **DNS-over-HTTPS (DoH)**, **DNS-over-QUIC (DoQ)**, lokalen DNS-Einträgen und **IP+MAC-basierten Client-Ausnahmen**.

Die gesamte Anwendung (DNS-Engine, REST/WebSocket-API und Frontend-SPA via `rust-embed`) wird in ein einziges statisches Binary (`hushdns`) kompiliert.

---

## Inhaltsverzeichnis

1. [Architektur](#architektur)
2. [Features](#features)
3. [Quickstart](#quickstart)
   - [Option A: Fertiges Binary / Source-Build](#option-a-fertiges-binary--source-build)
   - [Option B: Docker & Docker Compose](#option-b-docker--docker-compose)
   - [Option C: Raspberry Pi / Linux mit systemd](#option-c-raspberry-pi--linux-mit-systemd)
4. [Betrieb & Wartung](#betrieb--wartung)
5. [CLI- & ENV-Referenz](#cli---env-referenz)
6. [Cross-Platform-Build-Matrix](#cross-platform-build-matrix)

---

## Architektur

```mermaid
flowchart TD
    Client["LAN-Clients (PC, Smartphone, IoT)"] -->|DNS UDP/TCP :53 / :5335| CoreDNS["DnsServer (crates/core)"]

    subgraph Binary["Rust Single Binary (hushdns)"]
        CoreDNS -->|"0: Lokal-DNS A/AAAA"| LocalDNS["LocalDnsStore (In-Memory)"]
        CoreDNS -->|"1: IP + MAC Lookup"| ARP["ArpTable (15s Background-Refresh)"]
        CoreDNS -->|"2: Ausnahme prüfen"| Bypass["BypassManager (IP/MAC)"]
        CoreDNS -->|"3: Domain-Filter"| Filter["FilterEngine (Allowlist vor Blocklist)"]
        CoreDNS -->|"4: TTL-Cache"| Cache["Moka In-Memory Cache (10.000 Einträge)"]
        CoreDNS -->|"5: Failover-Forwarder"| Upstream["UpstreamResolver (DoH / DoQ / UDP)"]
        CoreDNS -->|"6: Broadcast-Event"| LogChan["Asynchroner Batch-Logger"]

        LogChan -->|WAL Batch-Insert| DB["SQLite WAL-Datenbank (crates/api)"]
        WebAPI["Axum REST & WebSocket API"] -->|Auth, Stats, Config| DB
        WebAPI -->|Hot-Reload| Filter
        WebAPI -->|Hot-Reload| LocalDNS
        WebAPI -->|Hot-Reload| Bypass
        WebAPI -->|Hot-Reload| Upstream
        Maint["Background-Maintenance (12h Sync / 24h Prune)"] -->|Auto-Reload & Cleanup| DB
    end

    subgraph Frontend["Eingebettetes Frontend (rust-embed)"]
        Portal["Nutzer-Portal (/)"] -->|REST| WebAPI
        Admin["Admin-Panel (/admin)"] -->|REST + /api/ws| WebAPI
    end

    Browser["Browser / Admin"] -->|HTTP :8080| Portal
```

### Workspace-Struktur

- `crates/core` (`hushdns-core`): UDP/TCP DNS-Server (`hickory-proto`), `FilterEngine` (Adblock `||domain^`, Hosts-Format und Plain-Domain-Listen mit Subdomain-Matching), `LocalDnsStore` (`A`/`AAAA`), `DnsCache` (`moka`), `UpstreamResolver` (`https://` DoH, `quic://`/`doq://` DoQ via `quinn`, `udp://`), `ArpTable` (`/proc/net/arp` unter Linux, `arp -an` unter macOS, `arp -a` unter Windows) und `BypassManager`.
- `crates/api` (`hushdns-api`): `axum`-Webserver, SQLite (`rusqlite` `bundled`) im WAL-Modus, PBKDF2-HMAC-SHA256-Passwort-Hashing (`ring`, 100.000 Iterationen) mit `HttpOnly`-Session-Cookies (`hushdns_session`) & Bearer-Support, WebSocket-Stream (`/api/ws`) sowie `rust-embed` für `frontend/dist`.
- `crates/app` (`hushdns-app` -> Binary `hushdns`): CLI/ENV-Konfiguration via `clap`, Start-Initialisierung und automatischer Background-Task (alle 12 Stunden Blocklisten-Sync, alle 24 Stunden Bereinigung von Query-Logs > 30 Tage und abgelaufener Sessions).
- `frontend`: React 18 + TypeScript + Vite + TailwindCSS + Lucide Icons.
- [`tools/blocklist-lint`](tools/blocklist-lint/README.md): Optionales Prüftool für Blocklisten in der Sprache Blood (experimentell, nicht Teil des Binaries).

---

## Features

- **HaGeZi Multi PRO++ als Standard-Blockliste:** Beim ersten Start wird automatisch `HaGeZi Multi PRO++ (Standard)` (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt`) in SQLite eingerichtet und aktiviert. Weitere Listen lassen sich im Admin-Panel unter **Blocklisten** hinzufügen, aktivieren/deaktivieren oder manuell aktualisieren (zusätzlich läuft alle 12 Stunden ein automatischer Refresh). Schlägt ein Download fehl, bleibt der letzte gute Stand der Liste aktiv und `hushdns` versucht es nach 10 Sekunden, später alle 10 Minuten erneut. Kopien der Listen liegen neben der Datenbank (`hushdns.db-lists/`), damit der Filter auch ohne Internet sofort nach dem Start greift.
- **Unterstützte Listenformate:** Hosts-Dateien (auch mehrere Namen pro Zeile), Plain-Domain-Listen und Adblock-Regeln für ganze Domains (`||domain^`, auch ganze TLDs wie `||zip^`). Kosmetische Regeln (`##`) und Regeln mit Einschränkungen wie `$script` oder `$domain=` werden übersprungen, weil DNS sie nur durch Sperren der ganzen Domain umsetzen könnte. Internationale Domains wirken als Unicode und als Punycode (`xn--…`).
- **DNS.SB DoH + DoQ Upstream-Resolver & Live-Tester:** Vorkonfiguriert mit `https://doh.dns.sb/dns-query` (DNS-over-HTTPS mit Bootstrap-IPs `185.222.222.222` / `45.11.45.11`, damit DoH auch dann funktioniert, wenn `hushdns` selbst der primäre System-Resolver ist) und `udp://185.222.222.222:53` als Fallback. Unterstützt außerdem **DNS-over-QUIC** (`quic://...` / `doq://...`, RFC 9250). Die Hostnamen anderer DoH-/DoQ-Server fragt `hushdns` direkt bei den Bootstrap-Servern ab (`--bootstrap-dns`). Ein Upstream, der zweimal hintereinander nicht antwortet, wird 30 Sekunden lang nur noch als letzter versucht. Im Tab **Einstellungen** lassen sich Upstreams per Prioritätsliste bearbeiten, persistent in SQLite speichern und per **Live-Tester** (`POST /api/admin/upstreams/test`) inklusive Latenzmessung direkt testen.
- **Nutzer-Portal (`/`) & geschütztes Admin-Panel (`/admin`):**
  - **`/` (Nutzer-Portal):** Zeigt die eigene Client-IP, erkannte MAC-Adresse, globalen Pause-Status sowie aktive Ausnahmen mit Live-Countdown. Nutzer können eine temporäre Blocklist-Freigabe anfragen (inkl. optionaler manueller MAC-Adresse in gerouteten Netzen).
  - **`/admin` (Admin-Panel):** Geschützt durch Passwort-Setup beim Erststart (abgesichert durch einen einmaligen **Einrichtungs-Token** aus dem Server-Log) oder per `DNS_ADMIN_PASSWORD`. Bietet die Bereiche **Dashboard**, **Freigaben** (Genehmigen/Ablehnen von Nutzer-Anfragen, direkte temporäre/unbefristete IP+MAC-Ausnahmen, Liste bekannter LAN-Clients), **Live Query-Log**, **Regeln**, **Blocklisten** und **Einstellungen**.
- **Lokale DNS-Einträge (`A` & `AAAA`):** Eigene lokale Hostnamen (z. B. `nas.local` -> `192.168.1.50`) mit konfigurierbarer TTL werden noch *vor* Blocklist und Cache aufgelöst (`LocalDnsStore`) und lassen sich im Tab **Einstellungen** verwalten. Anfragen zu diesen Namen verlassen das Netz nie, auch nicht für andere Record-Typen. Rückwärtsanfragen (PTR) zu privaten Adressen beantwortet `hushdns` ebenfalls selbst mit „gibt es nicht“, außer alle Upstreams sind Geräte im eigenen Netz (z. B. der Router).
- **CNAME-Prüfung:** Zeigt eine erlaubte Domain per CNAME auf eine gesperrte, wird auch sie blockiert. Eine eigene Freigabe für die angefragte Domain oder das Ziel hat Vorrang.
- **Interaktives Donut/PieChart & 24h-Aktivitätschart:** Visualisierung der Query-Verteilung (*Blockiert*, *Cache-Hit*, *Upstream*, *Lokal-DNS*, *Bypass*, *Fehler*) per interaktivem SVG-Donut-Chart (`QueryPieChart`), kombiniert mit KPI-Karten, einem 24-Stunden-Aktivitätsdiagramm (UTC) sowie Top-Blockierten, Top-Erlaubten und Top-Clients.
- **Allowlist vor Blocklist, inklusive Subdomains:** Eine Freigabe gilt für die Domain **und alle ihre Subdomains** – genau wie eine Sperre. Wer `example.com` freigibt, gibt damit auch `www.example.com` und `ads.example.com` frei, selbst wenn diese auf einer Blockliste stehen. Freigaben daher so genau wie möglich setzen (z. B. `cdn.example.com` statt `example.com`).
- **Schnelle Antworten:** Gesperrte und gecachte Domains werden in rund 0,04 ms beantwortet. Damit Nutzer möglichst selten auf den Upstream warten, werden häufig genutzte Einträge kurz vor Ablauf im Hintergrund erneuert (**Prefetch**), gerade abgelaufene Einträge sofort mit TTL 30 s ausgeliefert und parallel aktualisiert (**Serve-Stale**, RFC 8767) und die verschlüsselte DoH-Verbindung offen gehalten. Optional können Cache-Misses parallel an zwei Upstreams gehen (**Race-Modus**). Messen lässt sich das mit [`scripts/dnsbench.py`](scripts/dnsbench.py). Der Cache speichert nur Antworten, die für alle Clients gleich gelten (normale rekursive Anfragen der Klasse IN, nicht abgeschnitten), ist zusätzlich zur Eintragszahl auf 32 MiB begrenzt und speichert keine Antworten über 8 KiB. Antworten vom Upstream werden nur akzeptiert, wenn Transaktions-ID und Frage zur gesendeten Anfrage passen (Schutz vor gefälschten UDP-Antworten).
- **Live Query-Log via WebSocket (`/api/ws`):** Echtzeit-Streaming aller DNS-Anfragen im Admin-Panel mit Textsuche, Status-Filter und 1-Klick-Aktionen zum sofortigen Blockieren oder Freigeben einer Domain.

---

## Quickstart

### Option A: Fertiges Binary / Source-Build

Lade das passende Archiv aus den [GitHub Releases](../../releases) herunter, prüfe die `.sha256`-Prüfsumme und starte `hushdns`:

```bash
tar -xzf hushdns-<version>-<target>.tar.gz
./hushdns --dns-port 5335 --web-port 8080
```

Oder lokal aus dem Quellcode bauen (Voraussetzungen: Node.js 22 LTS & Rust-Toolchain):

```bash
cd frontend && npm ci && npm run build && cd ..
cargo build --release --locked --bin hushdns
./target/release/hushdns --dns-port 5335 --web-port 8080
```

Danach sind erreichbar:
- **Nutzer-Portal:** `http://localhost:8080/`
- **Admin-Panel:** `http://localhost:8080/admin`

- **DNS-Test:** `dig @127.0.0.1 -p 5335 example.com`

> **Erststart:** Solange kein Admin-Passwort existiert, schreibt `hushdns` beim Start einen einmaligen **Einrichtungs-Token** ins Log (`journalctl -u hushdns`, `docker logs hushdns` oder die Konsole). Nur mit diesem Token lässt sich unter `/admin` das erste Passwort festlegen. So kann niemand sonst im LAN das Admin-Konto einer frischen Installation übernehmen. Wer `DNS_ADMIN_PASSWORD` setzt, braucht keinen Token. Details: [Betrieb & Wartung](#betrieb--wartung).

---

### Option B: Docker & Docker Compose

Der Container läuft **nicht als root**, sondern als Benutzer `hushdns` (UID/GID `10053`). Port `53` funktioniert trotzdem (im Bridge-Netz erlaubt Docker niedrige Ports im Container-Namespace, im Host-Netz trägt das Binary die File-Capability `cap_net_bind_service`). Auf Linux-Hosts muss das Datenverzeichnis daher vor dem ersten Start diesem Benutzer gehören:

```bash
mkdir -p data && sudo chown 10053:10053 data
```

Image lokal bauen und starten:

```bash
docker compose up -d --build
```

Alternativ das veröffentlichte Multi-Arch-Image aus der GitHub Container Registry (GHCR) verwenden (`linux/amd64`, `linux/arm64`, `linux/arm/v7`):

```bash
docker run -d \
  --name hushdns \
  --restart unless-stopped \
  --network host \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -v $(pwd)/data:/data \
  -e DNS_UPSTREAMS="https://doh.dns.sb/dns-query,udp://185.222.222.222:53" \
  ghcr.io/pittigs/hushdns:latest
```

> **Wichtig zur Netzwerkkonfiguration (`network_mode: host` vs. `ports:`):**
> - **Linux / Raspberry Pi (Produktiv empfohlen):** Kommentiere `ports:` in [`docker-compose.yml`](docker-compose.yml) aus und aktiviere `network_mode: host`. Nur im Host-Netzwerk sieht der Container die echten LAN-Client-IPs sowie die MAC-Adressen aus `/proc/net/arp` (nötig für gerätebezogene IP+MAC-Ausnahmen).
> - **Hinweis für Ubuntu/Debian-Hosts:** Falls Port `53` bereits von `systemd-resolved` belegt ist, deaktiviere den Stub-Listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`) oder binde `hushdns` per `DNS_LISTEN_ADDR` an die spezifische LAN-IP.
> - **macOS / Windows Docker Desktop:** Hier ist in [`docker-compose.yml`](docker-compose.yml) standardmäßig das `ports:`-Mapping (`53/udp`, `53/tcp`, `8080/tcp`) aktiv, da Docker Desktop das physische LAN-Interface nicht direkt per Host-Netzwerk durchreicht.
> - **Capabilities:** `NET_BIND_SERVICE` muss erlaubt bleiben (bei `--cap-drop ALL` per `--cap-add NET_BIND_SERVICE` wieder hinzufügen), sonst startet das Binary nicht. Im Host-Netzwerk **kein** `--security-opt no-new-privileges` setzen: Damit ignoriert der Kernel die File-Capability und Port `53` lässt sich nicht binden.

Das Image enthält einen Docker-`HEALTHCHECK` (`GET /api/health` über BusyBox-`wget`); der Status erscheint in `docker ps` bzw. `docker inspect --format '{{.State.Health.Status}}' hushdns`.

---

### Option C: Raspberry Pi / Linux mit `systemd`

Die mitgelieferte Unit [`deploy/hushdns.service`](deploy/hushdns.service) führt `hushdns` gehärtet als unprivilegierter Systembenutzer `hushdns` aus und nutzt `CAP_NET_BIND_SERVICE`, um Port `53` ohne Root-Rechte zu binden:

```bash
# 1. Binary installieren (z. B. aarch64-unknown-linux-musl für Pi 3/4/5 oder armv7 für Pi 2/Zero 2W)
sudo install -m 0755 hushdns /usr/local/bin/hushdns

# 2. Dedizierten System-User anlegen
sudo useradd --system --no-create-home --shell /usr/sbin/nologin hushdns

# 3. Optional: Umgebungsvariablen hinterlegen (z. B. initiales Admin-Passwort, Upstreams oder Ports)
sudo tee /etc/default/hushdns >/dev/null <<'EOF'
DNS_UPSTREAMS=https://doh.dns.sb/dns-query,udp://185.222.222.222:53
# DNS_ADMIN_PASSWORD=dein-passwort
EOF
sudo chmod 600 /etc/default/hushdns

# 4. systemd-Unit installieren & starten
sudo cp deploy/hushdns.service /etc/systemd/system/hushdns.service
sudo systemctl daemon-reload
sudo systemctl enable --now hushdns

# Status & Logs prüfen
sudo systemctl status hushdns
sudo journalctl -u hushdns -f
```

Die Datenbank wird automatisch unter `/var/lib/hushdns/hushdns.db` abgelegt (`StateDirectory=hushdns`).

Die Unit ist per Sandboxing gehärtet (u. a. `ProtectSystem=strict`, `NoNewPrivileges`, nur `CAP_NET_BIND_SERVICE`, `SystemCallFilter=@system-service`). `/proc/net/arp` bleibt für die MAC-Erkennung lesbar. Die Härtung lässt sich mit `systemd-analyze security hushdns` prüfen.

---

## Betrieb & Wartung

### Erststart & Einrichtungs-Token

Solange noch kein Admin-Passwort gesetzt ist, schreibt `hushdns` bei **jedem** Start einen neuen, einmaligen Einrichtungs-Token ins Log:

```bash
docker logs hushdns 2>&1 | grep -A1 "setup token"   # Docker
sudo journalctl -u hushdns | grep -A1 "setup token" # systemd
```

Unter `/admin` wird dieser Token zusammen mit dem neuen Passwort eingegeben. Nach erfolgreicher Einrichtung ist der Token verbraucht und wird nicht mehr erzeugt. Alternativ kann das initiale Passwort per `DNS_ADMIN_PASSWORD` gesetzt werden (dann ist kein Token nötig).

### Admin-Passwort zurücksetzen

Das Passwort wird nur überschrieben, wenn **beide** Variablen gesetzt sind; dabei werden alle Admin-Sitzungen abgemeldet:

```bash
# Docker Compose: in docker-compose.yml unter environment ergänzen
#   - DNS_ADMIN_PASSWORD=neues-sicheres-passwort
#   - DNS_RESET_ADMIN_PASSWORD=true
docker compose up -d

# systemd: in /etc/default/hushdns ergänzen
#   DNS_ADMIN_PASSWORD=neues-sicheres-passwort
#   DNS_RESET_ADMIN_PASSWORD=true
sudo systemctl restart hushdns
```

Danach **beide Zeilen wieder entfernen** und den Dienst erneut starten, sonst wird das Passwort bei jedem Neustart zurückgesetzt.

### Betrieb hinter einem Reverse Proxy

Standardmäßig wertet `hushdns` **keine** Header wie `X-Forwarded-For` oder `X-Real-IP` aus, da jeder Client sie fälschen könnte (relevant für Login-Sperren und IP+MAC-Zuordnung). Läuft ein Reverse Proxy (nginx, Caddy, Traefik) **auf demselben Host**, `--trust-proxy-headers` bzw. `DNS_TRUST_PROXY_HEADERS=true` setzen: Dann werden diese Header ausschließlich von Verbindungen mit Loopback-Absender (`127.0.0.1` / `::1`) übernommen. Der Proxy muss den Header selbst setzen und eingehende Werte überschreiben, z. B. bei nginx:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Real-IP       $remote_addr;
```

Ohne lokalen Proxy diese Option **nicht** aktivieren. Läuft der Proxy in einem eigenen Container, ist der Absender nicht Loopback und die Header werden ignoriert.

### Health-Check

`GET /api/health` ist öffentlich (ohne Anmeldung) und eignet sich für Container- und Monitoring-Checks:

```bash
curl -fsS http://127.0.0.1:8080/api/health
```

Das Docker-Image nutzt den Endpunkt für seinen `HEALTHCHECK`. Unter systemd kann er z. B. von einem externen Monitoring oder einem Timer abgefragt werden.

Detaillierte DNS-Kennzahlen (Anfragen gesamt, blockiert, Cache-Treffer, Serve-Stale, Prefetches, mittlere Upstream-Latenz) liefert `GET /api/admin/metrics`. Dieser Endpunkt erfordert eine Admin-Anmeldung, weil Anfragevolumen Rückschlüsse auf die Nutzung des Netzwerks erlauben.

### Umstieg von `dns-blocker` auf `hushdns`

Das Projekt hieß früher `dns-blocker`. Beim Umstieg auf `hushdns` gilt:

- **Datenbank:** Liegt im selben Verzeichnis noch eine `dns_blocker.db` (samt `-wal`/`-shm`) und existiert `hushdns.db` noch nicht, benennt `hushdns` sie beim ersten Start automatisch um. Das betrifft Docker (`/data`) und Binary-Installationen mit Standardpfad. Ein eigener `--db-path` / `DNS_DB_PATH` wird nicht angefasst.
- **systemd:** Unit, Benutzer und Datenverzeichnis heißen jetzt `hushdns`. Einmalig umziehen:
  ```bash
  sudo systemctl disable --now dns-blocker
  sudo mv /var/lib/dns-blocker /var/lib/hushdns     # Datenbank wird beim Start umbenannt
  sudo mv /etc/default/dns-blocker /etc/default/hushdns 2>/dev/null || true
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin hushdns
  sudo chown -R hushdns:hushdns /var/lib/hushdns
  # danach Binary und Unit wie in Option C installieren und starten
  ```
- **Docker:** Image `ghcr.io/pittigs/hushdns`, Container- und Servicename `hushdns`. Das `/data`-Volume kann unverändert weiterverwendet werden.
- **Umgebungsvariablen** (`DNS_PORT`, `DNS_ADMIN_PASSWORD`, …) bleiben gleich.
- **Admin-Anmeldung:** Das Session-Cookie heißt jetzt `hushdns_session`; alle Admins müssen sich nach dem Update einmal neu anmelden.

### Update vom älteren Root-Container

Images vor Roadmap-Punkt 3i liefen als root, daher gehört ein bestehendes Datenverzeichnis noch root. Einmalig vor dem Start des neuen Images anpassen:

```bash
docker compose down
sudo chown -R 10053:10053 ./data
docker compose up -d
```

Bei einem benannten Volume: `docker run --rm -v <volume>:/data alpine chown -R 10053:10053 /data`.

---

## CLI- & ENV-Referenz

Alle Optionen stammen direkt aus [`crates/app/src/main.rs`](crates/app/src/main.rs). CLI-Flags haben Vorrang vor Umgebungsvariablen.

| CLI-Flag | ENV-Variable | Standard (Binary) | Standard (Docker / systemd) | Beschreibung |
| :--- | :--- | :--- | :--- | :--- |
| `--listen-addr <IP>` | `DNS_LISTEN_ADDR` | `0.0.0.0` | `0.0.0.0` | Listen-IP für DNS-Server & Web-UI |
| `-d, --dns-port <PORT>` | `DNS_PORT` | `5335` | `53` | DNS-Port (UDP & TCP) |
| `-w, --web-port <PORT>` | `WEB_PORT` | `8080` | `8080` | HTTP-Port für Portal, Admin-Panel & API |
| `--db-path <PFAD>` | `DNS_DB_PATH` | `hushdns.db` | `/data/hushdns.db` (Docker)<br>`/var/lib/hushdns/hushdns.db` (systemd) | Pfad zur SQLite-Datenbankdatei (WAL-Modus) |
| `-u, --upstream <URL,...>` | `DNS_UPSTREAMS` | `https://doh.dns.sb/dns-query,udp://185.222.222.222:53` | `https://doh.dns.sb/dns-query,udp://185.222.222.222:53` | Kommagetrennte Upstream-Server (`https://` DoH, `quic://`/`doq://` DoQ, `udp://`). Bei bereits bestehender DB wird die im Admin-Panel gespeicherte Konfiguration (`upstreams_json`) bevorzugt. |
| `--bootstrap-dns <IP,...>` | `DNS_BOOTSTRAP` | `185.222.222.222,45.11.45.11` | `185.222.222.222,45.11.45.11` | DNS-Server (IP-Adressen, unverschlüsselt per Port 53), die nur die Hostnamen der DoH-/DoQ-Upstreams auflösen. Antworten sie nicht, hilft der Resolver des Systems. |
| `--admin-password <PW>` | `DNS_ADMIN_PASSWORD` | *nicht gesetzt* | *optional* | Initiales Admin-Passwort (PBKDF2-HMAC-SHA256). Wird **nur beim ersten Start** übernommen, solange noch kein Passwort existiert; bei späteren Starts wird es ignoriert. **Bevorzugt die ENV-Variable verwenden:** CLI-Argumente sind für alle Nutzer des Systems in der Prozessliste sichtbar. Fehlgeschlagene Logins und Einrichtungsversuche werden pro Client-IP nach 5 Versuchen für 15 Minuten gesperrt (HTTP 429). |
| `--reset-admin-password` | `DNS_RESET_ADMIN_PASSWORD` | `false` | `false` | Passwort-Wiederherstellung: überschreibt ein bestehendes Admin-Passwort mit `DNS_ADMIN_PASSWORD` und meldet alle Admin-Sitzungen ab. Nach dem Neustart wieder entfernen. |
| `--trust-proxy-headers` | `DNS_TRUST_PROXY_HEADERS` | `false` | `false` | Übernimmt `X-Forwarded-For` / `X-Real-IP` als Client-IP, **nur** wenn die Verbindung von Loopback kommt (lokaler Reverse Proxy). Ohne lokalen Proxy deaktiviert lassen, siehe [Reverse Proxy](#betrieb-hinter-einem-reverse-proxy). |
| `--skip-initial-sync` | `DNS_SKIP_INITIAL_SYNC` | `false` | `false` | Überspringt den initialen sowie periodischen Blocklisten-Download (für Offline-Tests) |
| `--serve-stale <true\|false>` | `DNS_SERVE_STALE` | `true` | `true` | Gerade abgelaufene Cache-Einträge sofort (TTL 30 s) beantworten und im Hintergrund aktualisieren (RFC 8767). Hilft auch, wenn der Upstream kurz nicht erreichbar ist. |
| `--serve-stale-window-secs <S>` | `DNS_SERVE_STALE_WINDOW_SECS` | `86400` | `86400` | Wie lange nach Ablauf ein Eintrag noch „stale“ ausgeliefert werden darf (Sekunden). |
| `--prefetch <true\|false>` | `DNS_PREFETCH` | `true` | `true` | Häufig genutzte Cache-Einträge kurz vor Ablauf im Hintergrund erneuern. |
| `--race-upstreams` | `DNS_RACE_UPSTREAMS` | `false` | `false` | Cache-Misses parallel an die ersten zwei Upstreams senden und die erste gültige Antwort nutzen. Schneller, verdoppelt aber den Upstream-Verkehr bei Cache-Misses. |
| – | `RUST_LOG` | `hushdns=info,hushdns_core=info,hushdns_api=info` | – | Log-Level-Filter via `tracing-subscriber` |

Im Docker-Image sind `DNS_PORT=53`, `WEB_PORT=8080` und `DNS_DB_PATH=/data/hushdns.db` als Umgebungsvariablen vorbelegt und lassen sich per `-e` bzw. `environment:` überschreiben.

---

## Cross-Platform-Build-Matrix

Über den GitHub-Actions-Workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) werden bei jedem Tag `v*` (oder manuell via `workflow_dispatch`) Single-Binary-Archive inklusive `.sha256`-Prüfsummen sowie Multi-Arch-Docker-Images gebaut. Zusätzlich enthält jedes Release eine gesammelte `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt --ignore-missing`). Tags mit Bindestrich (z. B. `v0.1.0-rc1`) werden als Pre-Release veröffentlicht und verschieben das Docker-Tag `latest` nicht:

### Release-Binaries (6 Targets)

| Plattform | Architektur | Rust Target Triple | Runner / Toolchain | Archivformat | Typische Geräte |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux (musl static)** | `x86_64` | `x86_64-unknown-linux-musl` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Linux-Server, VPS, Proxmox, NAS |
| **Linux (musl static)** | `aarch64` | `aarch64-unknown-linux-musl` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Raspberry Pi 3/4/5 (64-Bit), ARM64-VPS |
| **Linux (musl static)** | `armv7` | `armv7-unknown-linux-musleabihf` | `ubuntu-latest` + `taiki-e/setup-cross-toolchain-action` | `.tar.gz` | Raspberry Pi 2 / Zero 2 W (32-Bit), ARM-Router |
| **macOS** | `aarch64` | `aarch64-apple-darwin` | `macos-latest` | `.tar.gz` | Apple Silicon (M1/M2/M3/M4) |
| **macOS** | `x86_64` | `x86_64-apple-darwin` | `macos-latest` | `.tar.gz` | Intel Macs |
| **Windows** | `x86_64` | `x86_64-pc-windows-msvc` | `windows-latest` | `.zip` | Windows 10/11, Windows Server |

### Multi-Arch Docker-Images (`ghcr.io/pittigs/hushdns`)

| Docker-Plattform | Architektur | Einsatzbereich |
| :--- | :--- | :--- |
| `linux/amd64` | 64-Bit x86 | Standard-Server, Mini-PCs, Intel/AMD Docker-Hosts |
| `linux/arm64` | 64-Bit ARM (`arm64v8`) | Raspberry Pi 3/4/5 (64-Bit OS), Apple Silicon Docker Desktop, ARM64-Cloud |
| `linux/arm/v7` | 32-Bit ARM (`arm32v7`) | Raspberry Pi 2 / 3 / Zero 2 W (32-Bit Raspberry Pi OS) |
