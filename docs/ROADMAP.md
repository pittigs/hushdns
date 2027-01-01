# hushdns – Roadmap

Status: **all phases implemented and all review findings fixed (2026-12-11)**; tagged `v0.1.0` locally (not published). The detailed task tables below are the original plan; this section is the current state.

## Current status

| Phase | State | Notes |
| :--- | :--- | :--- |
| 0 Decisions | ✅ | Defaults taken (overrule any): allowlist covers subdomains; client-supplied MAC accepted but marked unverified; release `v0.1.0`; stay on SQLite; setup token; env password first-run only. Still open: your idea (Phase 7). |
| 1 Foundation | ✅ | CI, fmt/clippy gates, tests, CORS removed, login throttle. |
| 2 Correctness | ✅ | 2a allowlist subdomains, 2b real-UDP tests, 2c/2f writer + read pool with `spawn_blocking`, 2d `AppError`, 2e failover tests. |
| 3 Security | ✅ | 3-0 setup token, 3a `mac_verified`, 3b WS query token removed, 3c upstream-test validation, 3d password change, 3e bypass-request rate limit, 3f audit (0 vulnerabilities after hickory-proto 0.26 and rusqlite 0.44), 3g independent review (see below), 3h retention for bypass data, 3i non-root container, 3j `--trust-proxy-headers`, 3k aligned base images. Session tokens now stored as SHA-256. |
| 4 Frontend | ✅ | Vitest (54 tests), components split (no file > 500 lines), password form, MAC badge, loading/error states, a11y pass, admin lazy-loaded (user portal 66 → 52 kB gzip). |
| 5 DevOps & Release | ◐ | Done locally: git, CI (incl. `cargo audit`, `npm test`), release workflow hardening, systemd hardening, Node 22, Dependabot. **Not possible here:** push / CI run on GitHub, Docker build (no daemon), systemd test (macOS), `v0.1.0` publication. |
| 6 Performance | ✅ | Metrics (`/api/admin/metrics`), DoH keep-warm, prefetch, serve-stale, optional upstream racing, dashboard rollups (1.5 M rows: 3.14 s → 6.7 ms), assets cache headers. 6j not needed. |
| 7 Your idea | ⏳ | Waiting for your idea. |

### Next steps (2027-01-01)

1. **Merge the bug fixes** for issues #18–#36, in this order: lists (#38), DNS and upstream, API and operations; the frontend PR (#39) is independent.
2. **Hardening round:** limits for public endpoints and clients, then a second independent review.
3. **Dependencies:** merge the green Dependabot PRs in small groups; axum 0.8, Vitest 5 and the Vite React plugin 6 need code or configuration changes and get their own PRs.
4. **Test on real hardware:** Docker image (port 53 as non-root, `docker stop`), systemd unit on a Raspberry Pi, MAC detection in the LAN, the web UI in a browser.
5. **Release `v0.1.0-rc1`**, run it at home for one to two weeks, then publish `v0.1.0`.
6. **Afterwards, by benefit:** failover on SERVFAIL, remaining TTL in cached answers, NODATA instead of NXDOMAIN for blocked non-address types, settings per client group.

### Independent review (3g) findings

| # | Severity | Finding | Status |
| :-- | :--- | :--- | :--- |
| R1 | High | Login/setup/password-change throttle bypass via parallel requests | ✅ Fixed: atomic `try_acquire` counts attempts before the password check (50 parallel logins → 5×401, 45×429) |
| R2 | Medium-high | UDP upstream reply accepted on client-chosen ID only → cache poisoning | ✅ Fixed: random 16-bit ID per UDP attempt; replies need QR=1, matching ID and question (also checked for DoH/DoQ) |
| R3 | Medium | Answers shaped by one client's flags (TC, RD=0, CD=1) cached for all; refresh reuses client packet | ✅ Fixed: cache only RD=1/CD=0/class IN; never TC=1; negative TTL from SOA; refresh queries normalized |
| R4 | Medium | Live-query WebSocket survives logout / password change | ✅ Fixed: session re-checked every 30 s, socket closed (1008) when revoked |
| R5 | Medium | Cache bounded by entries, not bytes (memory exhaustion on a Pi) | ✅ Fixed: replies > 8 KiB not cached; 32 MiB byte budget; DoH bodies > 64 KiB rejected |
| R6 | Low | Huge serve-stale window overflows and panics | ✅ Fixed: CLI rejects > 7 days; core clamps and uses saturating math |
| R7 | Low | Approving a non-pending bypass request creates duplicates | ✅ Fixed: approve/reject only on pending requests, else 409; UI explains and reloads |
| R8 | Low | IPv6: IPv4-mapped addresses and /64 rotation vs throttle keys | ✅ Fixed: canonical IPv4 for mapped addresses; IPv6 throttle keys grouped by /64 |
| R9 | Low | Live stream ends when the client lags behind | ✅ Fixed: lagging stream skips ahead instead of disconnecting |

## Teams

Team names and boundaries follow `.gemini/skills/hushdns-teams/SKILL.md`.

| Team | Owns | Crates / paths |
| :--- | :--- | :--- |
| **Backend** | DNS server, filter, cache, upstreams, ARP, bypass logic | `crates/core` |
| **Storage & API** | SQLite layer, REST/WebSocket, auth, sessions | `crates/api` |
| **Frontend** | Embedded SPA: user portal and admin panel | `frontend/` |
| **DevOps & Cross-Platform** | CI/CD, Docker, release binaries, systemd, docs | `.github/`, `Dockerfile`, `deploy/`, `*.md` |
| **Security & QA** *(cross-cutting)* | Threat review, dependency audit, test strategy | all teams; reviews, does not own code |

---

## Phase 0 – Decisions (owner: you)

These block later phases. Each needs a one-line answer.

1. **Git:** initialize the repo and push to GitHub? Needed for CI to run and for release tags.
2. **Allowlist semantics:** should allowing `example.com` also unblock its subdomains when `example.com` is blocked? Today it does not (exact match only). Backend team implements whichever you choose.
3. **Bypass MAC trust:** a client-supplied MAC is used when ARP can't resolve the device. Keep it (admin verifies on approval), or only accept ARP-resolved MACs?
4. **Release version:** start at `v0.1.0`?
5. ✅ **Decided: (a) setup token, implemented.** ~~**First-run admin setup (security-critical):** `/api/auth/setup` accepts a password from any LAN host while no password exists. Options: (a) print a one-time setup token to the log at startup and require it, (b) allow setup from loopback only, (c) both. Recommendation: (a).~~
6. ✅ **Decided: first run only, implemented; `--reset-admin-password` for recovery.** ~~**`DNS_ADMIN_PASSWORD` semantics:** when the env var is set, every restart overwrites the admin password (`crates/app/src/main.rs:81`). Keep that (env is the source of truth) or set it only on first run?~~
7. **Your idea:** the idea you mentioned. Phase 7 is reserved for it.
8. ✅ **Decided: stay on SQLite.** MariaDB/Postgres (separate server, breaks the single-binary and Raspberry Pi setup, ~128 MB default cache) and DuckDB (weak at many small writes and row updates, single writing process, C++ cross-compile risk on armv7) were evaluated and rejected. The database is not on the DNS answer path, so it doesn't affect answer speed. The real weaknesses are how SQLite is used: see 2f and 6i.

---

## Phase 1 – Foundation ✅ (done)

Status of work completed so far:

- CI workflow (`ci.yml`): frontend build, fmt check, clippy `-D warnings`, tests.
- `.gitignore` covers build output, databases and graph output.
- Tests: 39 Rust tests at the end of Phase 1 (core 27, api 11, app 1). New this phase: filter (11), bypass (6), cache (4), login throttle (5). After 3-0: 47 (api 16, app 4).
- Security fixes: wide-open CORS removed (exposed `/api/public/me` to any website); login throttle (5 failures → 15 min lockout, HTTP 429).
- Error handling: 41 `map_err` sites in `routes.rs` now log the cause through `internal()`. Still discarding errors (to fix in 2d): `let _ =` at `routes.rs:263, 418, 436, 688, 712, 732` and `map_err(|_| CONFLICT)` at `routes.rs:685`.
- Docs: `CROSS_PLATFORM.md` matches the real Dockerfile; README recommends the env var over the CLI password flag.

**Exit criteria (met):** all gates green locally. Open security findings are tracked in Phase 3, not here.

---

## Phase 2 – Correctness & Reliability

**Lead:** Backend (2a, 2b, 2e), Storage & API (2c, 2d, 2f)

| # | Task | Team | Notes |
| :-- | :--- | :--- | :--- |
| 2a | Implement the allowlist decision from Phase 0 | Backend | Add tests for the chosen behaviour |
| 2b | DNS server integration tests: send real UDP queries to a test server and assert local DNS, block, cache and bypass answers | Backend | Existing `server.rs` tests do not open sockets, so real-UDP coverage is new. Use `--skip-initial-sync`. Reference: *Effective Software Testing* |
| 2c | Move blocking SQLite calls out of async handlers (`spawn_blocking`) | Storage & API | Routes call the DB about 31 times on the runtime thread. Also `spawn_logger` (`crates/api/src/db.rs:974`) runs synchronous SQLite inside a tokio task. Only `arp.rs:73` uses `spawn_blocking` today. Reference: *Rust Servers, Services, and Apps* ch. 10; *Concurrency in Action* |
| 2d | Typed `AppError` with `IntoResponse` and `From` conversions, replacing the `internal()` helper where it helps | Storage & API | Reference: *Rust Servers* ch. 5 |
| 2e | Upstream failover tests with a fake resolver (timeout, NXDOMAIN, failover order) | Backend | Failover loop is at `upstream.rs:174`; a loopback UDP round-trip test exists at `upstream.rs:427`. Extend, do not duplicate. |
| 2f | **Split database connections:** one writer connection (query logger and admin writes) plus a small pool of read-only connections | Storage & API | Today one `Mutex<Connection>` (`db.rs:99`) serializes the logger, the dashboard and every API call, so WAL's concurrent reads are never used. Do together with 2c, which touches the same call sites. |

**Exit criteria:** integration tests in CI; no blocking DB calls left in async handlers (grep-verified); dashboard reads no longer wait for the query logger (2f); `filter`/`bypass`/`cache` behaviour documented in tests.

**Review gate 2:** you review the allowlist behaviour and the error model.

---

## Phase 3 – Security Hardening

**Lead:** Security & QA, with Storage & API and Frontend

| # | Task | Team | Notes |
| :-- | :--- | :--- | :--- |
| 3-0 | ✅ **Done.** First-run admin setup requires a one-time token printed to the server log; wrong tokens count toward the per-IP lockout. `DNS_ADMIN_PASSWORD` applies only on first start; `--reset-admin-password` overwrites it and logs out all sessions. | Storage & API, Frontend | Covered by unit tests (`auth.rs`, `main.rs`), route tests (`routes.rs`), and an end-to-end run against the binary. |
| 3a | Apply the bypass MAC decision from Phase 0 | Storage & API | Client-supplied MAC is accepted unauthenticated when ARP fails (`routes.rs:510`). |
| 3i | Run the container as a non-root user | DevOps & Cross-Platform | No `USER` in `Dockerfile`, so the process runs as root. Needs a writable `/data` for the volume. |
| 3j | Stop trusting `X-Forwarded-For` / `X-Real-IP` unless the server is behind a configured proxy | Storage & API | `extract_client_ip` (`routes.rs:305`) trusts them whenever the peer is loopback. Login throttle and pending caps can be bypassed behind a local reverse proxy. |
| 3k | Reconcile base image versions | DevOps & Cross-Platform | Builder is `alpine:3.24`, runtime `alpine:3.20` (`Dockerfile:20, 40`). Confirm the musl binary runs on the runtime image (test in 5d). |
| 3b | Delete the `?token=` fallback in `ws_handler` (`routes.rs:1147`) and `WsQueryParams` | Storage & API | Frontend already uses the cookie (`AdminPanel.tsx:177`), so this is a small change. Tokens in URLs end up in logs. |
| 3c | Restrict `admin_test_upstream` so it can't be used to probe internal hosts beyond upstream testing | Storage & API | Admin-only, low severity |
| 3d | Password change flow and optional session revocation | Storage & API, Frontend | Today the password can only be reset via env or DB |
| 3e | Add a request-rate limit per IP to the public bypass-request endpoint | Storage & API | A cap of 3 pending requests per IP already exists (`routes.rs:502`). Only the request rate is missing. |
| 3f | Dependency audit: `cargo audit`, `npm audit`; fix or document each finding | Security & QA, DevOps | |
| 3g | Run the `security-review` skill on the branch and track its findings here | Security & QA | |
| 3h | Review what bypass requests and query logs store (IPs, MACs, device names) and minimise it | Storage & API | Privacy: LAN IPs and MACs; not yet checked |

**Exit criteria:** no open high or medium findings; `cargo audit` and `npm audit` clean or each exception documented.

**Review gate 3:** you review the security findings list and the accepted risks.

---

## Phase 4 – Frontend Quality

**Lead:** Frontend

| # | Task | Notes |
| :-- | :--- | :--- |
| 4a | Test setup (Vitest + Testing Library) | Start with `api.ts` and `AdminAuthView` |
| 4b | Split `AdminPanel.tsx` (1340 lines) and `SettingsTab.tsx` (757 lines) into focused components | Behaviour unchanged, covered by 4a tests first |
| 4c | Consistent error and loading states (for example the new 429 lockout message on login) | |
| 4d | Accessibility pass: labels, keyboard navigation, contrast in dark mode | |
| 4e | Check the bundle size (currently 233 kB JS) and lazy-load the admin panel | Keeps the user portal light |

**Exit criteria:** frontend tests run in CI; no component over ~500 lines; Lighthouse accessibility check on both views.

**Review gate 4:** you check the UI on your phone and in dark mode.

---

## Phase 5 – DevOps & Release

**Lead:** DevOps & Cross-Platform

| # | Task | Notes |
| :-- | :--- | :--- |
| 5a | Initialize git and push (Phase 0 decision) | Depends on your answer |
| 5b | Confirm CI is green on GitHub | First real run of `ci.yml` |
| 5c | Dry-run the release workflow with a pre-release tag (`v0.1.0-rc1`) | Check all six binaries and checksums |
| 5d | Verify the multi-arch Docker image (`linux/amd64`, `arm64`, `arm/v7`) | Buildx and QEMU locally or in CI |
| 5e | Test the systemd unit on a real Linux host or Raspberry Pi | `deploy/hushdns.service` |
| 5f | Tag `v0.1.0`, publish the release | |
| 5g | Trim the duplicated architecture text in `.gemini/skills/…/SKILL.md` (it repeats at lines 12 and 122) or generate it from the code | Prevents drift |

**Exit criteria:** `v0.1.0` published with binaries, checksums and a tested Docker image.

**Review gate 5:** you approve the release.

---

## Phase 6 – Operations & Performance

**Lead:** Backend (6a, 6b, 6e–6h), Storage & API (6c, 6d, 6i, 6j)

| # | Task | Notes |
| :-- | :--- | :--- |
| 6-0 | Prerequisite: add cache-hit and upstream-latency counters (none exist today) | Needed before 6a can measure anything |
| 6a | DNS latency and throughput baseline: `scripts/dnsbench.py` for per-answer latency, `dnsperf` for throughput, plus cache hit rate | Depends on 6-0 for hit rate. Set a baseline before optimizing |
| 6b | Batch query logging tuning (currently an async WAL batch logger) | Measure before changing |
| 6c | Database growth check: query-log size with 30-day pruning under load | Reference: *Learning SQL* (indexes) |
| 6d | Health endpoint and basic metrics (queries/s, cache hits, upstream latency) | Useful for Docker and systemd health checks |
| 6i | **Dashboard from hourly rollups:** the logger also updates a small table of per-hour totals (by status, top domains, top clients); the dashboard reads that instead of `query_logs` | The stats query (`db.rs:288`) has no time filter, and top-domain/top-client queries group over every row, i.e. up to 30 days of logs on every dashboard load, while holding the database lock. Measure first: dashboard response time with a synthetic log of e.g. 1.5 M rows. |
| 6j | Index and storage tuning, only if 6i's measurement still shows a need: composite `(status, domain)` index, integer timestamps instead of RFC 3339 text | Reference: *Learning SQL* (indexes) |

### Fast answers

The database is not on the DNS answer path (`server.rs` only sends a log event to a channel), so answer speed is decided by the cache and the upstream. First measurement (`scripts/dnsbench.py`, release build, macOS, loopback):

| Answer type | Median | p99 |
| :--- | ---: | ---: |
| Blocked (filter hit) | 0.04 ms | 0.2 ms |
| Cache hit | 0.03 ms | 0.2 ms |
| Cache miss, first upstream lookup (DoH) | 15–62 ms | – |

Cache misses are roughly 400–1,500× slower than everything else, so these tasks all aim at avoiding the wait for the upstream. Verify each one against the 6a baseline before and after.

| # | Task | Notes |
| :-- | :--- | :--- |
| 6e | **Prefetch:** refresh popular cache entries shortly before their TTL expires | Biggest gain for domains people use often (as in Unbound `prefetch`). Needs a hit counter per entry. |
| 6f | **Serve stale (RFC 8767):** answer from a just-expired entry immediately and refresh in the background | Bound the staleness (for example 1 day) and only serve stale when the upstream refresh is pending or failing. |
| 6g | **Race upstreams:** on a cache miss, query two upstreams in parallel and use the first answer | Today failover is sequential (`upstream.rs:174`). Costs extra upstream traffic; make it configurable. |
| 6h | **Keep the DoH connection warm:** check `reqwest` pool idle timeout and HTTP/2 keep-alive | The 62 ms first lookup included the TLS handshake; later lookups reused the connection at 15–17 ms. |

**Exit criteria:** a published baseline table; no regression against it in later changes; for 6e–6h, the measured share of answers that waited on the upstream goes down.

**Review gate 6:** you review the numbers before we tune anything.

---

## Phase 7 – Your Idea

Reserved for the idea you mentioned. We'll scope it at the review after Phase 5, so the release isn't blocked by it.

---

## Working agreement

- Each phase's work runs in the teams above. A team's tasks are small, reviewed one by one, and verified by the gates (fmt, clippy, tests, frontend build).
- The Security & QA role reviews every phase's changes before the review gate.
- Each review gate is a short written summary from me: what changed, what's verified, what's not, and the open decisions.
- Books for reference are indexed locally (`~/book-index/`). Team leads cite the relevant chapter when a task uses a pattern from one.

## Follow-ups (not blocking v0.1.0)

- ✅ **EDNS DO bit:** part of the cache key since issue #26; upstream queries are built from the question, not copied from the client.
- **Cached TTLs don't count down:** a cache hit returns the original TTL instead of the remaining one (pre-existing behaviour).
- **SERVFAIL ends failover:** a SERVFAIL from the first upstream is returned instead of trying the next one (pinned by a test; change if wanted).
- **`chrono` is flagged unmaintained** by RustSec (warning only, no vulnerability).
- **Needs GitHub / Linux:** first CI run, `v0.1.0-rc1` release dry run, Docker image build (incl. setcap and port 53 as non-root), systemd unit on a real host or Pi.

