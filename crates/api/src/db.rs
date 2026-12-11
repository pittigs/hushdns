use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use dns_blocker_core::bypass::ClientBypass;
use dns_blocker_core::local_dns::LocalDnsRecord;
use dns_blocker_core::server::{QueryEvent, QueryStatus};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tracing::{error, info};

pub const HAGEZI_PRO_PLUS_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredQuery {
    pub id: i64,
    pub timestamp: String,
    pub client_ip: String,
    pub client_mac: Option<String>,
    pub domain: String,
    pub query_type: String,
    pub status: String,
    pub upstream: Option<String>,
    pub latency_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientCount {
    pub client_ip: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineBucket {
    pub hour: String,
    pub total: i64,
    pub blocked: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub total_queries: i64,
    pub blocked_queries: i64,
    pub bypassed_queries: i64,
    pub cached_queries: i64,
    pub forwarded_queries: i64,
    pub local_queries: i64,
    pub error_queries: i64,
    pub block_rate: f64,
    pub avg_latency_ms: f64,
    pub top_blocked: Vec<DomainCount>,
    pub top_allowed: Vec<DomainCount>,
    pub top_clients: Vec<ClientCount>,
    pub timeline: Vec<TimelineBucket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: i64,
    pub domain: String,
    pub rule_type: String, // "block" or "allow"
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlocklistRecord {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub rule_count: i64,
    pub last_updated: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BypassRequest {
    pub id: i64,
    pub client_ip: String,
    pub client_mac: Option<String>,
    /// `true` only if `client_mac` came from the server's ARP table; a
    /// client-supplied MAC is unauthenticated and must be checked by the admin.
    pub mac_verified: bool,
    pub device_name: Option<String>,
    pub reason: Option<String>,
    pub duration_minutes: i64,
    pub status: String,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub admin_note: Option<String>,
}

/// Number of read-only connections opened next to the single writer.
const READER_POOL_SIZE: usize = 3;

/// SQLite access split into one writer and a small pool of read-only
/// connections. WAL mode lets the readers run while the batch query logger
/// (or an admin write) holds the writer, so dashboard reads never queue
/// behind log inserts.
///
/// All methods are synchronous and may block; async code must go through
/// [`Database::call`], which runs them on tokio's blocking thread pool.
#[derive(Clone)]
pub struct Database {
    pool: Arc<Pool>,
}

struct Pool {
    writer: Mutex<Connection>,
    /// Empty for in-memory databases: each `:memory:` connection would be a
    /// separate database, so reads fall back to the writer connection.
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
}

fn lock(m: &Mutex<Connection>) -> MutexGuard<'_, Connection> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn is_in_memory(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.is_empty() || s == ":memory:" || s.contains("mode=memory")
}

fn open_reader(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA query_only = ON;",
    )?;
    Ok(conn)
}

impl Database {
    /// Connection for writes (and for reads inside a write).
    fn writer(&self) -> MutexGuard<'_, Connection> {
        lock(&self.pool.writer)
    }

    /// A read-only connection: the first idle reader starting from a
    /// round-robin offset, otherwise wait for one. Falls back to the writer
    /// for in-memory databases.
    fn reader(&self) -> MutexGuard<'_, Connection> {
        let readers = &self.pool.readers;
        if readers.is_empty() {
            return self.writer();
        }
        let start = self.pool.next_reader.fetch_add(1, Ordering::Relaxed);
        for i in 0..readers.len() {
            match readers[(start + i) % readers.len()].try_lock() {
                Ok(guard) => return guard,
                Err(std::sync::TryLockError::Poisoned(e)) => return e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
        }
        lock(&readers[start % readers.len()])
    }

    /// Run blocking database work on tokio's blocking pool so async
    /// handlers never stall a runtime worker thread on SQLite.
    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Database) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .map_err(|e| anyhow::anyhow!("database task failed: {e}"))?
    }

    /// Trivial read used by the health check.
    pub fn ping(&self) -> Result<()> {
        let one: i64 = self.reader().query_row("SELECT 1", [], |r| r.get(0))?;
        anyhow::ensure!(one == 1, "unexpected ping result");
        Ok(())
    }

    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open(path)?;

        // High-concurrency SQLite settings
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                client_mac TEXT,
                domain TEXT NOT NULL,
                query_type TEXT NOT NULL,
                status TEXT NOT NULL,
                upstream TEXT,
                latency_ms REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_query_logs_status ON query_logs(status);
            CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs(domain);

            CREATE TABLE IF NOT EXISTS custom_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                rule_type TEXT NOT NULL CHECK(rule_type IN ('block', 'allow')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blocklists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                rule_count INTEGER NOT NULL DEFAULT 0,
                last_updated TEXT
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS client_bypasses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT,
                client_mac TEXT,
                device_name TEXT,
                reason TEXT,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS bypass_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                client_mac TEXT,
                device_name TEXT,
                reason TEXT,
                duration_minutes INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected')) DEFAULT 'pending',
                created_at TEXT NOT NULL,
                decided_at TEXT,
                admin_note TEXT,
                mac_verified INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS local_dns_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                record_type TEXT NOT NULL CHECK(record_type IN ('A', 'AAAA')),
                value TEXT NOT NULL,
                ttl INTEGER NOT NULL DEFAULT 300,
                created_at TEXT NOT NULL,
                UNIQUE(domain, record_type)
            );
            ",
        )?;

        // Safe migration for existing databases lacking client_mac in query_logs
        if !table_has_column(&conn, "query_logs", "client_mac")? {
            conn.execute("ALTER TABLE query_logs ADD COLUMN client_mac TEXT", [])?;
            info!("Migrated query_logs table to include client_mac");
        }

        // Existing bypass_requests rows predate MAC provenance tracking; their
        // origin is unknown, so they default to unverified.
        if !table_has_column(&conn, "bypass_requests", "mac_verified")? {
            conn.execute(
                "ALTER TABLE bypass_requests ADD COLUMN mac_verified INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
            info!("Migrated bypass_requests table to include mac_verified");
        }

        // Remove legacy default blocklists if present (while preserving custom user-added URLs)
        conn.execute(
            "DELETE FROM blocklists WHERE url IN (?1, ?2, ?3)",
            params![
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                "https://adaway.org/hosts.txt",
                "https://small.oisd.nl/domainswild2",
            ],
        )?;

        // Seed default blocklist with ONLY HaGeZi Multi PRO++ (Standard) enabled
        let list_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM blocklists", [], |r| r.get(0))?;
        conn.execute(
            "INSERT OR IGNORE INTO blocklists (name, url, enabled) VALUES (?1, ?2, ?3)",
            params!["HaGeZi Multi PRO++ (Standard)", HAGEZI_PRO_PLUS_URL, 1],
        )?;
        if list_count == 0 {
            info!("Seeded default blocklist into SQLite (HaGeZi Multi PRO++ enabled)");
        }

        let readers = if is_in_memory(path) {
            Vec::new()
        } else {
            (0..READER_POOL_SIZE)
                .map(|_| open_reader(path).map(Mutex::new))
                .collect::<Result<Vec<_>>>()?
        };

        Ok(Self {
            pool: Arc::new(Pool {
                writer: Mutex::new(conn),
                readers,
                next_reader: AtomicUsize::new(0),
            }),
        })
    }

    pub fn insert_queries(&self, events: &[QueryEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut conn = self.writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO query_logs (timestamp, client_ip, client_mac, domain, query_type, status, upstream, latency_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for ev in events {
                let status_str = match ev.status {
                    QueryStatus::Blocked => "blocked",
                    QueryStatus::Bypassed => "bypassed",
                    QueryStatus::Cached => "cached",
                    QueryStatus::Forwarded => "forwarded",
                    QueryStatus::Local => "local",
                    QueryStatus::Error => "error",
                };
                stmt.execute(params![
                    ev.timestamp.to_rfc3339(),
                    ev.client_ip,
                    ev.client_mac,
                    ev.domain,
                    ev.query_type,
                    status_str,
                    ev.upstream,
                    ev.latency_ms,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_stats(&self) -> Result<StatsSnapshot> {
        let conn = self.reader();

        let (total, blocked, bypassed, cached, forwarded, local, error, avg_latency): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            f64,
        ) = conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'bypassed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'cached' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'forwarded' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'local' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0),
                COALESCE(AVG(latency_ms), 0.0)
             FROM query_logs",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )?;

        let block_rate = if total > 0 {
            (blocked as f64 / total as f64) * 100.0
        } else {
            0.0
        };

        let mut top_blocked = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT domain, COUNT(*) as c FROM query_logs
                 WHERE status = 'blocked'
                 GROUP BY domain ORDER BY c DESC LIMIT 10",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(DomainCount {
                    domain: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            for r in rows.flatten() {
                top_blocked.push(r);
            }
        }

        let mut top_allowed = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT domain, COUNT(*) as c FROM query_logs
                 WHERE status IN ('cached', 'forwarded', 'bypassed')
                 GROUP BY domain ORDER BY c DESC LIMIT 10",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(DomainCount {
                    domain: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            for r in rows.flatten() {
                top_allowed.push(r);
            }
        }

        let mut top_clients = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT client_ip, COUNT(*) as c FROM query_logs
                 GROUP BY client_ip ORDER BY c DESC LIMIT 10",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ClientCount {
                    client_ip: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            for r in rows.flatten() {
                top_clients.push(r);
            }
        }

        // Build complete 24-hour timeline so empty hours appear cleanly
        let now = Utc::now();
        let cutoff = (now - Duration::hours(24)).to_rfc3339();
        let mut bucket_map: HashMap<String, (i64, i64)> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT
                    substr(timestamp, 1, 13) || ':00' as hour_bucket,
                    COUNT(*) as total,
                    SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) as blocked
                 FROM query_logs
                 WHERE timestamp >= ?1
                 GROUP BY hour_bucket",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for r in rows.flatten() {
                bucket_map.insert(r.0, (r.1, r.2));
            }
        }

        let mut timeline = Vec::with_capacity(24);
        for offset in 0..24 {
            let hour_key = (now - Duration::hours(23 - offset))
                .format("%Y-%m-%dT%H:00")
                .to_string();
            let (h_total, h_blocked) = bucket_map.get(&hour_key).copied().unwrap_or((0, 0));
            timeline.push(TimelineBucket {
                hour: hour_key,
                total: h_total,
                blocked: h_blocked,
            });
        }

        Ok(StatsSnapshot {
            total_queries: total,
            blocked_queries: blocked,
            bypassed_queries: bypassed,
            cached_queries: cached,
            forwarded_queries: forwarded,
            local_queries: local,
            error_queries: error,
            block_rate,
            avg_latency_ms: avg_latency,
            top_blocked,
            top_allowed,
            top_clients,
            timeline,
        })
    }

    pub fn get_queries(
        &self,
        limit: usize,
        search: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<StoredQuery>> {
        let conn = self.reader();
        let search_pattern = search
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!("%{}%", s.trim().to_ascii_lowercase()));
        let status_filter = status.filter(|s| !s.trim().is_empty() && *s != "all");

        let mut sql = String::from(
            "SELECT id, timestamp, client_ip, client_mac, domain, query_type, status, upstream, latency_ms
             FROM query_logs WHERE 1=1",
        );

        let mut bind_vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(pat) = search_pattern {
            sql.push_str(
                " AND (LOWER(domain) LIKE ? OR client_ip LIKE ? OR LOWER(COALESCE(client_mac, '')) LIKE ?)",
            );
            bind_vals.push(Box::new(pat.clone()));
            bind_vals.push(Box::new(pat.clone()));
            bind_vals.push(Box::new(pat));
        }
        if let Some(st) = status_filter {
            sql.push_str(" AND status = ?");
            bind_vals.push(Box::new(st.to_string()));
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        bind_vals.push(Box::new(limit.min(500) as i64));

        let params_refs: Vec<&dyn rusqlite::ToSql> = bind_vals.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_refs.as_slice(), |r| {
            Ok(StoredQuery {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                client_ip: r.get(2)?,
                client_mac: r.get(3)?,
                domain: r.get(4)?,
                query_type: r.get(5)?,
                status: r.get(6)?,
                upstream: r.get(7)?,
                latency_ms: r.get(8)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_rules(&self) -> Result<Vec<CustomRule>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, domain, rule_type, created_at FROM custom_rules ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CustomRule {
                id: r.get(0)?,
                domain: r.get(1)?,
                rule_type: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_rule(&self, domain: &str, rule_type: &str) -> Result<()> {
        let conn = self.writer();
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        conn.execute(
            "INSERT INTO custom_rules (domain, rule_type, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(domain) DO UPDATE SET rule_type = excluded.rule_type, created_at = excluded.created_at",
            params![clean, rule_type, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, domain: &str) -> Result<()> {
        let conn = self.writer();
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        conn.execute("DELETE FROM custom_rules WHERE domain = ?1", params![clean])?;
        Ok(())
    }

    pub fn list_blocklists(&self) -> Result<Vec<BlocklistRecord>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, name, url, enabled, rule_count, last_updated FROM blocklists ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let enabled_int: i64 = r.get(3)?;
            Ok(BlocklistRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                url: r.get(2)?,
                enabled: enabled_int != 0,
                rule_count: r.get(4)?,
                last_updated: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn add_blocklist(&self, name: &str, url: &str) -> Result<i64> {
        let conn = self.writer();
        conn.execute(
            "INSERT INTO blocklists (name, url, enabled) VALUES (?1, ?2, 1)",
            params![name.trim(), url.trim()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_blocklist_count(&self, id: i64, count: usize) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "UPDATE blocklists SET rule_count = ?1, last_updated = ?2 WHERE id = ?3",
            params![count as i64, Utc::now().to_rfc3339(), id],
        )?;
        Ok(())
    }

    pub fn toggle_blocklist(&self, id: i64, enabled: bool) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "UPDATE blocklists SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        )?;
        Ok(())
    }

    pub fn delete_blocklist(&self, id: i64) -> Result<()> {
        let conn = self.writer();
        conn.execute("DELETE FROM blocklists WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Settings & Admin Auth Sessions ---

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.reader();
        let val = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_upstreams_setting(&self) -> Result<Option<Vec<String>>> {
        match self.get_setting("upstreams_json")? {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    pub fn set_upstreams_setting(&self, upstreams: &[String]) -> Result<()> {
        let json = serde_json::to_string(upstreams)?;
        self.set_setting("upstreams_json", &json)
    }

    pub fn create_session(&self, token: &str, ttl_hours: i64) -> Result<()> {
        let conn = self.writer();
        let now = Utc::now();
        let expires = now + Duration::hours(ttl_hours);
        conn.execute(
            "INSERT INTO admin_sessions (token, created_at, expires_at) VALUES (?1, ?2, ?3)",
            params![token, now.to_rfc3339(), expires.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn validate_session(&self, token: &str) -> Result<bool> {
        let expires_str: Option<String> = self
            .reader()
            .query_row(
                "SELECT expires_at FROM admin_sessions WHERE token = ?1",
                params![token],
                |r| r.get(0),
            )
            .optional()?;

        let Some(exp_s) = expires_str else {
            return Ok(false);
        };
        let Ok(exp) = DateTime::parse_from_rfc3339(&exp_s) else {
            return Ok(false);
        };
        if exp.with_timezone(&Utc) > Utc::now() {
            Ok(true)
        } else {
            self.delete_session(token)?;
            Ok(false)
        }
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "DELETE FROM admin_sessions WHERE token = ?1",
            params![token],
        )?;
        Ok(())
    }

    pub fn prune_expired_sessions(&self) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "DELETE FROM admin_sessions WHERE expires_at <= ?1",
            params![Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Log out every admin session (used after an explicit password reset).
    pub fn delete_all_sessions(&self) -> Result<usize> {
        let conn = self.writer();
        Ok(conn.execute("DELETE FROM admin_sessions", [])?)
    }

    /// Replace the admin password hash and log out every session in one
    /// transaction. Returns the number of revoked sessions.
    pub fn replace_admin_password(&self, hash: &str) -> Result<usize> {
        let mut conn = self.writer();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('admin_password_hash', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![hash],
        )?;
        let revoked = tx.execute("DELETE FROM admin_sessions", [])?;
        tx.commit()?;
        Ok(revoked)
    }

    // --- Client Bypasses ---

    pub fn list_active_bypasses(&self) -> Result<Vec<ClientBypass>> {
        let conn = self.reader();
        let now = Utc::now();
        let mut stmt = conn.prepare(
            "SELECT id, client_ip, client_mac, device_name, reason, created_by, created_at, expires_at
             FROM client_bypasses
             WHERE revoked = 0
             ORDER BY id DESC",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows.flatten() {
            let created_at = DateTime::parse_from_rfc3339(&row.6)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or(now);
            let expires_at = row
                .7
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));

            if expires_at.map(|e| e > now).unwrap_or(true) {
                out.push(ClientBypass {
                    id: row.0,
                    client_ip: row.1,
                    client_mac: row.2,
                    device_name: row.3,
                    reason: row.4,
                    created_by: row.5,
                    created_at,
                    expires_at,
                });
            }
        }
        Ok(out)
    }

    pub fn create_bypass(
        &self,
        client_ip: Option<&str>,
        client_mac: Option<&str>,
        device_name: Option<&str>,
        reason: Option<&str>,
        created_by: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<ClientBypass> {
        let conn = self.writer();
        let now = Utc::now();
        let exp_str = expires_at.map(|dt| dt.to_rfc3339());
        conn.execute(
            "INSERT INTO client_bypasses (client_ip, client_mac, device_name, reason, created_by, created_at, expires_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            params![
                client_ip,
                client_mac,
                device_name,
                reason,
                created_by,
                now.to_rfc3339(),
                exp_str,
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(ClientBypass {
            id,
            client_ip: client_ip.map(str::to_string),
            client_mac: client_mac.map(str::to_string),
            device_name: device_name.map(str::to_string),
            reason: reason.map(str::to_string),
            created_by: created_by.to_string(),
            created_at: now,
            expires_at,
        })
    }

    pub fn revoke_bypass(&self, id: i64) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "UPDATE client_bypasses SET revoked = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    // --- Bypass Requests ---

    pub fn create_bypass_request(
        &self,
        client_ip: &str,
        client_mac: Option<&str>,
        mac_verified: bool,
        device_name: Option<&str>,
        reason: Option<&str>,
        duration_minutes: i64,
    ) -> Result<BypassRequest> {
        let conn = self.writer();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO bypass_requests (client_ip, client_mac, device_name, reason, duration_minutes, status, created_at, mac_verified)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![client_ip, client_mac, device_name, reason, duration_minutes, now, mac_verified && client_mac.is_some()],
        )?;
        let id = conn.last_insert_rowid();
        Ok(BypassRequest {
            id,
            client_ip: client_ip.to_string(),
            client_mac: client_mac.map(str::to_string),
            mac_verified: mac_verified && client_mac.is_some(),
            device_name: device_name.map(str::to_string),
            reason: reason.map(str::to_string),
            duration_minutes,
            status: "pending".to_string(),
            created_at: now,
            decided_at: None,
            admin_note: None,
        })
    }

    pub fn count_pending_requests_for_ip(&self, client_ip: &str) -> Result<i64> {
        let conn = self.reader();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM bypass_requests WHERE client_ip = ?1 AND status = 'pending'",
            params![client_ip],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    pub fn count_pending_requests(&self) -> Result<i64> {
        let conn = self.reader();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM bypass_requests WHERE status = 'pending'",
            [],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    pub fn list_bypass_requests_for_client(
        &self,
        client_ip: &str,
        client_mac: Option<&str>,
    ) -> Result<Vec<BypassRequest>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, client_ip, client_mac, device_name, reason, duration_minutes, status, created_at, decided_at, admin_note, mac_verified
             FROM bypass_requests
             WHERE client_ip = ?1 OR (?2 IS NOT NULL AND client_mac = ?2)
             ORDER BY id DESC LIMIT 20",
        )?;
        let rows = stmt.query_map(params![client_ip, client_mac], map_bypass_request)?;
        let mut out = Vec::new();
        for r in rows.flatten() {
            out.push(r);
        }
        Ok(out)
    }

    pub fn list_all_bypass_requests(&self) -> Result<Vec<BypassRequest>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, client_ip, client_mac, device_name, reason, duration_minutes, status, created_at, decided_at, admin_note, mac_verified
             FROM bypass_requests
             ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
             LIMIT 100",
        )?;
        let rows = stmt.query_map([], map_bypass_request)?;
        let mut out = Vec::new();
        for r in rows.flatten() {
            out.push(r);
        }
        Ok(out)
    }

    pub fn get_bypass_request(&self, id: i64) -> Result<Option<BypassRequest>> {
        let conn = self.reader();
        let req = conn
            .query_row(
                "SELECT id, client_ip, client_mac, device_name, reason, duration_minutes, status, created_at, decided_at, admin_note, mac_verified
                 FROM bypass_requests WHERE id = ?1",
                params![id],
                map_bypass_request,
            )
            .optional()?;
        Ok(req)
    }

    pub fn decide_bypass_request(
        &self,
        id: i64,
        status: &str,
        admin_note: Option<&str>,
    ) -> Result<()> {
        let conn = self.writer();
        conn.execute(
            "UPDATE bypass_requests SET status = ?1, decided_at = ?2, admin_note = ?3 WHERE id = ?4",
            params![status, Utc::now().to_rfc3339(), admin_note, id],
        )?;
        Ok(())
    }

    pub fn list_recent_clients(&self) -> Result<Vec<(String, Option<String>, i64)>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT client_ip, MAX(client_mac) as mac, COUNT(*) as cnt
             FROM query_logs
             GROUP BY client_ip
             ORDER BY cnt DESC
             LIMIT 100",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows.flatten() {
            out.push(r);
        }
        Ok(out)
    }

    // --- Local DNS Records ---

    pub fn list_local_dns(&self) -> Result<Vec<LocalDnsRecord>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, domain, record_type, value, ttl, created_at
             FROM local_dns_records
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], map_local_dns_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_local_dns(
        &self,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<LocalDnsRecord> {
        let conn = self.writer();
        let clean_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let clean_type = record_type.trim().to_ascii_uppercase();
        let clean_value = value.trim().to_string();
        let clean_ttl = ttl.clamp(10, 86400);
        let now = Utc::now().to_rfc3339();

        conn.execute(
            "INSERT INTO local_dns_records (domain, record_type, value, ttl, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(domain, record_type) DO UPDATE SET
                 value = excluded.value,
                 ttl = excluded.ttl,
                 created_at = excluded.created_at",
            params![clean_domain, clean_type, clean_value, clean_ttl as i64, now],
        )?;

        let record = conn.query_row(
            "SELECT id, domain, record_type, value, ttl, created_at
             FROM local_dns_records
             WHERE domain = ?1 AND record_type = ?2",
            params![clean_domain, clean_type],
            map_local_dns_record,
        )?;
        Ok(record)
    }

    pub fn delete_local_dns(&self, id: i64) -> Result<()> {
        let conn = self.writer();
        conn.execute("DELETE FROM local_dns_records WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn prune_old_queries(&self, days: i64) -> Result<usize> {
        let cutoff = (Utc::now() - Duration::days(days.max(0))).to_rfc3339();
        let conn = self.writer();
        let deleted = conn.execute(
            "DELETE FROM query_logs WHERE timestamp < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    /// Privacy retention for bypass data: deletes bypass requests whose last
    /// activity (decision, or creation if never decided) is older than
    /// `days`, and client bypasses that are revoked or expired and older
    /// than `days`. Active bypasses are never touched.
    /// Returns `(requests_deleted, bypasses_deleted)`.
    pub fn prune_old_bypass_data(&self, days: i64) -> Result<(usize, usize)> {
        let cutoff = (Utc::now() - Duration::days(days.max(0))).to_rfc3339();
        let mut conn = self.writer();
        let tx = conn.transaction()?;
        let requests = tx.execute(
            "DELETE FROM bypass_requests WHERE COALESCE(decided_at, created_at) < ?1",
            params![cutoff],
        )?;
        let bypasses = tx.execute(
            "DELETE FROM client_bypasses
             WHERE (expires_at IS NOT NULL AND expires_at < ?1)
                OR (revoked = 1 AND created_at < ?1)",
            params![cutoff],
        )?;
        tx.commit()?;
        Ok((requests, bypasses))
    }

    /// Write the buffered events on the blocking pool (writer connection only,
    /// so concurrent dashboard reads are unaffected).
    async fn flush_batch(&self, buffer: &mut Vec<QueryEvent>) {
        if buffer.is_empty() {
            return;
        }
        let batch = std::mem::replace(buffer, Vec::with_capacity(64));
        let n = batch.len();
        if let Err(e) = self.call(move |db| db.insert_queries(&batch)).await {
            error!("Failed to write {n} query log entries: {e:#}");
        }
    }

    /// Spawn a background worker that batches QueryEvents into SQLite so DNS never blocks.
    pub fn spawn_logger(
        self,
        mut rx: tokio::sync::broadcast::Receiver<QueryEvent>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut buffer: Vec<QueryEvent> = Vec::with_capacity(64);
            let mut flush_interval = tokio::time::interval(std::time::Duration::from_millis(500));

            loop {
                tokio::select! {
                    res = rx.recv() => {
                        match res {
                            Ok(ev) => {
                                buffer.push(ev);
                                if buffer.len() >= 64 {
                                    self.flush_batch(&mut buffer).await;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                error!("Query logger lagged by {} events", n);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                self.flush_batch(&mut buffer).await;
                                break;
                            }
                        }
                    }
                    _ = flush_interval.tick() => {
                        self.flush_batch(&mut buffer).await;
                    }
                }
            }
        })
    }
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for col in cols {
        if col? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn map_bypass_request(r: &rusqlite::Row<'_>) -> rusqlite::Result<BypassRequest> {
    Ok(BypassRequest {
        id: r.get(0)?,
        client_ip: r.get(1)?,
        client_mac: r.get(2)?,
        device_name: r.get(3)?,
        reason: r.get(4)?,
        duration_minutes: r.get(5)?,
        status: r.get(6)?,
        created_at: r.get(7)?,
        decided_at: r.get(8)?,
        admin_note: r.get(9)?,
        mac_verified: r.get::<_, i64>(10)? != 0,
    })
}

fn map_local_dns_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<LocalDnsRecord> {
    let ttl_raw: i64 = r.get(4)?;
    Ok(LocalDnsRecord {
        id: r.get(0)?,
        domain: r.get(1)?,
        record_type: r.get(2)?,
        value: r.get(3)?,
        ttl: ttl_raw.clamp(10, 86400) as u32,
        created_at: r.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_db_path(label: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "dns_blocker_db_{}_{}_{}.db",
            label,
            std::process::id(),
            n
        ))
    }

    fn cleanup_db_files(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn test_file_db_opens_reader_pool_memory_db_does_not() {
        let path = temp_db_path("pool_size");
        cleanup_db_files(&path);
        let db = Database::open(&path).unwrap();
        assert_eq!(db.pool.readers.len(), READER_POOL_SIZE);
        drop(db);
        cleanup_db_files(&path);

        let mem = Database::open(":memory:").unwrap();
        assert!(mem.pool.readers.is_empty());
        // Reads and writes share the single in-memory connection
        mem.set_setting("k", "v").unwrap();
        assert_eq!(mem.get_setting("k").unwrap().as_deref(), Some("v"));
    }

    #[test]
    fn test_reads_do_not_wait_for_writer() {
        let path = temp_db_path("concurrent_reads");
        cleanup_db_files(&path);
        let db = Database::open(&path).unwrap();
        db.set_setting("k", "v").unwrap();

        // Simulate the query logger holding the writer inside a transaction
        let mut writer = db.writer();
        let tx = writer.transaction().unwrap();
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('uncommitted', 'x')",
            [],
        )
        .unwrap();

        let reader_db = db.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let v = reader_db.get_setting("k").unwrap();
            let uncommitted = reader_db.get_setting("uncommitted").unwrap();
            let stats = reader_db.get_stats().unwrap();
            done_tx.send((v, uncommitted, stats.total_queries)).unwrap();
        });
        let (v, uncommitted, total) = done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader blocked behind the writer");
        assert_eq!(v.as_deref(), Some("v"));
        assert_eq!(uncommitted, None, "readers must not see uncommitted data");
        assert_eq!(total, 0);

        tx.commit().unwrap();
        drop(writer);
        assert_eq!(
            db.get_setting("uncommitted").unwrap().as_deref(),
            Some("x"),
            "committed writes are visible to readers"
        );
        drop(db);
        cleanup_db_files(&path);
    }

    #[test]
    fn test_reader_connections_are_read_only() {
        let path = temp_db_path("read_only");
        cleanup_db_files(&path);
        let db = Database::open(&path).unwrap();
        let err = db
            .reader()
            .execute("INSERT INTO settings (key, value) VALUES ('a', 'b')", []);
        assert!(err.is_err());
        drop(db);
        cleanup_db_files(&path);
    }

    #[tokio::test]
    async fn test_call_runs_on_blocking_pool() {
        let db = Database::open(":memory:").unwrap();
        db.call(|db| db.set_setting("k", "v")).await.unwrap();
        let v = db.call(|db| db.get_setting("k")).await.unwrap();
        assert_eq!(v.as_deref(), Some("v"));
    }

    #[test]
    fn test_bypass_request_mac_verified_roundtrip() {
        let db = Database::open(":memory:").unwrap();
        let arp = db
            .create_bypass_request("10.0.0.5", Some("aa:bb:cc:dd:ee:ff"), true, None, None, 30)
            .unwrap();
        let user = db
            .create_bypass_request("10.0.0.6", Some("11:22:33:44:55:66"), false, None, None, 30)
            .unwrap();
        // "verified" without any MAC is meaningless and stored as false
        let none = db
            .create_bypass_request("10.0.0.7", None, true, None, None, 30)
            .unwrap();
        assert!(arp.mac_verified);
        assert!(!user.mac_verified);
        assert!(!none.mac_verified);

        assert!(db.get_bypass_request(arp.id).unwrap().unwrap().mac_verified);
        assert!(
            !db.get_bypass_request(user.id)
                .unwrap()
                .unwrap()
                .mac_verified
        );
        let all = db.list_all_bypass_requests().unwrap();
        assert_eq!(all.iter().filter(|r| r.mac_verified).count(), 1);
        let mine = db
            .list_bypass_requests_for_client("10.0.0.5", None)
            .unwrap();
        assert!(mine[0].mac_verified);
    }

    #[test]
    fn test_migration_adds_mac_verified_defaulting_to_false() {
        let path = temp_db_path("mac_verified_migration");
        cleanup_db_files(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE bypass_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_ip TEXT NOT NULL,
                    client_mac TEXT,
                    device_name TEXT,
                    reason TEXT,
                    duration_minutes INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    decided_at TEXT,
                    admin_note TEXT
                );
                INSERT INTO bypass_requests (client_ip, client_mac, duration_minutes, created_at)
                VALUES ('10.0.0.9', 'aa:bb:cc:dd:ee:ff', 30, '2026-01-01T00:00:00+00:00');",
            )
            .unwrap();
        }
        let db = Database::open(&path).unwrap();
        let reqs = db.list_all_bypass_requests().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].client_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert!(!reqs[0].mac_verified);
        drop(db);
        // Re-opening must not try to add the column twice
        Database::open(&path).unwrap();
        cleanup_db_files(&path);
    }

    #[test]
    fn test_prune_old_bypass_data_keeps_recent_and_active() {
        let db = Database::open(":memory:").unwrap();
        let old = (Utc::now() - Duration::days(40)).to_rfc3339();
        let recent = (Utc::now() - Duration::days(2)).to_rfc3339();
        let future = (Utc::now() + Duration::days(400)).to_rfc3339();
        {
            let conn = db.writer();
            conn.execute_batch(&format!(
                "INSERT INTO bypass_requests (client_ip, duration_minutes, status, created_at, decided_at)
                 VALUES ('10.0.0.1', 30, 'rejected', '{old}', '{old}'),   -- old decided: pruned
                        ('10.0.0.2', 30, 'approved', '{old}', '{recent}'),-- decided recently: kept
                        ('10.0.0.3', 30, 'pending',  '{old}', NULL),      -- stale pending: pruned
                        ('10.0.0.4', 30, 'pending',  '{recent}', NULL);   -- kept
                 INSERT INTO client_bypasses (client_ip, created_by, created_at, expires_at, revoked)
                 VALUES ('10.0.0.1', 'admin', '{old}', '{old}', 0),       -- long expired: pruned
                        ('10.0.0.2', 'admin', '{old}', NULL, 1),          -- revoked long ago: pruned
                        ('10.0.0.3', 'admin', '{old}', NULL, 0),          -- permanent active: kept
                        ('10.0.0.4', 'admin', '{old}', '{future}', 0),    -- still active: kept
                        ('10.0.0.5', 'admin', '{recent}', '{recent}', 0); -- recently expired: kept"
            ))
            .unwrap();
        }
        assert_eq!(db.prune_old_bypass_data(30).unwrap(), (2, 2));
        let ips: Vec<String> = db
            .list_all_bypass_requests()
            .unwrap()
            .into_iter()
            .map(|r| r.client_ip)
            .collect();
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"10.0.0.2".to_string()));
        assert!(ips.contains(&"10.0.0.4".to_string()));
        assert_eq!(db.list_active_bypasses().unwrap().len(), 2);
    }

    #[test]
    fn test_fresh_blocklist_seed_only_hagezi() {
        let db = Database::open(":memory:").unwrap();
        let lists = db.list_blocklists().unwrap();
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].name, "HaGeZi Multi PRO++ (Standard)");
        assert_eq!(lists[0].url, HAGEZI_PRO_PLUS_URL);
        assert!(lists[0].enabled);
    }

    #[test]
    fn test_existing_db_removes_legacy_blocklists_preserves_custom() {
        let path = temp_db_path("legacy_cleanup");
        cleanup_db_files(&path);

        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE blocklists (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    rule_count INTEGER NOT NULL DEFAULT 0,
                    last_updated TEXT
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blocklists (name, url, enabled) VALUES (?1, ?2, ?3)",
                params![
                    "StevenBlack",
                    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                    1
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blocklists (name, url, enabled) VALUES (?1, ?2, ?3)",
                params!["AdAway", "https://adaway.org/hosts.txt", 0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blocklists (name, url, enabled) VALUES (?1, ?2, ?3)",
                params!["OISD", "https://small.oisd.nl/domainswild2", 0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blocklists (name, url, enabled) VALUES (?1, ?2, ?3)",
                params!["Custom List", "https://example.com/custom.txt", 1],
            )
            .unwrap();
        }

        let db = Database::open(&path).unwrap();
        let lists = db.list_blocklists().unwrap();
        let urls: Vec<&str> = lists.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(lists.len(), 2);
        assert!(urls.contains(&"https://example.com/custom.txt"));
        assert!(urls.contains(&HAGEZI_PRO_PLUS_URL));

        drop(db);
        cleanup_db_files(&path);
    }

    #[test]
    fn test_local_dns_crud_and_stats_and_prune() {
        let db = Database::open(":memory:").unwrap();

        let created = db
            .upsert_local_dns("NAS.local.", "a", "192.168.1.10", 5)
            .unwrap();
        assert_eq!(created.domain, "nas.local");
        assert_eq!(created.record_type, "A");
        assert_eq!(created.ttl, 10); // clamped lower bound

        let updated = db
            .upsert_local_dns("nas.local", "A", "192.168.1.20", 100_000)
            .unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.value, "192.168.1.20");
        assert_eq!(updated.ttl, 86400); // clamped upper bound

        let list = db.list_local_dns().unwrap();
        assert_eq!(list.len(), 1);

        db.delete_local_dns(created.id).unwrap();
        assert!(db.list_local_dns().unwrap().is_empty());

        let old_ts = Utc::now() - Duration::days(35);
        let new_ts = Utc::now();
        db.insert_queries(&[
            QueryEvent {
                timestamp: old_ts,
                client_ip: "127.0.0.1".into(),
                client_mac: None,
                domain: "nas.local".into(),
                query_type: "A".into(),
                status: QueryStatus::Local,
                upstream: Some("local-dns".into()),
                latency_ms: 0.2,
            },
            QueryEvent {
                timestamp: new_ts,
                client_ip: "127.0.0.1".into(),
                client_mac: None,
                domain: "fail.example".into(),
                query_type: "A".into(),
                status: QueryStatus::Error,
                upstream: None,
                latency_ms: 5.0,
            },
        ])
        .unwrap();

        let stats = db.get_stats().unwrap();
        assert_eq!(stats.total_queries, 2);
        assert_eq!(stats.local_queries, 1);
        assert_eq!(stats.error_queries, 1);

        let pruned = db.prune_old_queries(30).unwrap();
        assert_eq!(pruned, 1);
        let stats_after = db.get_stats().unwrap();
        assert_eq!(stats_after.total_queries, 1);
        assert_eq!(stats_after.local_queries, 0);
        assert_eq!(stats_after.error_queries, 1);
    }
}
