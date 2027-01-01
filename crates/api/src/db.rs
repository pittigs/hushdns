use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use hushdns_core::bypass::ClientBypass;
use hushdns_core::local_dns::LocalDnsRecord;
use hushdns_core::server::{QueryEvent, QueryStatus};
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

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |r| r.get(0),
    )?)
}

/// Enter the default blocklist into a new database. Runs once per database
/// (`user_version` 1); afterwards the lists belong to the admin.
fn seed_blocklists(conn: &mut Connection, is_new: bool) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version >= 1 {
        return Ok(());
    }
    let tx = conn.transaction()?;
    // Before version 1, every start removed the former default lists and
    // added HaGeZi. If HaGeZi is there, that already happened; what is in the
    // table now was chosen by the admin.
    let migrated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocklists WHERE url = ?1)",
        params![HAGEZI_PRO_PLUS_URL],
        |r| r.get(0),
    )?;
    let mut seed = is_new;
    if !migrated {
        let removed = tx.execute(
            "DELETE FROM blocklists WHERE url IN (?1, ?2, ?3)",
            params![
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                "https://adaway.org/hosts.txt",
                "https://small.oisd.nl/domainswild2",
            ],
        )?;
        seed |= removed > 0;
    }
    if seed {
        tx.execute(
            "INSERT OR IGNORE INTO blocklists (name, url, enabled) VALUES (?1, ?2, 1)",
            params!["HaGeZi Multi PRO++ (Standard)", HAGEZI_PRO_PLUS_URL],
        )?;
        info!("Seeded default blocklist into SQLite (HaGeZi Multi PRO++ enabled)");
    }
    tx.pragma_update(None, "user_version", 1)?;
    tx.commit()?;
    Ok(())
}

/// Insert an active bypass on `conn` (the writer or a transaction on it).
fn insert_bypass(
    conn: &Connection,
    client_ip: Option<&str>,
    client_mac: Option<&str>,
    device_name: Option<&str>,
    reason: Option<&str>,
    created_by: &str,
    expires_at: Option<DateTime<Utc>>,
) -> Result<ClientBypass> {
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
        let mut conn = Connection::open(path)?;
        let is_new = !has_table(&conn, "blocklists")?;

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

        migrate_rollups(&mut conn)?;
        migrate_session_token_hashes(&mut conn)?;

        seed_blocklists(&mut conn, is_new)?;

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

        // Aggregate the batch once in memory; the rollup tables then get one
        // upsert per distinct key instead of one per event.
        let mut hourly: HashMap<(String, &'static str), (i64, f64)> = HashMap::new();
        let mut domains: HashMap<(&str, &'static str), i64> = HashMap::new();
        let mut clients: HashMap<&str, (i64, Option<&str>)> = HashMap::new();
        for ev in events {
            let status = status_str(&ev.status);
            let h = hourly
                .entry((hour_bucket(&ev.timestamp), status))
                .or_insert((0, 0.0));
            h.0 += 1;
            h.1 += ev.latency_ms;
            *domains.entry((ev.domain.as_str(), status)).or_insert(0) += 1;
            let c = clients.entry(ev.client_ip.as_str()).or_insert((0, None));
            c.0 += 1;
            if ev.client_mac.is_some() {
                c.1 = ev.client_mac.as_deref();
            }
        }

        let mut conn = self.writer();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO query_logs (timestamp, client_ip, client_mac, domain, query_type, status, upstream, latency_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for ev in events {
                stmt.execute(params![
                    ev.timestamp.to_rfc3339(),
                    ev.client_ip,
                    ev.client_mac,
                    ev.domain,
                    ev.query_type,
                    status_str(&ev.status),
                    ev.upstream,
                    ev.latency_ms,
                ])?;
            }

            let mut stmt = tx.prepare_cached(
                "INSERT INTO stats_hourly (hour, status, count, latency_sum) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(hour, status) DO UPDATE SET
                     count = count + excluded.count,
                     latency_sum = latency_sum + excluded.latency_sum",
            )?;
            for ((hour, status), (count, latency)) in &hourly {
                stmt.execute(params![hour, status, count, latency])?;
            }

            let mut stmt = tx.prepare_cached(
                "INSERT INTO stats_domains (domain, status, count) VALUES (?1, ?2, ?3)
                 ON CONFLICT(domain, status) DO UPDATE SET count = count + excluded.count",
            )?;
            for ((domain, status), count) in &domains {
                stmt.execute(params![domain, status, count])?;
            }

            let mut stmt = tx.prepare_cached(
                "INSERT INTO stats_clients (client_ip, count, client_mac) VALUES (?1, ?2, ?3)
                 ON CONFLICT(client_ip) DO UPDATE SET
                     count = count + excluded.count,
                     client_mac = COALESCE(excluded.client_mac, client_mac)",
            )?;
            for (ip, (count, mac)) in &clients {
                stmt.execute(params![ip, count, mac])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Dashboard statistics, read from the rollup tables (`stats_hourly`,
    /// `stats_domains`, `stats_clients`) instead of scanning `query_logs`.
    /// The rollups are maintained in the same transaction as every log
    /// insert and prune, so the numbers equal a full scan of `query_logs`.
    pub fn get_stats(&self) -> Result<StatsSnapshot> {
        let conn = self.reader();
        // One snapshot for all queries below
        let tx = conn.unchecked_transaction()?;

        let mut by_status: HashMap<String, i64> = HashMap::new();
        let mut total = 0i64;
        let mut latency_sum = 0.0f64;
        {
            let mut stmt = tx.prepare_cached(
                "SELECT status, SUM(count), SUM(latency_sum) FROM stats_hourly GROUP BY status",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            })?;
            for row in rows {
                let (status, count, latency) = row?;
                total += count;
                latency_sum += latency;
                by_status.insert(status, count);
            }
        }
        let count_of = |s: &str| by_status.get(s).copied().unwrap_or(0);
        let blocked = count_of("blocked");
        let avg_latency = if total > 0 {
            latency_sum / total as f64
        } else {
            0.0
        };
        let block_rate = if total > 0 {
            (blocked as f64 / total as f64) * 100.0
        } else {
            0.0
        };

        let domain_counts = |sql: &str| -> Result<Vec<DomainCount>> {
            let mut stmt = tx.prepare_cached(sql)?;
            let rows = stmt.query_map([], |r| {
                Ok(DomainCount {
                    domain: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        };
        let top_blocked = domain_counts(
            "SELECT domain, count FROM stats_domains
             WHERE status = 'blocked'
             ORDER BY count DESC LIMIT 10",
        )?;
        let top_allowed = domain_counts(
            "SELECT domain, SUM(count) AS c FROM stats_domains
             WHERE status IN ('cached', 'forwarded', 'bypassed')
             GROUP BY domain ORDER BY c DESC LIMIT 10",
        )?;

        let top_clients = {
            let mut stmt = tx.prepare_cached(
                "SELECT client_ip, count FROM stats_clients ORDER BY count DESC LIMIT 10",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ClientCount {
                    client_ip: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        // Complete 24-hour timeline so empty hours appear cleanly
        let now = Utc::now();
        let first_hour = hour_bucket(&(now - Duration::hours(23)));
        let mut bucket_map: HashMap<String, (i64, i64)> = HashMap::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT hour,
                        SUM(count),
                        SUM(CASE WHEN status = 'blocked' THEN count ELSE 0 END)
                 FROM stats_hourly
                 WHERE hour >= ?1
                 GROUP BY hour",
            )?;
            let rows = stmt.query_map(params![first_hour], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (hour, total, blocked) = row?;
                bucket_map.insert(hour, (total, blocked));
            }
        }
        tx.finish()?;

        let mut timeline = Vec::with_capacity(24);
        for offset in 0..24 {
            let hour_key = hour_bucket(&(now - Duration::hours(23 - offset)));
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
            bypassed_queries: count_of("bypassed"),
            cached_queries: count_of("cached"),
            forwarded_queries: count_of("forwarded"),
            local_queries: count_of("local"),
            error_queries: count_of("error"),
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
            params![
                hash_session_token(token),
                now.to_rfc3339(),
                expires.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn validate_session(&self, token: &str) -> Result<bool> {
        let expires_str: Option<String> = self
            .reader()
            .query_row(
                "SELECT expires_at FROM admin_sessions WHERE token = ?1",
                params![hash_session_token(token)],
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
            params![hash_session_token(token)],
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
        insert_bypass(
            &self.writer(),
            client_ip,
            client_mac,
            device_name,
            reason,
            created_by,
            expires_at,
        )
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

    /// Approve a still-pending request and create its bypass in one
    /// transaction. Returns `None` (nothing changed) if the request is no
    /// longer pending, so a double click cannot create a second bypass.
    pub fn approve_bypass_request(
        &self,
        req: &BypassRequest,
        admin_note: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<Option<ClientBypass>> {
        let mut conn = self.writer();
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE bypass_requests SET status = 'approved', decided_at = ?1, admin_note = ?2
             WHERE id = ?3 AND status = 'pending'",
            params![Utc::now().to_rfc3339(), admin_note, req.id],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        let bypass = insert_bypass(
            &tx,
            Some(&req.client_ip),
            req.client_mac.as_deref(),
            req.device_name.as_deref(),
            req.reason.as_deref(),
            "request",
            expires_at,
        )?;
        tx.commit()?;
        Ok(Some(bypass))
    }

    /// Reject a still-pending request. Returns `false` if it was not pending.
    pub fn reject_bypass_request(&self, id: i64, admin_note: Option<&str>) -> Result<bool> {
        let changed = self.writer().execute(
            "UPDATE bypass_requests SET status = 'rejected', decided_at = ?1, admin_note = ?2
             WHERE id = ?3 AND status = 'pending'",
            params![Utc::now().to_rfc3339(), admin_note, id],
        )?;
        Ok(changed == 1)
    }

    pub fn list_recent_clients(&self) -> Result<Vec<(String, Option<String>, i64)>> {
        let conn = self.reader();
        // From the client rollup (6i); the MAC is the latest one logged.
        let mut stmt = conn.prepare(
            "SELECT client_ip, client_mac, count
             FROM stats_clients
             ORDER BY count DESC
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

    /// Delete query logs older than `days` and subtract exactly those rows
    /// from the rollup tables (same transaction), so the dashboard keeps
    /// matching `query_logs`. Rollup rows that reach zero are removed.
    pub fn prune_old_queries(&self, days: i64) -> Result<usize> {
        let cutoff = (Utc::now() - Duration::days(days.max(0))).to_rfc3339();
        let mut conn = self.writer();
        let tx = conn.transaction()?;
        tx.execute(
            &format!(
                "WITH d AS (
                     SELECT {HOUR_BUCKET_SQL} AS hour, status,
                            COUNT(*) AS c, COALESCE(SUM(latency_ms), 0) AS l
                     FROM query_logs WHERE timestamp < ?1 GROUP BY 1, 2
                 )
                 UPDATE stats_hourly
                 SET count = stats_hourly.count - d.c,
                     latency_sum = stats_hourly.latency_sum - d.l
                 FROM d
                 WHERE stats_hourly.hour = d.hour AND stats_hourly.status = d.status"
            ),
            params![cutoff],
        )?;
        tx.execute(
            "WITH d AS (
                 SELECT domain, status, COUNT(*) AS c
                 FROM query_logs WHERE timestamp < ?1 GROUP BY 1, 2
             )
             UPDATE stats_domains SET count = stats_domains.count - d.c
             FROM d
             WHERE stats_domains.domain = d.domain AND stats_domains.status = d.status",
            params![cutoff],
        )?;
        tx.execute(
            "WITH d AS (
                 SELECT client_ip, COUNT(*) AS c
                 FROM query_logs WHERE timestamp < ?1 GROUP BY 1
             )
             UPDATE stats_clients SET count = stats_clients.count - d.c
             FROM d
             WHERE stats_clients.client_ip = d.client_ip",
            params![cutoff],
        )?;
        tx.execute_batch(
            "DELETE FROM stats_hourly WHERE count <= 0;
             DELETE FROM stats_domains WHERE count <= 0;
             DELETE FROM stats_clients WHERE count <= 0;",
        )?;
        let deleted = tx.execute(
            "DELETE FROM query_logs WHERE timestamp < ?1",
            params![cutoff],
        )?;
        tx.commit()?;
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
    /// Once `stop` resolves, it stores everything received so far and ends.
    pub fn spawn_logger(
        self,
        mut rx: tokio::sync::broadcast::Receiver<QueryEvent>,
        stop: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut buffer: Vec<QueryEvent> = Vec::with_capacity(64);
            let mut flush_interval = tokio::time::interval(std::time::Duration::from_millis(500));
            tokio::pin!(stop);

            loop {
                tokio::select! {
                    _ = &mut stop => {
                        use tokio::sync::broadcast::error::TryRecvError;
                        loop {
                            match rx.try_recv() {
                                Ok(ev) => buffer.push(ev),
                                Err(TryRecvError::Lagged(_)) => {}
                                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                            }
                        }
                        self.flush_batch(&mut buffer).await;
                        break;
                    }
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

fn status_str(status: &QueryStatus) -> &'static str {
    match status {
        QueryStatus::Blocked => "blocked",
        QueryStatus::Bypassed => "bypassed",
        QueryStatus::Cached => "cached",
        QueryStatus::Forwarded => "forwarded",
        QueryStatus::Local => "local",
        QueryStatus::Error => "error",
    }
}

/// Hour bucket key, e.g. `2026-12-11T14:00`. Matches
/// `substr(timestamp, 1, 13) || ':00'` for the stored RFC 3339 UTC timestamps.
fn hour_bucket(ts: &DateTime<Utc>) -> String {
    ts.format("%Y-%m-%dT%H:00").to_string()
}

const HOUR_BUCKET_SQL: &str = "substr(timestamp, 1, 13) || ':00'";

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![table],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// Create the dashboard rollup tables and, if they are new, backfill them
/// from the existing `query_logs` in one transaction (6i).
/// Session tokens are stored only as a SHA-256 hex digest, so a copy of the
/// database (backup, stolen disk) cannot be used to take over an admin session.
/// Tokens are 256-bit random values, so a plain unsalted hash is sufficient.
pub(crate) fn hash_session_token(token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_session_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One-time upgrade: hash session tokens that were stored in plaintext by older
/// versions, in place, so existing admin logins keep working.
fn migrate_session_token_hashes(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction()?;
    let plaintext: Vec<String> = {
        let mut stmt = tx.prepare("SELECT token FROM admin_sessions")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.filter_map(|r| r.ok())
            .filter(|t| !is_session_hash(t))
            .collect()
    };
    for token in &plaintext {
        tx.execute(
            "UPDATE admin_sessions SET token = ?1 WHERE token = ?2",
            params![hash_session_token(token), token],
        )?;
    }
    tx.commit()?;
    if !plaintext.is_empty() {
        info!(
            "Migrated {} admin session token(s) to hashed storage",
            plaintext.len()
        );
    }
    Ok(())
}

fn migrate_rollups(conn: &mut Connection) -> Result<()> {
    if table_exists(conn, "stats_hourly")? {
        return Ok(());
    }
    let started = std::time::Instant::now();
    let tx = conn.transaction()?;
    tx.execute_batch(&format!(
        "CREATE TABLE stats_hourly (
             hour TEXT NOT NULL,
             status TEXT NOT NULL,
             count INTEGER NOT NULL,
             latency_sum REAL NOT NULL,
             PRIMARY KEY (hour, status)
         ) WITHOUT ROWID;
         CREATE TABLE stats_domains (
             domain TEXT NOT NULL,
             status TEXT NOT NULL,
             count INTEGER NOT NULL,
             PRIMARY KEY (domain, status)
         ) WITHOUT ROWID;
         CREATE TABLE stats_clients (
             client_ip TEXT PRIMARY KEY,
             count INTEGER NOT NULL,
             client_mac TEXT
         ) WITHOUT ROWID;

         INSERT INTO stats_hourly (hour, status, count, latency_sum)
             SELECT {HOUR_BUCKET_SQL}, status, COUNT(*), COALESCE(SUM(latency_ms), 0)
             FROM query_logs GROUP BY 1, 2;
         INSERT INTO stats_domains (domain, status, count)
             SELECT domain, status, COUNT(*) FROM query_logs GROUP BY 1, 2;
         INSERT INTO stats_clients (client_ip, count, client_mac)
             SELECT client_ip, COUNT(*), MAX(client_mac) FROM query_logs GROUP BY 1;"
    ))?;
    tx.commit()?;
    info!(
        "Created dashboard rollup tables (backfilled from query_logs in {:?})",
        started.elapsed()
    );
    Ok(())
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

    #[tokio::test]
    async fn logger_stores_everything_received_before_it_stops() {
        let db = Database::open(":memory:").unwrap();
        let (tx, rx) = tokio::sync::broadcast::channel(1000);
        for _ in 0..200 {
            let event = QueryEvent {
                timestamp: Utc::now(),
                client_ip: "127.0.0.1".into(),
                client_mac: None,
                domain: "a.example".into(),
                query_type: "A".into(),
                status: QueryStatus::Cached,
                upstream: None,
                latency_ms: 0.1,
            };
            assert!(tx.send(event).is_ok());
        }
        // `tx` stays open, like the DNS server's during shutdown
        db.clone().spawn_logger(rx, async {}).await.unwrap();
        assert_eq!(db.get_stats().unwrap().total_queries, 200);
    }
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_db_path(label: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hushdns_db_{}_{}_{}.db",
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

    /// Reference: the pre-6i dashboard numbers computed by scanning query_logs.
    struct RawStats {
        by_status: HashMap<String, i64>,
        total: i64,
        avg_latency: f64,
        top_blocked: Vec<i64>,
        top_allowed: Vec<i64>,
        top_clients: Vec<i64>,
        top_blocked_first: Option<String>,
        clients: HashMap<String, i64>,
        timeline: HashMap<String, (i64, i64)>,
    }

    fn raw_stats(db: &Database) -> RawStats {
        let conn = db.writer();
        let counts = |sql: &str| -> Vec<i64> {
            let mut stmt = conn.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, i64>(1)).unwrap();
            rows.map(|r| r.unwrap()).collect()
        };
        let mut by_status = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT status, COUNT(*) FROM query_logs GROUP BY status")
                .unwrap();
            for row in stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
            {
                let (k, v) = row.unwrap();
                by_status.insert(k, v);
            }
        }
        let (total, avg_latency): (i64, f64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(AVG(latency_ms), 0.0) FROM query_logs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let top_blocked_first = conn
            .query_row(
                "SELECT domain, COUNT(*) c FROM query_logs WHERE status = 'blocked'
                 GROUP BY domain ORDER BY c DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        let mut clients = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT client_ip, COUNT(*) FROM query_logs GROUP BY client_ip")
                .unwrap();
            for row in stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
            {
                let (k, v) = row.unwrap();
                clients.insert(k, v);
            }
        }
        let mut timeline = HashMap::new();
        {
            let cutoff = (Utc::now() - Duration::hours(24)).to_rfc3339();
            let mut stmt = conn
                .prepare(
                    "SELECT substr(timestamp, 1, 13) || ':00', COUNT(*),
                            SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END)
                     FROM query_logs WHERE timestamp >= ?1 GROUP BY 1",
                )
                .unwrap();
            for row in stmt
                .query_map(params![cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
            {
                let (h, t, b) = row.unwrap();
                timeline.insert(h, (t, b));
            }
        }
        RawStats {
            by_status,
            total,
            avg_latency,
            top_blocked: counts(
                "SELECT domain, COUNT(*) c FROM query_logs WHERE status = 'blocked'
                 GROUP BY domain ORDER BY c DESC LIMIT 10",
            ),
            top_allowed: counts(
                "SELECT domain, COUNT(*) c FROM query_logs
                 WHERE status IN ('cached', 'forwarded', 'bypassed')
                 GROUP BY domain ORDER BY c DESC LIMIT 10",
            ),
            top_clients: counts(
                "SELECT client_ip, COUNT(*) c FROM query_logs GROUP BY client_ip ORDER BY c DESC LIMIT 10",
            ),
            top_blocked_first,
            clients,
            timeline,
        }
    }

    fn assert_stats_match_raw(db: &Database) {
        let raw = raw_stats(db);
        let st = db.get_stats().unwrap();
        let s = |k: &str| raw.by_status.get(k).copied().unwrap_or(0);
        assert_eq!(st.total_queries, raw.total);
        assert_eq!(st.blocked_queries, s("blocked"));
        assert_eq!(st.bypassed_queries, s("bypassed"));
        assert_eq!(st.cached_queries, s("cached"));
        assert_eq!(st.forwarded_queries, s("forwarded"));
        assert_eq!(st.local_queries, s("local"));
        assert_eq!(st.error_queries, s("error"));
        assert!(
            (st.avg_latency_ms - raw.avg_latency).abs() < 1e-6,
            "{} vs {}",
            st.avg_latency_ms,
            raw.avg_latency
        );
        // Ties may order differently, so compare the count columns
        let c = |v: &[DomainCount]| v.iter().map(|d| d.count).collect::<Vec<_>>();
        assert_eq!(c(&st.top_blocked), raw.top_blocked);
        assert_eq!(c(&st.top_allowed), raw.top_allowed);
        assert_eq!(
            st.top_clients.iter().map(|c| c.count).collect::<Vec<_>>(),
            raw.top_clients
        );
        if raw.top_blocked.len() > 1 && raw.top_blocked[0] > raw.top_blocked[1] {
            assert_eq!(
                Some(st.top_blocked[0].domain.clone()),
                raw.top_blocked_first
            );
        }
        for c in &st.top_clients {
            assert_eq!(raw.clients.get(&c.client_ip), Some(&c.count));
        }
        assert_eq!(st.timeline.len(), 24);
        for b in &st.timeline {
            let (t, bl) = raw.timeline.get(&b.hour).copied().unwrap_or((0, 0));
            assert_eq!((b.total, b.blocked), (t, bl), "hour {}", b.hour);
        }
        let recent = db.list_recent_clients().unwrap();
        assert_eq!(recent.len(), raw.clients.len().min(100));
        for (ip, _, n) in recent {
            assert_eq!(raw.clients.get(&ip), Some(&n));
        }
    }

    fn old_events(n: usize, days: i64) -> Vec<QueryEvent> {
        let mut evs = super::bench::synthetic_events(n, 7);
        for e in &mut evs {
            e.timestamp = Utc::now() - Duration::days(days) - Duration::minutes(5);
        }
        evs
    }

    #[test]
    fn test_rollups_match_raw_scan_through_insert_and_prune() {
        let db = Database::open(":memory:").unwrap();
        assert_stats_match_raw(&db);

        // Recent traffic in several batches + some traffic beyond retention
        for seed in 1..=8u64 {
            db.insert_queries(&super::bench::synthetic_events(500, seed * 7919))
                .unwrap();
        }
        let mut recent_burst = super::bench::synthetic_events(300, 99);
        for (i, e) in recent_burst.iter_mut().enumerate() {
            e.timestamp = Utc::now() - Duration::minutes(i as i64 % 600);
            e.client_mac = Some(format!("aa:bb:cc:dd:ee:{:02x}", i % 50));
        }
        db.insert_queries(&recent_burst).unwrap();
        db.insert_queries(&old_events(400, 35)).unwrap();
        assert_stats_match_raw(&db);
        assert!(db.get_stats().unwrap().timeline.iter().any(|b| b.total > 0));

        let pruned = db.prune_old_queries(30).unwrap();
        assert_eq!(pruned, 400);
        assert_stats_match_raw(&db);

        // No rollup rows left at zero
        let zeros: i64 = db
            .writer()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM stats_hourly WHERE count <= 0)
                      + (SELECT COUNT(*) FROM stats_domains WHERE count <= 0)
                      + (SELECT COUNT(*) FROM stats_clients WHERE count <= 0)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(zeros, 0);

        // Pruning everything empties the rollups
        let db = Database::open(":memory:").unwrap();
        db.insert_queries(&old_events(250, 40)).unwrap();
        assert_eq!(db.get_stats().unwrap().total_queries, 250);
        assert_eq!(db.prune_old_queries(30).unwrap(), 250);
        let empty = db.get_stats().unwrap();
        assert_eq!(empty.total_queries, 0);
        assert_eq!(empty.avg_latency_ms, 0.0);
        assert!(empty.top_blocked.is_empty());
        assert!(empty.top_allowed.is_empty());
        assert!(empty.top_clients.is_empty());
        assert!(db.list_recent_clients().unwrap().is_empty());
    }

    #[test]
    fn test_rollups_backfilled_on_migration() {
        let path = temp_db_path("rollup_backfill");
        cleanup_db_files(&path);
        {
            // Pre-6i database: query_logs only
            let db = Database::open(&path).unwrap();
            db.insert_queries(&super::bench::synthetic_events(3000, 4242))
                .unwrap();
            db.writer()
                .execute_batch(
                    "DROP TABLE stats_hourly; DROP TABLE stats_domains; DROP TABLE stats_clients;",
                )
                .unwrap();
        }
        let db = Database::open(&path).unwrap();
        assert_eq!(db.get_stats().unwrap().total_queries, 3000);
        assert_stats_match_raw(&db);
        drop(db);
        cleanup_db_files(&path);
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
    fn test_restart_keeps_the_admins_blocklists() {
        let path = std::env::temp_dir().join(format!("hushdns-lists-{}.db", std::process::id()));
        let cleanup = || {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        };
        cleanup();
        let steven = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
        let urls = |db: &Database| -> Vec<String> {
            let lists = db.list_blocklists().unwrap();
            lists.into_iter().map(|l| l.url).collect()
        };

        let db = Database::open(&path).unwrap();
        assert_eq!(urls(&db), [HAGEZI_PRO_PLUS_URL]);
        let hagezi = db.list_blocklists().unwrap()[0].id;
        db.add_blocklist("Steven", steven).unwrap();
        // Same database as written by a version without `user_version`
        db.writer().pragma_update(None, "user_version", 0).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert_eq!(urls(&db), [HAGEZI_PRO_PLUS_URL, steven]);

        db.delete_blocklist(hagezi).unwrap();
        drop(db);
        let db = Database::open(&path).unwrap();
        assert_eq!(urls(&db), [steven]);
        drop(db);
        cleanup();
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

    #[test]
    fn session_tokens_are_stored_hashed_and_still_validate() {
        let db = Database::open(":memory:").unwrap();
        db.create_session("raw-token-value", 1).unwrap();
        let stored: String = db
            .reader()
            .query_row("SELECT token FROM admin_sessions", [], |r| r.get(0))
            .unwrap();
        assert_ne!(stored, "raw-token-value");
        assert!(is_session_hash(&stored));
        assert!(db.validate_session("raw-token-value").unwrap());
        assert!(
            !db.validate_session(&stored).unwrap(),
            "the stored hash is not a usable token"
        );
        db.delete_session("raw-token-value").unwrap();
        assert!(!db.validate_session("raw-token-value").unwrap());
    }

    #[test]
    fn plaintext_sessions_from_older_versions_are_migrated() {
        let dir = std::env::temp_dir().join(format!("dnsb-sess-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let _ = std::fs::remove_file(&path);
        {
            let db = Database::open(&path).unwrap();
            // Simulate a row written by an older version (plaintext token)
            let expires = (Utc::now() + Duration::hours(1)).to_rfc3339();
            db.writer()
                .execute(
                    "INSERT INTO admin_sessions (token, created_at, expires_at) VALUES (?1, ?2, ?3)",
                    params!["legacy-plain-token", Utc::now().to_rfc3339(), expires],
                )
                .unwrap();
        }
        let db = Database::open(&path).unwrap();
        assert!(
            db.validate_session("legacy-plain-token").unwrap(),
            "login survives the upgrade"
        );
        let stored: String = db
            .reader()
            .query_row("SELECT token FROM admin_sessions", [], |r| r.get(0))
            .unwrap();
        assert!(is_session_hash(&stored));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    pub(super) fn synthetic_events(n: usize, seed: u64) -> Vec<QueryEvent> {
        let mut x = seed;
        let mut next = move || {
            // xorshift64
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let now = Utc::now();
        (0..n)
            .map(|_| {
                let r = next();
                // Skewed domain popularity: square a uniform draw
                let u = (r % 10_000) as f64 / 10_000.0;
                let domain_idx = (u * u * 20_000.0) as u64;
                let status = match (r >> 20) % 100 {
                    0..=19 => QueryStatus::Blocked,
                    20..=59 => QueryStatus::Cached,
                    60..=94 => QueryStatus::Forwarded,
                    95..=97 => QueryStatus::Bypassed,
                    98 => QueryStatus::Local,
                    _ => QueryStatus::Error,
                };
                let age_secs = ((r >> 32) % (30 * 86_400)) as i64;
                QueryEvent {
                    timestamp: now - Duration::seconds(age_secs),
                    client_ip: format!("192.168.1.{}", (r >> 40) % 50 + 2),
                    client_mac: None,
                    domain: format!("d{domain_idx}.example.com"),
                    query_type: "A".into(),
                    status,
                    upstream: Some("udp://1.1.1.1:53".into()),
                    latency_ms: ((r >> 48) % 500) as f64 / 10.0,
                }
            })
            .collect()
    }

    #[test]
    #[ignore]
    fn bench_dashboard() {
        let rows: usize = std::env::var("BENCH_ROWS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1_500_000);
        let path = std::env::temp_dir().join(format!("hushdns_bench_{}.db", std::process::id()));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        let db = Database::open(&path).unwrap();

        let t = Instant::now();
        let batch = 5_000;
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..rows / batch {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            db.insert_queries(&synthetic_events(batch, seed | 1))
                .unwrap();
        }
        let insert = t.elapsed();
        println!(
            "inserted {rows} rows in {insert:?} ({:.0} rows/s)",
            rows as f64 / insert.as_secs_f64()
        );

        let mut times = Vec::new();
        let mut stats = None;
        for _ in 0..5 {
            let t = Instant::now();
            stats = Some(db.get_stats().unwrap());
            times.push(t.elapsed());
        }
        times.sort();
        let stats = stats.unwrap();
        println!(
            "get_stats over {} rows: min {:?}, median {:?}, max {:?}",
            stats.total_queries, times[0], times[2], times[4]
        );
        println!(
            "  blocked={} top_blocked[0]={:?} top_clients[0]={:?} timeline_hours={}",
            stats.blocked_queries,
            stats.top_blocked.first().map(|d| (&d.domain, d.count)),
            stats.top_clients.first().map(|c| (&c.client_ip, c.count)),
            stats.timeline.len()
        );

        let t = Instant::now();
        let clients = db.list_recent_clients().unwrap();
        println!(
            "list_recent_clients ({} clients): {:?}",
            clients.len(),
            t.elapsed()
        );

        // Small live batch, as the logger writes it
        let t = Instant::now();
        db.insert_queries(&synthetic_events(64, 42)).unwrap();
        println!("insert 64-event batch: {:?}", t.elapsed());

        // One day's worth of retention pruning (rollups are decremented too)
        let t = Instant::now();
        let pruned = db.prune_old_queries(29).unwrap();
        println!("prune_old_queries(29): {pruned} rows in {:?}", t.elapsed());

        // One-time migration backfill cost on an existing log
        db.writer()
            .execute_batch(
                "DROP TABLE IF EXISTS stats_hourly; DROP TABLE IF EXISTS stats_domains;
                 DROP TABLE IF EXISTS stats_clients;",
            )
            .unwrap();
        drop(db);
        let t = Instant::now();
        let db = Database::open(&path).unwrap();
        println!("re-open with rollup backfill: {:?}", t.elapsed());

        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
