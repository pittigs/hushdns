use clap::Parser;
use hushdns_api::auth::{generate_session_token, hash_password, SetupToken};
use hushdns_api::db::Database;
use hushdns_api::routes::{reload_all_filters, sync_bypasses, sync_local_dns, AppState};
use hushdns_core::arp::ArpTable;
use hushdns_core::bypass::BypassManager;
use hushdns_core::filter::FilterEngine;
use hushdns_core::local_dns::LocalDnsStore;
use hushdns_core::server::DnsServer;
use hushdns_core::upstream::{UpstreamResolver, DEFAULT_DNS_SB_DOH};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "hushdns",
    author,
    version,
    about = "High-performance Rust hushdns with DoH, DoQ & Embedded Web Dashboard"
)]
struct Args {
    /// Listen address for DNS & Web UI
    #[arg(long, default_value = "0.0.0.0", env = "DNS_LISTEN_ADDR")]
    listen_addr: IpAddr,

    /// DNS listen port (defaults to 5335 for dev/non-root, 53 for prod)
    #[arg(short, long, default_value_t = 5335, env = "DNS_PORT")]
    dns_port: u16,

    /// Web Dashboard HTTP port
    #[arg(short, long, default_value_t = 8080, env = "WEB_PORT")]
    web_port: u16,

    /// Path to SQLite database file
    #[arg(long, default_value = "hushdns.db", env = "DNS_DB_PATH")]
    db_path: PathBuf,

    /// Upstream DNS servers in priority order (supports https:// DoH, quic:// DoQ, udp://)
    #[arg(
        short,
        long,
        value_delimiter = ',',
        default_values_t = vec![
            DEFAULT_DNS_SB_DOH.to_string(),
            "udp://185.222.222.222:53".to_string()
        ],
        env = "DNS_UPSTREAMS"
    )]
    upstream: Vec<String>,

    /// Initial admin password. Applied only on first start (no password yet),
    /// unless --reset-admin-password is also given.
    #[arg(long, env = "DNS_ADMIN_PASSWORD")]
    admin_password: Option<String>,

    /// Overwrite an existing admin password with --admin-password /
    /// DNS_ADMIN_PASSWORD and log out all admin sessions (password recovery).
    #[arg(long, default_value_t = false, env = "DNS_RESET_ADMIN_PASSWORD")]
    reset_admin_password: bool,

    /// Trust X-Forwarded-For / X-Real-IP from a loopback peer. Enable only
    /// when the web UI sits behind a local reverse proxy; otherwise any local
    /// process could spoof its client IP.
    #[arg(long, default_value_t = false, env = "DNS_TRUST_PROXY_HEADERS")]
    trust_proxy_headers: bool,

    /// Skip downloading remote blocklists on startup (useful for offline tests)
    #[arg(long, default_value_t = false, env = "DNS_SKIP_INITIAL_SYNC")]
    skip_initial_sync: bool,

    /// Serve expired cache entries immediately (TTL 30 s) while refreshing them
    /// in the background (RFC 8767). Keeps answers fast when an entry just expired
    /// or the upstream is briefly unreachable.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set, env = "DNS_SERVE_STALE")]
    serve_stale: bool,

    /// How long past expiry a cache entry may still be served stale, in seconds
    /// (at most 604800 = 7 days).
    #[arg(
        long,
        default_value_t = 86_400,
        env = "DNS_SERVE_STALE_WINDOW_SECS",
        value_parser = clap::value_parser!(u64).range(0..=604_800)
    )]
    serve_stale_window_secs: u64,

    /// Refresh frequently used cache entries shortly before they expire.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set, env = "DNS_PREFETCH")]
    prefetch: bool,

    /// Send cache misses to the first two upstreams in parallel and use the
    /// first valid answer (faster, but doubles upstream traffic on misses).
    #[arg(long, default_value_t = false, env = "DNS_RACE_UPSTREAMS")]
    race_upstreams: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hushdns=info,hushdns_core=info,hushdns_api=info".into()),
        )
        .init();

    let args = Args::parse();

    info!(
        "Starting hushdns | DNS: {}:{} | Web UI: http://{}:{}",
        args.listen_addr, args.dns_port, args.listen_addr, args.web_port
    );

    match migrate_legacy_db_file(&args.db_path) {
        Ok(true) => warn!(
            "Renamed legacy database dns_blocker.db to {} (project renamed to hushdns)",
            args.db_path.display()
        ),
        Ok(false) => {}
        Err(e) => warn!("Could not rename legacy database dns_blocker.db: {e}"),
    }
    let db = Database::open(&args.db_path)?;

    if args.trust_proxy_headers {
        info!("Trusting X-Forwarded-For / X-Real-IP from loopback peers (reverse proxy mode)");
    }

    match apply_admin_password(
        &db,
        args.admin_password.as_deref(),
        args.reset_admin_password,
    )? {
        PasswordAction::SetInitial => info!("Initial admin password set from CLI/ENV"),
        PasswordAction::Reset { sessions_revoked } => warn!(
            "Admin password RESET from CLI/ENV; {sessions_revoked} admin session(s) logged out. \
             Remove --reset-admin-password / DNS_RESET_ADMIN_PASSWORD now."
        ),
        PasswordAction::IgnoredExisting => info!(
            "Admin password already set; ignoring DNS_ADMIN_PASSWORD \
             (use --reset-admin-password to overwrite it)"
        ),
        PasswordAction::ResetWithoutPassword => {
            warn!("--reset-admin-password was given without DNS_ADMIN_PASSWORD; nothing changed")
        }
        PasswordAction::None => {}
    }

    // First-run protection: without a password, setup requires a one-time
    // token that only someone with access to this log can read.
    let setup_token = if db.get_setting("admin_password_hash")?.is_none() {
        let token = generate_session_token()?;
        warn!("==================================================================");
        warn!("No admin password is set yet. One-time setup token:");
        warn!("    {token}");
        warn!("Open /admin and enter this token to set the admin password.");
        warn!("==================================================================");
        Some(token)
    } else {
        None
    };

    let filter = FilterEngine::new();
    // Baseline test domains & persisted custom rules immediately
    filter.add_blocked("doubleclick.net");
    filter.add_blocked("google-analytics.com");
    for rule in db.list_rules()? {
        if rule.rule_type == "allow" {
            filter.add_allowed(&rule.domain);
        } else {
            filter.add_blocked(&rule.domain);
        }
    }

    let arp = ArpTable::new();
    arp.clone().spawn_background_refresh(15);

    let bypass = BypassManager::new();
    sync_bypasses(&db, &bypass)?;

    let local_dns = LocalDnsStore::new();
    sync_local_dns(&db, &local_dns)?;

    // Sync enabled remote blocklists in the background so startup is instant
    if !args.skip_initial_sync {
        let bg_db = db.clone();
        let bg_filter = filter.clone();
        tokio::spawn(async move {
            if let Err(e) = reload_all_filters(&bg_db, &bg_filter).await {
                warn!("Initial blocklist sync failed: {}", e);
            }
        });
    }

    // Background maintenance: 12h blocklist reload + 24h DB pruning
    spawn_maintenance_task(db.clone(), filter.clone(), args.skip_initial_sync);

    let upstream = resolve_initial_upstreams(&db, &args.upstream)?;
    info!(
        "Configured upstreams: {:?}",
        upstream.configured_upstreams()
    );

    let (dns_server, log_rx) = DnsServer::new(
        filter.clone(),
        upstream,
        bypass.clone(),
        arp.clone(),
        local_dns.clone(),
        10_000,
    );
    dns_server.set_serve_stale(args.serve_stale);
    dns_server.set_serve_stale_window(std::time::Duration::from_secs(args.serve_stale_window_secs));
    dns_server.set_prefetch(args.prefetch);
    dns_server.set_race_upstreams(args.race_upstreams);
    info!(
        "Answer tuning | serve-stale: {} (window {} s) | prefetch: {} | race upstreams: {}",
        args.serve_stale, args.serve_stale_window_secs, args.prefetch, args.race_upstreams
    );

    // Start non-blocking SQLite batch logger
    db.clone().spawn_logger(log_rx);

    let api_state = AppState {
        db,
        filter,
        dns_server: dns_server.clone(),
        bypass,
        arp,
        local_dns,
        login_throttle: Arc::new(hushdns_api::auth::LoginThrottle::new()),
        trust_proxy_headers: args.trust_proxy_headers,
        bypass_request_limiter: Arc::new(hushdns_api::auth::RateLimiter::for_bypass_requests()),
        setup_token: Arc::new(SetupToken::new(setup_token)),
    };

    let dns_addr = SocketAddr::new(args.listen_addr, args.dns_port);
    let web_addr = SocketAddr::new(args.listen_addr, args.web_port);

    let dns_task = tokio::spawn(async move { dns_server.run(dns_addr).await });
    let web_task = tokio::spawn(async move { hushdns_api::serve(web_addr, api_state).await });

    tokio::select! {
        res = dns_task => res??,
        res = web_task => res??,
    }

    Ok(())
}

fn resolve_initial_upstreams(
    db: &Database,
    cli_upstreams: &[String],
) -> anyhow::Result<Arc<UpstreamResolver>> {
    match db.get_upstreams_setting() {
        Ok(Some(saved)) if !saved.is_empty() => match UpstreamResolver::new(&saved) {
            Ok(resolver) => {
                info!(
                    "Loaded persisted upstreams from SQLite: {:?}",
                    resolver.configured_upstreams()
                );
                return Ok(Arc::new(resolver));
            }
            Err(e) => {
                warn!(
                    "Saved upstreams_json invalid ({}); falling back to CLI/ENV upstreams",
                    e
                );
            }
        },
        Ok(Some(_)) => {
            warn!("Saved upstreams_json was empty; falling back to CLI/ENV upstreams");
        }
        Ok(None) => {}
        Err(e) => {
            warn!(
                "Failed to parse saved upstreams_json ({}); falling back to CLI/ENV upstreams",
                e
            );
        }
    }

    let resolver = UpstreamResolver::new(cli_upstreams)?;
    let configured = resolver.configured_upstreams();
    db.set_upstreams_setting(&configured)?;
    info!("Stored initial upstreams_json in SQLite: {:?}", configured);
    Ok(Arc::new(resolver))
}

/// Retention for query logs, rollups and bypass history (privacy, 3h).
const RETENTION_DAYS: i64 = 30;

fn spawn_maintenance_task(db: Database, filter: Arc<FilterEngine>, skip_initial_sync: bool) {
    tokio::spawn(async move {
        let twelve_hours = std::time::Duration::from_secs(12 * 3600);
        let twenty_four_hours = std::time::Duration::from_secs(24 * 3600);
        let mut blocklist_interval =
            tokio::time::interval_at(tokio::time::Instant::now() + twelve_hours, twelve_hours);
        // First prune shortly after startup: a process restarted more often
        // than every 24h would otherwise never enforce the retention period.
        let mut prune_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_secs(300),
            twenty_four_hours,
        );
        blocklist_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        prune_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = blocklist_interval.tick() => {
                    if !skip_initial_sync {
                        info!("Running scheduled 12h blocklist reload");
                        if let Err(e) = reload_all_filters(&db, &filter).await {
                            warn!("Scheduled blocklist reload failed: {}", e);
                        }
                    }
                }
                _ = prune_interval.tick() => {
                    info!("Running scheduled 24h database maintenance");
                    match db.call(|db| db.prune_old_queries(RETENTION_DAYS)).await {
                        Ok(deleted) => info!("Pruned {deleted} query logs older than {RETENTION_DAYS} days"),
                        Err(e) => warn!("Failed to prune old query logs: {:#}", e),
                    }
                    match db.call(|db| db.prune_old_bypass_data(RETENTION_DAYS)).await {
                        Ok((requests, bypasses)) => info!(
                            "Pruned {requests} bypass requests and {bypasses} inactive bypasses older than {RETENTION_DAYS} days"
                        ),
                        Err(e) => warn!("Failed to prune old bypass data: {:#}", e),
                    }
                    if let Err(e) = db.call(|db| db.prune_expired_sessions()).await {
                        warn!("Failed to prune expired sessions: {:#}", e);
                    }
                }
            }
        }
    });
}

/// Default database file name before the project was renamed to hushdns.
const LEGACY_DB_FILE_NAME: &str = "dns_blocker.db";

/// If the configured database `.../hushdns.db` does not exist yet but a legacy
/// `.../dns_blocker.db` sits in the same directory, move it (with its WAL/SHM
/// side files) so existing installs keep their data after the rename.
/// Side files are moved before the main file, so an interruption never leaves
/// the main file separated from its write-ahead log.
fn migrate_legacy_db_file(path: &Path) -> std::io::Result<bool> {
    if path.exists() || path.file_name() != Some(std::ffi::OsStr::new("hushdns.db")) {
        return Ok(false);
    }
    let legacy = path.with_file_name(LEGACY_DB_FILE_NAME);
    if !legacy.exists() {
        return Ok(false);
    }
    for suffix in ["-wal", "-shm", ""] {
        let from = PathBuf::from(format!("{}{suffix}", legacy.display()));
        if from.exists() {
            std::fs::rename(&from, PathBuf::from(format!("{}{suffix}", path.display())))?;
        }
    }
    Ok(true)
}

#[derive(Debug, PartialEq, Eq)]
enum PasswordAction {
    None,
    SetInitial,
    Reset { sessions_revoked: usize },
    IgnoredExisting,
    ResetWithoutPassword,
}

/// Apply the CLI/ENV admin password. It is only written on first start
/// (no password stored yet) or when an explicit reset is requested, so a
/// password changed later is not silently overwritten on every restart.
fn apply_admin_password(
    db: &Database,
    password: Option<&str>,
    reset: bool,
) -> anyhow::Result<PasswordAction> {
    let password = password.filter(|p| !p.is_empty());
    let has_password = db.get_setting("admin_password_hash")?.is_some();

    match (password, has_password, reset) {
        (None, _, true) => Ok(PasswordAction::ResetWithoutPassword),
        (None, _, false) => Ok(PasswordAction::None),
        (Some(pw), false, _) => {
            db.set_setting("admin_password_hash", &hash_password(pw)?)?;
            Ok(PasswordAction::SetInitial)
        }
        (Some(pw), true, true) => {
            db.set_setting("admin_password_hash", &hash_password(pw)?)?;
            let sessions_revoked = db.delete_all_sessions()?;
            Ok(PasswordAction::Reset { sessions_revoked })
        }
        (Some(_), true, false) => Ok(PasswordAction::IgnoredExisting),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_proxy_headers_defaults_off_and_parses_flag() {
        let args = Args::try_parse_from(["hushdns"]).unwrap();
        assert!(!args.trust_proxy_headers);
        let args = Args::try_parse_from(["hushdns", "--trust-proxy-headers"]).unwrap();
        assert!(args.trust_proxy_headers);
    }

    #[test]
    fn test_resolve_initial_upstreams_preserves_saved_setting() {
        let db = Database::open(":memory:").unwrap();
        let cli = vec![DEFAULT_DNS_SB_DOH.to_string()];

        // First startup seeds upstreams_json
        let initial = resolve_initial_upstreams(&db, &cli).unwrap();
        assert_eq!(initial.configured_upstreams(), cli);
        assert_eq!(db.get_upstreams_setting().unwrap(), Some(cli.clone()));

        // User changes saved upstreams in DB
        let custom = vec!["udp://1.1.1.1:53".to_string()];
        db.set_upstreams_setting(&custom).unwrap();

        // Subsequent restart must NOT overwrite saved upstreams_json
        let restarted = resolve_initial_upstreams(&db, &cli).unwrap();
        assert_eq!(restarted.configured_upstreams(), custom);
        assert_eq!(db.get_upstreams_setting().unwrap(), Some(custom));
    }

    #[test]
    fn env_password_is_applied_only_on_first_start() {
        use hushdns_api::auth::verify_password;
        let db = Database::open(":memory:").unwrap();

        assert_eq!(
            apply_admin_password(&db, Some("first-pass"), false).unwrap(),
            PasswordAction::SetInitial
        );
        // Admin later changes nothing; a restart with a different env value must not overwrite
        assert_eq!(
            apply_admin_password(&db, Some("other-pass"), false).unwrap(),
            PasswordAction::IgnoredExisting
        );
        let stored = db.get_setting("admin_password_hash").unwrap().unwrap();
        assert!(verify_password("first-pass", &stored));
        assert!(!verify_password("other-pass", &stored));
    }

    #[test]
    fn explicit_reset_overwrites_and_revokes_sessions() {
        use hushdns_api::auth::verify_password;
        let db = Database::open(":memory:").unwrap();
        apply_admin_password(&db, Some("first-pass"), false).unwrap();
        db.create_session("s1", 24).unwrap();
        db.create_session("s2", 24).unwrap();

        assert_eq!(
            apply_admin_password(&db, Some("new-pass"), true).unwrap(),
            PasswordAction::Reset {
                sessions_revoked: 2
            }
        );
        let stored = db.get_setting("admin_password_hash").unwrap().unwrap();
        assert!(verify_password("new-pass", &stored));
        assert!(!db.validate_session("s1").unwrap());
    }

    #[test]
    fn no_password_or_empty_password_changes_nothing() {
        let db = Database::open(":memory:").unwrap();
        assert_eq!(
            apply_admin_password(&db, None, false).unwrap(),
            PasswordAction::None
        );
        assert_eq!(
            apply_admin_password(&db, Some(""), false).unwrap(),
            PasswordAction::None
        );
        assert_eq!(
            apply_admin_password(&db, None, true).unwrap(),
            PasswordAction::ResetWithoutPassword
        );
        assert!(db.get_setting("admin_password_hash").unwrap().is_none());
    }

    #[test]
    fn answer_tuning_flags_parse_with_safe_defaults() {
        let a = Args::try_parse_from(["hushdns"]).unwrap();
        assert!(a.serve_stale && a.prefetch && !a.race_upstreams);
        assert_eq!(a.serve_stale_window_secs, 86_400);

        let a = Args::try_parse_from([
            "hushdns",
            "--serve-stale",
            "false",
            "--prefetch",
            "false",
            "--race-upstreams",
            "--serve-stale-window-secs",
            "3600",
        ])
        .unwrap();
        assert!(!a.serve_stale && !a.prefetch && a.race_upstreams);
        assert_eq!(a.serve_stale_window_secs, 3600);
    }

    #[test]
    fn serve_stale_window_is_capped_at_seven_days() {
        let parse = |v: &str| {
            Args::try_parse_from(["hushdns", "--serve-stale-window-secs", v])
                .map(|a| a.serve_stale_window_secs)
        };
        assert_eq!(parse("0").unwrap(), 0);
        assert_eq!(parse("604800").unwrap(), 604_800);
        assert!(parse("604801").is_err());
        assert!(parse("18446744073709551615").is_err());
    }

    #[test]
    fn legacy_database_is_moved_to_the_new_name() {
        let dir = std::env::temp_dir().join(format!("hushdns-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in [
            ("dns_blocker.db", "main"),
            ("dns_blocker.db-wal", "wal"),
            ("dns_blocker.db-shm", "shm"),
        ] {
            std::fs::write(dir.join(name), body).unwrap();
        }
        let target = dir.join("hushdns.db");

        assert!(migrate_legacy_db_file(&target).unwrap());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "main");
        assert_eq!(
            std::fs::read_to_string(dir.join("hushdns.db-wal")).unwrap(),
            "wal"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("hushdns.db-shm")).unwrap(),
            "shm"
        );
        assert!(!dir.join("dns_blocker.db").exists());

        // Second start: nothing left to migrate, existing data untouched
        assert!(!migrate_legacy_db_file(&target).unwrap());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "main");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_database_paths_are_never_touched() {
        let dir =
            std::env::temp_dir().join(format!("hushdns-migrate-custom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dns_blocker.db"), "legacy").unwrap();
        assert!(!migrate_legacy_db_file(&dir.join("custom.db")).unwrap());
        assert!(dir.join("dns_blocker.db").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
