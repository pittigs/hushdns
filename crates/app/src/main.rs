use clap::Parser;
use hushdns_api::auth::{generate_session_token, hash_password, SetupToken};
use hushdns_api::db::Database;
use hushdns_api::lists::{ListReloader, FIRST_RETRY};
use hushdns_api::routes::{sync_bypasses, sync_custom_rules, sync_local_dns, AppState};
use hushdns_core::arp::ArpTable;
use hushdns_core::bypass::BypassManager;
use hushdns_core::filter::FilterEngine;
use hushdns_core::local_dns::LocalDnsStore;
use hushdns_core::server::DnsServer;
use hushdns_core::upstream::{set_bootstrap_servers, UpstreamResolver, DEFAULT_DNS_SB_DOH};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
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

    /// Plain DNS servers (IP addresses) that look up the host names of DoH and
    /// DoQ upstreams. Asked directly, so this also works when hushdns is the
    /// resolver of its own machine.
    #[arg(
        long,
        value_delimiter = ',',
        default_values = ["185.222.222.222", "45.11.45.11"],
        env = "DNS_BOOTSTRAP"
    )]
    bootstrap_dns: Vec<IpAddr>,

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
    sync_custom_rules(&db, &filter)?;
    let lists = ListReloader::new(db.clone(), filter.clone(), Some(lists_dir(&args.db_path)));
    lists.load_cached()?;

    let arp = ArpTable::new();
    arp.clone().spawn_background_refresh(15);

    let bypass = BypassManager::new();
    sync_bypasses(&db, &bypass)?;

    let local_dns = LocalDnsStore::new();
    sync_local_dns(&db, &local_dns)?;

    // Blocklist downloads run in the background so startup is instant
    if !args.skip_initial_sync {
        lists.spawn_schedule(FIRST_RETRY);
    }
    spawn_maintenance_task(db.clone());

    set_bootstrap_servers(&args.bootstrap_dns);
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
    let (stop_logger, logger_stopped) = tokio::sync::oneshot::channel::<()>();
    let logger = db.clone().spawn_logger(log_rx, async {
        let _ = logger_stopped.await;
    });

    let api_state = AppState {
        db,
        filter,
        lists,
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

    let (stop_web, web_stopped) = tokio::sync::oneshot::channel::<()>();
    let web_stop = async {
        let _ = web_stopped.await;
    };
    let mut dns_task = tokio::spawn(async move { dns_server.run(dns_addr).await });
    let mut web_task =
        tokio::spawn(async move { hushdns_api::serve(web_addr, api_state, web_stop).await });

    let result = tokio::select! {
        res = &mut dns_task => res.map_err(Into::into).and_then(|r| r),
        res = &mut web_task => res.map_err(Into::into).and_then(|r| r),
        signal = shutdown_signal() => signal.map(|name| info!("{name} received, shutting down")),
    };

    // Take no new queries, finish the web requests, then store the query log.
    dns_task.abort();
    let _ = stop_web.send(());
    if !web_task.is_finished() {
        let _ = tokio::time::timeout(WEB_SHUTDOWN_TIMEOUT, &mut web_task).await;
    }
    let _ = stop_logger.send(());
    if tokio::time::timeout(LOG_FLUSH_TIMEOUT, logger)
        .await
        .is_err()
    {
        warn!("The last query log entries could not be stored in time");
    }
    result
}

/// Time for open web requests at shutdown (live views never end by themselves).
const WEB_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Together well under the 10 s after which `docker stop` kills the process.
const LOG_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolves when the process is asked to stop (Ctrl+C, `docker stop`,
/// systemd). Without a handler, Linux ignores SIGTERM for PID 1, which
/// hushdns is in a container.
async fn shutdown_signal() -> anyhow::Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = term.recv() => Ok("SIGTERM"),
            _ = int.recv() => Ok("SIGINT"),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok("Ctrl+C")
    }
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

fn spawn_maintenance_task(db: Database) {
    tokio::spawn(async move {
        let twenty_four_hours = std::time::Duration::from_secs(24 * 3600);
        // First prune shortly after startup: a process restarted more often
        // than every 24h would otherwise never enforce the retention period.
        let mut prune_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_secs(300),
            twenty_four_hours,
        );
        prune_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            prune_interval.tick().await;
            info!("Running scheduled 24h database maintenance");
            match db.call(|db| db.prune_old_queries(RETENTION_DAYS)).await {
                Ok(deleted) => {
                    info!("Pruned {deleted} query logs older than {RETENTION_DAYS} days")
                }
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
    });
}

/// Folder for the blocklist copies, next to the database (`hushdns.db-lists`).
fn lists_dir(db_path: &Path) -> PathBuf {
    let mut dir = db_path.as_os_str().to_owned();
    dir.push("-lists");
    dir.into()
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
    fn bootstrap_servers_are_ip_addresses() {
        let parse = |v: &str| {
            Args::try_parse_from(["hushdns", "--bootstrap-dns", v]).map(|a| a.bootstrap_dns)
        };
        let ips = parse("9.9.9.9,2620:fe::fe").unwrap();
        assert_eq!(ips.len(), 2);
        assert!(parse("dns.example").is_err());
        assert_eq!(
            Args::try_parse_from(["hushdns"])
                .unwrap()
                .bootstrap_dns
                .len(),
            2
        );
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
