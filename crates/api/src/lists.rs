//! Keeps the blocklists in the [`FilterEngine`] in step with the database.
//!
//! Reloads run one at a time in their own task, and the new lists replace the
//! old ones in a single swap. A list that cannot be downloaded keeps its last
//! good content, from memory or from the copy next to the database.

use crate::db::{BlocklistRecord, Database};
use anyhow::Result;
use hushdns_core::filter::{download_list, parse_list, DomainSet, FilterEngine};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::{info, warn};

/// Id of the small built-in list that is active until a real one is loaded.
pub const BUILTIN_LIST_ID: i64 = 0;
const BUILTIN_DOMAINS: &str = "doubleclick.net\ngoogle-analytics.com\n";

const REFRESH_INTERVAL: Duration = Duration::from_secs(12 * 3600);
pub const FIRST_RETRY: Duration = Duration::from_secs(10);
const MAX_RETRY: Duration = Duration::from_secs(600);
const PARALLEL_DOWNLOADS: usize = 4;

/// Which lists to download. Enabled lists that are not in memory are always
/// downloaded as well.
#[derive(Clone, Copy, Debug)]
pub enum Scope {
    All,
    /// Only lists whose last download failed.
    Stale,
    One(i64),
}

#[derive(Debug, Default)]
pub struct Report {
    /// Rules in the lists that were downloaded.
    pub loaded: usize,
    /// Id and name of the lists that could not be downloaded.
    pub failed: Vec<(i64, String)>,
}

impl Report {
    pub fn failed_names(&self) -> Vec<String> {
        self.failed.iter().map(|(_, name)| name.clone()).collect()
    }

    pub fn has_failed(&self, id: i64) -> bool {
        self.failed.iter().any(|(failed, _)| *failed == id)
    }
}

pub struct ListReloader {
    db: Database,
    filter: Arc<FilterEngine>,
    /// Folder for the last good content of each list; `None` keeps it in memory only.
    cache_dir: Option<PathBuf>,
    /// Held during a reload, so reloads never overlap.
    gate: tokio::sync::Mutex<()>,
    stale: Mutex<HashSet<i64>>,
    /// Tells the schedule that a reload requested by the admin had failures.
    retry: Notify,
}

impl ListReloader {
    pub fn new(db: Database, filter: Arc<FilterEngine>, cache_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            db,
            filter,
            cache_dir,
            gate: tokio::sync::Mutex::new(()),
            stale: Mutex::new(HashSet::new()),
            retry: Notify::new(),
        })
    }

    /// Activate the stored copies of all enabled lists (at startup, before
    /// any download), or the built-in list if there are none.
    pub fn load_cached(&self) -> Result<()> {
        let mut lists: Vec<_> = enabled(self.db.list_blocklists()?)
            .into_iter()
            .filter_map(|list| Some((list.id, self.read_copy(list.id)?)))
            .collect();
        if lists.is_empty() {
            lists.push((BUILTIN_LIST_ID, Arc::new(parse_list(BUILTIN_DOMAINS))));
        }
        self.filter.replace_lists(lists);
        let (blocked, _) = self.filter.count_rules();
        info!("Loaded {blocked} blocked domains from the last session");
        Ok(())
    }

    /// Reload and wait for the result. Dropping the future (the client went
    /// away) does not stop the reload.
    pub async fn reload(self: &Arc<Self>, scope: Scope) -> Result<Report> {
        self.spawn_reload(scope).await?
    }

    /// Like [`Self::reload`], without having to wait for it.
    pub fn spawn_reload(self: &Arc<Self>, scope: Scope) -> JoinHandle<Result<Report>> {
        let this = self.clone();
        tokio::spawn(async move {
            let result = this.run(scope).await;
            match &result {
                Ok(report) if report.failed.is_empty() => {}
                Ok(_) => this.retry.notify_one(),
                Err(e) => warn!("Filter reload failed: {e:#}"),
            }
            result
        })
    }

    /// Stop using a list right away. Call this after the list was disabled or
    /// deleted in the database; the reload that follows does the rest, but may
    /// have to wait for running downloads.
    pub fn deactivate(&self, id: i64) {
        self.filter.remove_list(id);
    }

    /// Load all lists now and every 12 hours. Failed downloads are repeated
    /// after `first_retry`, then at doubling intervals of up to 10 minutes.
    pub fn spawn_schedule(self: &Arc<Self>, first_retry: Duration) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut next_refresh = Instant::now();
            let mut delay = first_retry;
            loop {
                let scope = if Instant::now() >= next_refresh {
                    next_refresh = Instant::now() + REFRESH_INTERVAL;
                    Scope::All
                } else {
                    Scope::Stale
                };
                let complete = match this.run(scope).await {
                    Ok(report) => report.failed.is_empty(),
                    Err(e) => {
                        warn!("Blocklist sync failed: {e:#}");
                        false
                    }
                };
                if complete {
                    delay = first_retry;
                    tokio::select! {
                        _ = tokio::time::sleep_until(next_refresh) => {}
                        _ = this.retry.notified() => tokio::time::sleep(delay).await,
                    }
                } else {
                    info!("Retrying failed blocklists in {} s", delay.as_secs());
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(MAX_RETRY);
                }
            }
        });
    }

    async fn run(&self, scope: Scope) -> Result<Report> {
        let _gate = self.gate.lock().await;
        let lists = enabled(self.db.call(|db| db.list_blocklists()).await?);

        let slots = Arc::new(Semaphore::new(PARALLEL_DOWNLOADS));
        let mut downloads = JoinSet::new();
        for list in lists {
            let wanted = match scope {
                Scope::All => true,
                Scope::Stale => self.stale().contains(&list.id),
                Scope::One(id) => id == list.id,
            };
            if wanted || self.filter.list(list.id).is_none() {
                let slots = slots.clone();
                downloads.spawn(async move {
                    let _slot = slots.acquire_owned().await;
                    let result = download_list(&list.url).await;
                    (list, result)
                });
            }
        }

        let mut report = Report::default();
        let mut fresh: HashMap<i64, Arc<DomainSet>> = HashMap::new();
        while let Some(done) = downloads.join_next().await {
            let (list, result) = done?;
            match result {
                Ok(domains) => {
                    report.loaded += domains.len();
                    self.stale().remove(&list.id);
                    fresh.insert(list.id, Arc::new(domains));
                }
                Err(e) => {
                    warn!("Failed to refresh blocklist '{}': {e:#}", list.name);
                    self.stale().insert(list.id);
                    report.failed.push((list.id, list.name));
                }
            }
        }

        // The admin may have changed the lists during the downloads, so the
        // database decides again which ones are active now.
        let all = self.db.call(|db| db.list_blocklists()).await?;
        let known: HashSet<i64> = all.iter().map(|l| l.id).collect();
        self.stale().retain(|id| known.contains(id));
        fresh.retain(|id, _| known.contains(id));

        let enabled = enabled(all);
        let mut active: Vec<_> = enabled
            .iter()
            .filter_map(|list| {
                let domains = fresh
                    .get(&list.id)
                    .cloned()
                    .or_else(|| self.filter.list(list.id))
                    .or_else(|| self.read_copy(list.id))?;
                Some((list.id, domains))
            })
            .collect();
        if active.is_empty() && !enabled.is_empty() {
            // Nothing could be loaded yet: the built-in list beats no list.
            let builtin = self.filter.list(BUILTIN_LIST_ID);
            active.extend(builtin.map(|domains| (BUILTIN_LIST_ID, domains)));
        }
        self.filter.replace_lists(active);

        let cache_dir = self.cache_dir.clone();
        self.db
            .call(move |db| {
                for (id, domains) in &fresh {
                    db.update_blocklist_count(*id, domains.len())?;
                }
                if let Some(dir) = cache_dir {
                    if let Err(e) = store_copies(&dir, &fresh, &known) {
                        warn!("Could not store blocklists in {}: {e}", dir.display());
                    }
                }
                Ok(())
            })
            .await?;

        let (blocked, allowed) = self.filter.count_rules();
        info!("Filter reload complete: {blocked} blocked domains, {allowed} allowed domains");
        Ok(report)
    }

    fn stale(&self) -> std::sync::MutexGuard<'_, HashSet<i64>> {
        self.stale.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_copy(&self, id: i64) -> Option<Arc<DomainSet>> {
        let text = std::fs::read_to_string(copy_path(self.cache_dir.as_ref()?, id)).ok()?;
        // Already canonical, one per line (see `store_copies`).
        let domains: DomainSet = text.lines().map(Into::into).collect();
        (!domains.is_empty()).then(|| Arc::new(domains))
    }
}

fn enabled(lists: Vec<BlocklistRecord>) -> Vec<BlocklistRecord> {
    lists.into_iter().filter(|l| l.enabled).collect()
}

/// List ids are never reused (AUTOINCREMENT), so the id names the file.
fn copy_path(dir: &Path, id: i64) -> PathBuf {
    dir.join(format!("{id}.txt"))
}

/// Write the copies of `fresh` and delete those of lists not in `known`.
fn store_copies(
    dir: &Path,
    fresh: &HashMap<i64, Arc<DomainSet>>,
    known: &HashSet<i64>,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (id, domains) in fresh {
        let mut text = String::new();
        for domain in domains.iter() {
            text.push_str(domain);
            text.push('\n');
        }
        // Rename into place, so a crash never leaves half a list behind.
        let tmp = dir.join(format!("{id}.tmp"));
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, copy_path(dir, *id))?;
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let id = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".txt"))
            .and_then(|n| n.parse::<i64>().ok());
        if id.is_some_and(|id| !known.contains(&id)) {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as UrlPath, State};
    use axum::http::StatusCode;
    use axum::{routing::get, Router};

    /// List server whose answers can change: content, or `None` for a 500.
    /// Requests wait while `hold` has no permits.
    #[derive(Clone)]
    struct FakeServer {
        url: String,
        lists: Arc<Mutex<HashMap<String, String>>>,
        hold: Arc<Semaphore>,
        requests: Arc<Semaphore>,
    }

    impl FakeServer {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = Self {
                url: format!("http://{}", listener.local_addr().unwrap()),
                lists: Arc::default(),
                hold: Arc::new(Semaphore::new(1000)),
                requests: Arc::new(Semaphore::new(0)),
            };
            async fn serve(
                State(s): State<FakeServer>,
                UrlPath(name): UrlPath<String>,
            ) -> Result<String, StatusCode> {
                s.requests.add_permits(1);
                let _permit = s.hold.acquire().await;
                let lists = s.lists.lock().unwrap();
                let text = lists.get(&name).cloned();
                text.ok_or(StatusCode::INTERNAL_SERVER_ERROR)
            }
            let app = Router::new()
                .route("/:name", get(serve))
                .with_state(server.clone());
            tokio::spawn(async move { axum::serve(listener, app).await });
            server
        }

        fn set(&self, name: &str, text: &str) {
            let mut lists = self.lists.lock().unwrap();
            lists.insert(name.into(), text.into());
        }

        fn fail(&self, name: &str) {
            self.lists.lock().unwrap().remove(name);
        }

        fn add(&self, db: &Database, name: &str) -> i64 {
            db.add_blocklist(name, &format!("{}/{name}", self.url))
                .unwrap()
        }

        /// Block answers, and return the permits to release them again.
        async fn pause(&self) -> tokio::sync::OwnedSemaphorePermit {
            self.hold.clone().acquire_many_owned(1000).await.unwrap()
        }

        async fn wait_for_request(&self) {
            self.requests.acquire().await.unwrap().forget();
        }
    }

    fn empty_db() -> Database {
        let db = Database::open(":memory:").unwrap();
        for list in db.list_blocklists().unwrap() {
            db.delete_blocklist(list.id).unwrap();
        }
        db
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hushdns-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    async fn wait_until(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out: {what}");
    }

    #[tokio::test]
    async fn failed_download_keeps_the_previous_rules() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        server.add(&db, "a");
        server.add(&db, "b");
        server.set("a", "a.test");
        server.set("b", "b.test");
        let lists = ListReloader::new(db.clone(), filter.clone(), None);
        assert!(lists.reload(Scope::All).await.unwrap().failed.is_empty());

        server.fail("a");
        server.set("b", "b2.test");
        let report = lists.reload(Scope::All).await.unwrap();
        assert_eq!(report.failed_names(), ["a"]);
        assert_eq!(report.loaded, 1);
        assert!(filter.is_blocked("a.test"));
        assert!(filter.is_blocked("b2.test"));
        assert!(!filter.is_blocked("b.test"));
        // A page without rules (captive portal) counts as a failure too
        server.set("a", "<html>Please log in</html>");
        assert_eq!(
            lists.reload(Scope::All).await.unwrap().failed_names(),
            ["a"]
        );
        assert!(filter.is_blocked("a.test"));
    }

    #[tokio::test]
    async fn rules_stay_active_during_a_reload() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        server.add(&db, "a");
        server.set("a", "a.test\nfree.test");
        filter.add_blocked("own.test");
        filter.add_allowed("free.test");
        let lists = ListReloader::new(db, filter.clone(), None);
        lists.reload(Scope::All).await.unwrap();
        server.wait_for_request().await;

        let pause = server.pause().await;
        let reload = lists.spawn_reload(Scope::All);
        server.wait_for_request().await;
        assert!(filter.is_blocked("a.test"));
        assert!(filter.is_blocked("own.test"));
        assert!(!filter.is_blocked("free.test"));
        drop(pause);
        reload.await.unwrap().unwrap();
        assert!(filter.is_blocked("a.test"));
    }

    #[tokio::test]
    async fn dropping_the_caller_does_not_stop_the_reload() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        server.add(&db, "a");
        server.set("a", "a.test");
        let lists = ListReloader::new(db, filter.clone(), None);

        let pause = server.pause().await;
        let caller = tokio::spawn({
            let lists = lists.clone();
            async move { lists.reload(Scope::All).await }
        });
        server.wait_for_request().await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        drop(pause);
        wait_until("reload finishes", || filter.is_blocked("a.test")).await;
    }

    #[tokio::test]
    async fn overlapping_reloads_end_in_the_database_state() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        let a = server.add(&db, "a");
        let b = server.add(&db, "b");
        server.set("a", "a.test");
        server.set("b", "b.test");
        db.toggle_blocklist(b, false).unwrap();
        let lists = ListReloader::new(db.clone(), filter.clone(), None);

        let pause = server.pause().await;
        let first = lists.spawn_reload(Scope::All);
        server.wait_for_request().await;
        db.toggle_blocklist(a, false).unwrap();
        db.toggle_blocklist(b, true).unwrap();
        let second = lists.spawn_reload(Scope::Stale);
        drop(pause);
        first.await.unwrap().unwrap();
        assert!(!filter.is_blocked("a.test"), "disabled during the download");
        second.await.unwrap().unwrap();
        assert!(!filter.is_blocked("a.test"));
        assert!(filter.is_blocked("b.test"));
    }

    #[tokio::test]
    async fn disabled_list_stops_blocking_during_a_running_reload() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        let a = server.add(&db, "a");
        server.add(&db, "b");
        server.set("a", "a.test\nboth.test");
        server.set("b", "b.test\nboth.test");
        let lists = ListReloader::new(db.clone(), filter.clone(), None);
        lists.reload(Scope::All).await.unwrap();
        assert_eq!(filter.count_rules().0, 3);

        let pause = server.pause().await;
        let running = lists.spawn_reload(Scope::All);
        db.toggle_blocklist(a, false).unwrap();
        lists.deactivate(a);
        assert!(!filter.is_blocked("a.test"));
        assert!(filter.is_blocked("b.test") && filter.is_blocked("both.test"));
        assert_eq!(filter.count_rules().0, 2);
        drop(pause);
        running.await.unwrap().unwrap();
        assert!(!filter.is_blocked("a.test"));
    }

    #[tokio::test]
    async fn restart_without_network_uses_the_stored_copy() {
        let server = FakeServer::start().await;
        let dir = temp_dir("copy");
        let db = empty_db();
        let a = server.add(&db, "a");
        let b = server.add(&db, "b");
        server.set("a", "||bücher.example^");
        server.set("b", "b.test");
        let lists = ListReloader::new(db.clone(), FilterEngine::new(), Some(dir.clone()));
        lists.reload(Scope::All).await.unwrap();

        server.fail("a");
        server.fail("b");
        let filter = FilterEngine::new();
        let lists = ListReloader::new(db.clone(), filter.clone(), Some(dir.clone()));
        lists.load_cached().unwrap();
        assert!(filter.is_blocked("xn--bcher-kva.example"));
        assert_eq!(lists.reload(Scope::All).await.unwrap().failed.len(), 2);
        assert!(filter.is_blocked("xn--bcher-kva.example"));
        assert!(filter.is_blocked("b.test"));

        // Deleting a list removes its copy
        db.delete_blocklist(b).unwrap();
        lists.reload(Scope::Stale).await.unwrap();
        assert!(!filter.is_blocked("b.test"));
        assert!(copy_path(&dir, a).exists());
        assert!(!copy_path(&dir, b).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn schedule_retries_until_the_lists_are_loaded() {
        let server = FakeServer::start().await;
        let (db, filter) = (empty_db(), FilterEngine::new());
        server.add(&db, "a");
        let lists = ListReloader::new(db.clone(), filter.clone(), None);
        lists.load_cached().unwrap();
        lists.spawn_schedule(Duration::from_millis(20));
        server.wait_for_request().await;
        server.wait_for_request().await;
        assert!(filter.is_blocked("doubleclick.net"), "built-in list stays");
        server.set("a", "a.test");
        wait_until("retry succeeds", || filter.is_blocked("a.test")).await;
        assert!(!filter.is_blocked("doubleclick.net"));

        // A list added later that fails is retried as well
        let b = server.add(&db, "b");
        assert_eq!(
            lists.reload(Scope::One(b)).await.unwrap().failed_names(),
            ["b"]
        );
        server.set("b", "b.test");
        wait_until("added list", || filter.is_blocked("b.test")).await;
    }
}
