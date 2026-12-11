use hickory_proto::op::Message;
use moka::future::Cache;
use moka::Expiry;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default lower bound for cached TTLs (seconds).
pub const DEFAULT_MIN_TTL_SECS: u32 = 5;
/// Upper bound for cached TTLs (seconds).
pub const MAX_TTL_SECS: u32 = 3600;
/// How long expired entries are kept for serve-stale by default (RFC 8767
/// suggests 1-3 days).
pub const DEFAULT_STALE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// Upper bound for the serve-stale window; larger values are clamped.
pub const MAX_STALE_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// TTL written into stale answers (RFC 8767 section 4 recommends 30 s).
pub const STALE_ANSWER_TTL_SECS: u32 = 30;

/// Replies larger than this are forwarded but never cached. Typical answers
/// are well under 1 KiB; big ones (huge TXT/DNSKEY sets) are rare and would
/// otherwise dominate memory, especially with 24 h serve-stale retention.
pub const MAX_CACHEABLE_RESPONSE_BYTES: usize = 8 * 1024;
/// Default total memory budget for cached replies (keys + packets + a fixed
/// per-entry overhead). Sized for a Raspberry Pi.
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 32 * 1024 * 1024;
/// Rough per-entry bookkeeping cost (struct, Arc, moka node) added to the
/// key and packet length when weighing an entry.
const ENTRY_OVERHEAD_BYTES: u64 = 128;

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub raw_packet: Vec<u8>,
    /// Effective (clamped) TTL of the entry.
    pub ttl: Duration,
    pub inserted_at: Instant,
    /// How long the entry stays in memory: `ttl`, plus the serve-stale window
    /// if serve-stale was enabled at insert time.
    pub retain: Duration,
    /// Number of times this entry has been served. Shared between clones.
    pub hits: Arc<AtomicU32>,
}

struct DnsExpiry;

impl Expiry<String, CachedResponse> for DnsExpiry {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &CachedResponse,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.retain)
    }

    // Re-inserting a key (e.g. a background refresh) must restart its
    // lifetime; moka's default would keep the old expiry.
    fn expire_after_update(
        &self,
        _key: &String,
        value: &CachedResponse,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.retain)
    }
}

/// A fresh cache hit.
#[derive(Clone, Debug)]
pub struct CacheHit {
    /// Response packet with the transaction ID rewritten to the request's.
    pub packet: Vec<u8>,
    pub ttl: Duration,
    /// Time left until the entry expires.
    pub remaining: Duration,
    /// How often the entry has been served, including this hit.
    pub hits: u32,
}

/// Result of [`DnsCache::lookup_with_stale`].
#[derive(Clone, Debug)]
pub enum CacheLookup {
    Fresh(CacheHit),
    /// Expired but within the serve-stale window. Packet has the request's
    /// transaction ID and all TTLs set to [`STALE_ANSWER_TTL_SECS`].
    Stale(Vec<u8>),
    Miss,
}

/// TTL cache of raw upstream replies, bounded both by entry count and by a
/// total byte budget. With serve-stale on, expired entries stay until the
/// stale window passes; they count toward the same limits, so stale retention
/// never grows memory beyond them.
///
/// Both limits are enforced through one moka weigher: each entry weighs
/// `max(approx. bytes, max_bytes / max_entries)` against a capacity of
/// `max_bytes`, so neither more than `max_entries` entries nor more than
/// `max_bytes` bytes fit.
pub struct DnsCache {
    inner: Cache<String, CachedResponse>,
    min_ttl_secs: AtomicU32,
    serve_stale: AtomicBool,
    stale_window_secs: AtomicU64,
}

impl DnsCache {
    /// Cache holding at most `max_entries` entries within the default byte
    /// budget [`DEFAULT_MAX_CACHE_BYTES`].
    pub fn new(max_entries: u64) -> Self {
        Self::with_limits(max_entries, DEFAULT_MAX_CACHE_BYTES)
    }

    /// Cache holding at most `max_entries` entries and about `max_bytes`
    /// bytes of keys and packets (see the type docs).
    pub fn with_limits(max_entries: u64, max_bytes: u64) -> Self {
        let max_bytes = max_bytes.clamp(1, u32::MAX as u64);
        let min_weight = (max_bytes / max_entries.max(1)).max(1);
        let inner = Cache::builder()
            .max_capacity(max_bytes)
            .weigher(move |key: &String, value: &CachedResponse| -> u32 {
                let bytes = key.len() as u64 + value.raw_packet.len() as u64 + ENTRY_OVERHEAD_BYTES;
                bytes.max(min_weight).min(u32::MAX as u64) as u32
            })
            .expire_after(DnsExpiry)
            .build();
        Self {
            inner,
            min_ttl_secs: AtomicU32::new(DEFAULT_MIN_TTL_SECS),
            serve_stale: AtomicBool::new(true),
            stale_window_secs: AtomicU64::new(DEFAULT_STALE_WINDOW.as_secs()),
        }
    }

    /// Lower bound applied to TTLs on insert (default [`DEFAULT_MIN_TTL_SECS`]).
    /// Affects entries inserted afterwards.
    pub fn set_min_ttl(&self, secs: u32) {
        self.min_ttl_secs
            .store(secs.clamp(1, MAX_TTL_SECS), Ordering::Relaxed);
    }

    /// Enable/disable keeping and serving expired entries (default on).
    pub fn set_serve_stale(&self, enabled: bool) {
        self.serve_stale.store(enabled, Ordering::Relaxed);
    }

    pub fn serve_stale_enabled(&self) -> bool {
        self.serve_stale.load(Ordering::Relaxed)
    }

    /// How long past expiry an entry may still be served stale (default
    /// [`DEFAULT_STALE_WINDOW`], at most [`MAX_STALE_WINDOW`]). Applies to
    /// entries inserted afterwards.
    pub fn set_stale_window(&self, window: Duration) {
        self.stale_window_secs
            .store(window.min(MAX_STALE_WINDOW).as_secs(), Ordering::Relaxed);
    }

    /// Fresh hit, stale hit (serve-stale on and entry within the stale window)
    /// or miss. Stale hits do not count towards the prefetch hit counter.
    pub async fn lookup_with_stale(&self, key: &str, request_id: u16) -> CacheLookup {
        let Some(entry) = self.inner.get(key).await else {
            return CacheLookup::Miss;
        };
        let age = entry.inserted_at.elapsed();
        if age < entry.ttl {
            let hits = entry.hits.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            return CacheLookup::Fresh(CacheHit {
                packet: with_id(entry.raw_packet, request_id),
                ttl: entry.ttl,
                remaining: entry.ttl - age,
                hits,
            });
        }
        if !self.serve_stale_enabled() || age >= entry.retain {
            return CacheLookup::Miss;
        }
        match with_ttl(&entry.raw_packet, STALE_ANSWER_TTL_SECS) {
            Some(packet) => CacheLookup::Stale(with_id(packet, request_id)),
            None => CacheLookup::Miss,
        }
    }

    /// Drop an entry (e.g. the name no longer exists upstream).
    pub async fn remove(&self, key: &str) {
        self.inner.invalidate(key).await;
    }

    /// Look up a cached DNS response and rewrite its 2-byte Transaction ID to match the request.
    pub async fn get(&self, key: &str, request_id: u16) -> Option<Vec<u8>> {
        self.lookup(key, request_id).await.map(|hit| hit.packet)
    }

    /// Like [`get`](Self::get) but also reports TTL bookkeeping and counts the
    /// hit. Fresh entries only.
    pub async fn lookup(&self, key: &str, request_id: u16) -> Option<CacheHit> {
        match self.lookup_with_stale(key, request_id).await {
            CacheLookup::Fresh(hit) => Some(hit),
            CacheLookup::Stale(_) | CacheLookup::Miss => None,
        }
    }

    /// Insert a raw DNS response packet with a clamped TTL (between the
    /// configured minimum, default 5s, and 3600s). Packets larger than
    /// [`MAX_CACHEABLE_RESPONSE_BYTES`] are ignored.
    pub async fn insert(&self, key: String, raw_packet: Vec<u8>, ttl_secs: u32) {
        if raw_packet.len() > MAX_CACHEABLE_RESPONSE_BYTES {
            return;
        }
        let min = self.min_ttl_secs.load(Ordering::Relaxed);
        let ttl = Duration::from_secs(ttl_secs.clamp(min, MAX_TTL_SECS) as u64);
        let retain = if self.serve_stale_enabled() {
            ttl.saturating_add(Duration::from_secs(
                self.stale_window_secs.load(Ordering::Relaxed),
            ))
        } else {
            ttl
        };
        self.inner
            .insert(
                key,
                CachedResponse {
                    raw_packet,
                    ttl,
                    retain,
                    inserted_at: Instant::now(),
                    hits: Arc::new(AtomicU32::new(0)),
                },
            )
            .await;
    }

    pub async fn entry_count(&self) -> u64 {
        self.inner.run_pending_tasks().await;
        self.inner.entry_count()
    }

    /// Approximate bytes held (sum of entry weights, see the type docs).
    pub async fn weighted_size(&self) -> u64 {
        self.inner.run_pending_tasks().await;
        self.inner.weighted_size()
    }
}

/// Re-encode `packet` with every record TTL (except EDNS OPT, which hickory
/// keeps separately) set to `ttl`. `None` if the packet does not parse.
fn with_ttl(packet: &[u8], ttl: u32) -> Option<Vec<u8>> {
    let mut msg = Message::from_vec(packet).ok()?;
    let set = |records: Vec<hickory_proto::rr::Record>| {
        records
            .into_iter()
            .map(|mut r| {
                r.ttl = ttl;
                r
            })
            .collect::<Vec<_>>()
    };
    let answers = set(std::mem::take(&mut msg.answers));
    let authority = set(std::mem::take(&mut msg.authorities));
    let additional = set(std::mem::take(&mut msg.additionals));
    msg.insert_answers(answers);
    msg.insert_authorities(authority);
    msg.insert_additionals(additional);
    msg.to_vec().ok()
}

fn with_id(mut packet: Vec<u8>, request_id: u16) -> Vec<u8> {
    if packet.len() >= 2 {
        packet[..2].copy_from_slice(&request_id.to_be_bytes());
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn miss_returns_none() {
        let c = DnsCache::new(100);
        assert!(c.get("nope.example.:A", 1).await.is_none());
    }

    #[tokio::test]
    async fn hit_rewrites_transaction_id_to_request_id() {
        let c = DnsCache::new(100);
        // Original response had transaction id 0x1111
        let packet = vec![0x11, 0x11, 0x81, 0x80, 0xAA, 0xBB];
        c.insert("example.com.:A".into(), packet, 60).await;

        let got = c.get("example.com.:A", 0xBEEF).await.expect("cache hit");
        assert_eq!(&got[0..2], &[0xBE, 0xEF]);
        // Payload after the header must be untouched
        assert_eq!(&got[2..], &[0x81, 0x80, 0xAA, 0xBB]);
    }

    #[tokio::test]
    async fn short_packet_is_returned_without_id_rewrite() {
        let c = DnsCache::new(100);
        c.insert("tiny".into(), vec![0x42], 60).await;
        let got = c.get("tiny", 0xBEEF).await.expect("cache hit");
        assert_eq!(got, vec![0x42]);
    }

    #[tokio::test]
    async fn entry_count_reflects_inserts() {
        let c = DnsCache::new(100);
        c.insert("a".into(), vec![0, 0, 0, 0], 60).await;
        c.insert("b".into(), vec![0, 0, 0, 0], 60).await;
        assert_eq!(c.entry_count().await, 2);
    }

    #[tokio::test]
    async fn lookup_counts_hits_and_reports_remaining_ttl() {
        let c = DnsCache::new(100);
        c.insert("k".into(), vec![0, 0, 1, 2], 60).await;
        let first = c.lookup("k", 1).await.unwrap();
        assert_eq!(first.hits, 1);
        assert_eq!(first.ttl, Duration::from_secs(60));
        assert!(first.remaining <= first.ttl && first.remaining > Duration::from_secs(59));
        assert_eq!(c.lookup("k", 2).await.unwrap().hits, 2);
        // get() counts as a hit too
        c.get("k", 3).await.unwrap();
        assert_eq!(c.lookup("k", 4).await.unwrap().hits, 4);
    }

    #[tokio::test]
    async fn reinsert_resets_hits_and_lifetime() {
        let c = DnsCache::new(100);
        c.set_min_ttl(1);
        c.insert("k".into(), vec![0, 0], 1).await;
        c.lookup("k", 1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        c.insert("k".into(), vec![0, 0], 1).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        // 1.4s after the first insert, but only 0.7s after the refresh.
        let hit = c.lookup("k", 2).await.expect("refreshed entry still fresh");
        assert_eq!(hit.hits, 1);
    }

    #[tokio::test]
    async fn ttl_is_clamped_to_min_and_max() {
        let c = DnsCache::new(100);
        c.insert("low".into(), vec![0, 0], 0).await;
        c.insert("high".into(), vec![0, 0], 999_999).await;
        assert_eq!(
            c.lookup("low", 0).await.unwrap().ttl,
            Duration::from_secs(5)
        );
        assert_eq!(
            c.lookup("high", 0).await.unwrap().ttl,
            Duration::from_secs(3600)
        );
        c.set_min_ttl(1);
        c.insert("low".into(), vec![0, 0], 0).await;
        assert_eq!(
            c.lookup("low", 0).await.unwrap().ttl,
            Duration::from_secs(1)
        );
    }

    #[tokio::test]
    async fn expired_entry_is_a_miss() {
        let c = DnsCache::new(100);
        c.set_min_ttl(1);
        c.insert("k".into(), vec![0, 0], 1).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(c.lookup("k", 0).await.is_none());
    }

    fn a_response(ttl: u32) -> Vec<u8> {
        use hickory_proto::op::{MessageType, Query};
        use hickory_proto::rr::{Name, RData, Record, RecordType};
        let name = Name::from_ascii("stale.example.").unwrap();
        let mut m = Message::new(
            0x1111,
            MessageType::Response,
            hickory_proto::op::OpCode::Query,
        );
        m.add_query(Query::query(name.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            name.clone(),
            ttl,
            RData::A(hickory_proto::rr::rdata::A([1, 2, 3, 4].into())),
        ));
        m.add_authority(Record::from_rdata(
            name,
            ttl,
            RData::A(hickory_proto::rr::rdata::A([5, 6, 7, 8].into())),
        ));
        m.to_vec().unwrap()
    }

    #[tokio::test]
    async fn expired_entry_is_served_stale_with_30s_ttls() {
        let c = DnsCache::new(100);
        c.set_min_ttl(1);
        c.insert("k".into(), a_response(1), 1).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;

        let CacheLookup::Stale(pkt) = c.lookup_with_stale("k", 0xABCD).await else {
            panic!("expected stale hit");
        };
        let msg = Message::from_vec(&pkt).unwrap();
        assert_eq!(msg.metadata.id, 0xABCD);
        assert_eq!(msg.answers[0].ttl, STALE_ANSWER_TTL_SECS);
        assert_eq!(msg.authorities[0].ttl, STALE_ANSWER_TTL_SECS);
        assert_eq!(msg.answers[0].data.to_string(), "1.2.3.4");
        // Fresh-only APIs still treat it as a miss.
        assert!(c.lookup("k", 0).await.is_none());
        assert!(c.get("k", 0).await.is_none());
    }

    #[tokio::test]
    async fn stale_entries_expire_after_the_stale_window() {
        let c = DnsCache::new(100);
        c.set_min_ttl(1);
        c.set_stale_window(Duration::from_secs(1));
        c.insert("k".into(), a_response(1), 1).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(matches!(
            c.lookup_with_stale("k", 0).await,
            CacheLookup::Stale(_)
        ));
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(matches!(
            c.lookup_with_stale("k", 0).await,
            CacheLookup::Miss
        ));
        assert_eq!(c.entry_count().await, 0, "evicted from memory too");
    }

    #[tokio::test]
    async fn serve_stale_disabled_means_expired_is_miss_and_not_retained() {
        let c = DnsCache::new(100);
        c.set_min_ttl(1);
        c.set_serve_stale(false);
        c.insert("k".into(), a_response(1), 1).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            c.lookup_with_stale("k", 0).await,
            CacheLookup::Miss
        ));
        assert_eq!(c.entry_count().await, 0);
    }

    #[tokio::test]
    async fn stale_retention_is_bounded_by_capacity() {
        let c = DnsCache::new(10);
        c.set_min_ttl(1);
        for i in 0..200 {
            c.insert(format!("k{i}"), a_response(1), 1).await;
        }
        assert!(c.entry_count().await <= 10);
    }

    #[tokio::test]
    async fn oversized_response_is_not_cached() {
        let c = DnsCache::new(100);
        c.insert("big".into(), vec![0; MAX_CACHEABLE_RESPONSE_BYTES + 1], 60)
            .await;
        c.insert("max".into(), vec![0; MAX_CACHEABLE_RESPONSE_BYTES], 60)
            .await;
        assert!(c.get("big", 1).await.is_none());
        assert!(c.get("max", 1).await.is_some());
    }

    #[tokio::test]
    async fn byte_budget_bounds_memory() {
        let budget = 64 * 1024;
        let c = DnsCache::with_limits(10_000, budget);
        for i in 0..200 {
            c.insert(format!("k{i}"), vec![0; 4096], 60).await;
        }
        assert!(c.weighted_size().await <= budget);
        let n = c.entry_count().await;
        assert!(n > 0 && n <= 16, "{n} entries of ~4 KiB in 64 KiB");
    }

    #[tokio::test]
    async fn entry_cap_still_applies_to_small_entries() {
        let c = DnsCache::with_limits(10, 1024 * 1024);
        for i in 0..200 {
            c.insert(format!("k{i}"), vec![0, 0], 60).await;
        }
        let n = c.entry_count().await;
        assert!(n > 0 && n <= 10, "{n}");
    }

    #[tokio::test]
    async fn huge_stale_window_is_clamped_and_does_not_panic() {
        let c = DnsCache::new(100);
        c.set_stale_window(Duration::from_secs(u64::MAX));
        assert_eq!(
            c.stale_window_secs.load(Ordering::Relaxed),
            MAX_STALE_WINDOW.as_secs()
        );
        c.insert("k".into(), a_response(60), 60).await;
        assert!(c.get("k", 1).await.is_some());
        c.set_stale_window(Duration::MAX);
        c.insert("k2".into(), a_response(60), 60).await;
        assert!(c.get("k2", 1).await.is_some());
    }

    #[tokio::test]
    async fn remove_drops_entry() {
        let c = DnsCache::new(100);
        c.insert("k".into(), a_response(60), 60).await;
        c.remove("k").await;
        assert!(matches!(
            c.lookup_with_stale("k", 0).await,
            CacheLookup::Miss
        ));
    }
}
