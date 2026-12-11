use moka::future::Cache;
use moka::Expiry;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default lower bound for cached TTLs (seconds).
pub const DEFAULT_MIN_TTL_SECS: u32 = 5;
/// Upper bound for cached TTLs (seconds).
pub const MAX_TTL_SECS: u32 = 3600;

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub raw_packet: Vec<u8>,
    /// Effective (clamped) TTL of the entry.
    pub ttl: Duration,
    pub inserted_at: Instant,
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
        Some(value.ttl)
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
        Some(value.ttl)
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

pub struct DnsCache {
    inner: Cache<String, CachedResponse>,
    min_ttl_secs: AtomicU32,
}

impl DnsCache {
    pub fn new(max_capacity: u64) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_capacity)
            .expire_after(DnsExpiry)
            .build();
        Self {
            inner,
            min_ttl_secs: AtomicU32::new(DEFAULT_MIN_TTL_SECS),
        }
    }

    /// Lower bound applied to TTLs on insert (default [`DEFAULT_MIN_TTL_SECS`]).
    /// Affects entries inserted afterwards.
    pub fn set_min_ttl(&self, secs: u32) {
        self.min_ttl_secs
            .store(secs.clamp(1, MAX_TTL_SECS), Ordering::Relaxed);
    }

    /// Look up a cached DNS response and rewrite its 2-byte Transaction ID to match the request.
    pub async fn get(&self, key: &str, request_id: u16) -> Option<Vec<u8>> {
        self.lookup(key, request_id).await.map(|hit| hit.packet)
    }

    /// Like [`get`](Self::get) but also reports TTL bookkeeping and counts the hit.
    pub async fn lookup(&self, key: &str, request_id: u16) -> Option<CacheHit> {
        let entry = self.inner.get(key).await?;
        let age = entry.inserted_at.elapsed();
        if age >= entry.ttl {
            return None;
        }
        let hits = entry.hits.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        Some(CacheHit {
            packet: with_id(entry.raw_packet, request_id),
            ttl: entry.ttl,
            remaining: entry.ttl - age,
            hits,
        })
    }

    /// Insert a raw DNS response packet with a clamped TTL (between the
    /// configured minimum, default 5s, and 3600s).
    pub async fn insert(&self, key: String, raw_packet: Vec<u8>, ttl_secs: u32) {
        let min = self.min_ttl_secs.load(Ordering::Relaxed);
        let clamped_ttl = ttl_secs.clamp(min, MAX_TTL_SECS) as u64;
        self.inner
            .insert(
                key,
                CachedResponse {
                    raw_packet,
                    ttl: Duration::from_secs(clamped_ttl),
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
}
