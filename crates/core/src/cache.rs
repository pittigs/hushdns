use moka::future::Cache;
use moka::Expiry;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub raw_packet: Vec<u8>,
    pub ttl: Duration,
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
}

pub struct DnsCache {
    inner: Cache<String, CachedResponse>,
}

impl DnsCache {
    pub fn new(max_capacity: u64) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_capacity)
            .expire_after(DnsExpiry)
            .build();
        Self { inner }
    }

    /// Look up a cached DNS response and rewrite its 2-byte Transaction ID to match the request.
    pub async fn get(&self, key: &str, request_id: u16) -> Option<Vec<u8>> {
        let entry = self.inner.get(key).await?;
        let mut packet = entry.raw_packet;
        if packet.len() >= 2 {
            let id_bytes = request_id.to_be_bytes();
            packet[0] = id_bytes[0];
            packet[1] = id_bytes[1];
        }
        Some(packet)
    }

    /// Insert a raw DNS response packet with a clamped TTL (between 5s and 3600s).
    pub async fn insert(&self, key: String, raw_packet: Vec<u8>, ttl_secs: u32) {
        let clamped_ttl = ttl_secs.clamp(5, 3600) as u64;
        self.inner
            .insert(
                key,
                CachedResponse {
                    raw_packet,
                    ttl: Duration::from_secs(clamped_ttl),
                },
            )
            .await;
    }

    pub async fn entry_count(&self) -> u64 {
        self.inner.run_pending_tasks().await;
        self.inner.entry_count()
    }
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
}
