//! Lock-free query counters for the DNS hot path.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Point-in-time snapshot of DNS server counters (since process start).
///
/// `total_queries == blocked + local + cached + forwarded + bypassed + errors`:
/// every answered query is counted in exactly one of those outcome buckets.
/// `cache_hits`/`cache_misses` count cache lookups (local answers and names
/// blocked directly never consult the cache); a bypassed query served from cache is a cache hit
/// but counted under `bypassed`, not `cached`. `stale_served` is the subset of
/// `cached`/`bypassed` answers that came from an expired entry (RFC 8767).
/// `prefetches` counts background refreshes started before an entry expired.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DnsMetrics {
    pub total_queries: u64,
    pub blocked: u64,
    pub local: u64,
    pub cached: u64,
    pub forwarded: u64,
    pub bypassed: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    /// Mean latency of successful upstream exchanges (client-triggered and
    /// background refreshes), in milliseconds. 0.0 until the first one.
    pub upstream_latency_ms_avg: f64,
    pub stale_served: u64,
    pub prefetches: u64,
}

#[derive(Default)]
pub(crate) struct MetricsCounters {
    pub(crate) total_queries: AtomicU64,
    pub(crate) blocked: AtomicU64,
    pub(crate) local: AtomicU64,
    pub(crate) cached: AtomicU64,
    pub(crate) forwarded: AtomicU64,
    pub(crate) bypassed: AtomicU64,
    pub(crate) errors: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) cache_misses: AtomicU64,
    pub(crate) stale_served: AtomicU64,
    pub(crate) prefetches: AtomicU64,
    upstream_latency_us_total: AtomicU64,
    upstream_latency_samples: AtomicU64,
}

/// Relaxed is enough: counters are independent and only need to be eventually
/// visible to the snapshot reader.
#[inline]
pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl MetricsCounters {
    pub(crate) fn record_upstream_latency(&self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.upstream_latency_us_total
            .fetch_add(micros, Ordering::Relaxed);
        bump(&self.upstream_latency_samples);
    }

    pub(crate) fn snapshot(&self) -> DnsMetrics {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let samples = load(&self.upstream_latency_samples);
        let upstream_latency_ms_avg = if samples == 0 {
            0.0
        } else {
            load(&self.upstream_latency_us_total) as f64 / samples as f64 / 1000.0
        };
        DnsMetrics {
            total_queries: load(&self.total_queries),
            blocked: load(&self.blocked),
            local: load(&self.local),
            cached: load(&self.cached),
            forwarded: load(&self.forwarded),
            bypassed: load(&self.bypassed),
            errors: load(&self.errors),
            cache_hits: load(&self.cache_hits),
            cache_misses: load(&self.cache_misses),
            upstream_latency_ms_avg,
            stale_served: load(&self.stale_served),
            prefetches: load(&self.prefetches),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_snapshot_is_all_zero() {
        assert_eq!(MetricsCounters::default().snapshot(), DnsMetrics::default());
    }

    #[test]
    fn latency_average_is_mean_of_samples_in_ms() {
        let m = MetricsCounters::default();
        m.record_upstream_latency(Duration::from_millis(10));
        m.record_upstream_latency(Duration::from_millis(30));
        assert!((m.snapshot().upstream_latency_ms_avg - 20.0).abs() < 1e-9);
    }

    #[test]
    fn snapshot_serializes_with_field_names() {
        let m = MetricsCounters::default();
        bump(&m.blocked);
        bump(&m.blocked);
        let json = serde_json::to_value(m.snapshot()).unwrap();
        assert_eq!(json["blocked"], 2);
        assert_eq!(json["upstream_latency_ms_avg"], 0.0);
        assert_eq!(json["prefetches"], 0);
    }
}
