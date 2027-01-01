use crate::arp::ArpTable;
use crate::bypass::BypassManager;
use crate::cache::{CacheHit, CacheLookup, DnsCache};
use crate::filter::FilterEngine;
use crate::local_dns::LocalDnsStore;
use crate::metrics::{bump, DnsMetrics, MetricsCounters};
use crate::upstream::UpstreamResolver;
use anyhow::Result;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum QueryStatus {
    Blocked,
    Bypassed,
    Cached,
    Forwarded,
    Local,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryEvent {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub client_mac: Option<String>,
    pub domain: String,
    pub query_type: String,
    pub status: QueryStatus,
    pub upstream: Option<String>,
    pub latency_ms: f64,
}

pub struct DnsServer {
    filter: Arc<FilterEngine>,
    cache: Arc<DnsCache>,
    upstream: ArcSwap<UpstreamResolver>,
    bypass: Arc<BypassManager>,
    arp: Arc<ArpTable>,
    local_dns: Arc<LocalDnsStore>,
    event_tx: broadcast::Sender<QueryEvent>,
    metrics: Arc<MetricsCounters>,
    tuning: Tuning,
    /// Cache keys with a background refresh in flight (prefetch / serve-stale).
    /// Only locked when a refresh is about to start, never on a plain hit.
    refreshing: Arc<Mutex<HashSet<String>>>,
}

/// Default for [`DnsServer::set_prefetch_tuning`]: entries need this many hits...
pub const DEFAULT_PREFETCH_MIN_HITS: u32 = 2;
/// ...and must be within this last percentage of their TTL to be prefetched.
pub const DEFAULT_PREFETCH_WINDOW_PERCENT: u32 = 10;

/// Runtime-adjustable knobs. Atomics so the hot path never takes a lock.
struct Tuning {
    prefetch_enabled: AtomicBool,
    prefetch_min_hits: AtomicU32,
    prefetch_window_percent: AtomicU32,
    race_upstreams: AtomicBool,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            prefetch_enabled: AtomicBool::new(true),
            prefetch_min_hits: AtomicU32::new(DEFAULT_PREFETCH_MIN_HITS),
            prefetch_window_percent: AtomicU32::new(DEFAULT_PREFETCH_WINDOW_PERCENT),
            race_upstreams: AtomicBool::new(false),
        }
    }
}

/// Removes a key from the in-flight refresh set when the refresh task ends
/// (including on panic or cancellation).
struct RefreshGuard {
    set: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.set.lock().remove(&self.key);
    }
}

/// TTL for negative answers (NODATA) whose authority section has no SOA.
pub const DEFAULT_NEGATIVE_TTL_SECS: u32 = 60;
/// EDNS UDP payload size advertised by background refresh queries
/// (DNS Flag Day 2020 recommendation; avoids IP fragmentation).
pub const REFRESH_EDNS_PAYLOAD: u16 = 1232;

/// Whether a client query may be answered from, and its reply stored in, the
/// shared cache. The cache is keyed by name and type only, so anything that
/// shapes the answer differently is excluded: non-IN classes, RD=0 (client
/// does not want recursion) and CD=1 (client wants unvalidated data). Such
/// queries are forwarded as-is and never touch the cache.
fn is_cacheable_query(request: &Message) -> bool {
    request.metadata.op_code == OpCode::Query
        && request.metadata.recursion_desired
        && !request.metadata.checking_disabled
        && matches!(request.queries.as_slice(), [q] if q.query_class() == DNSClass::IN)
}

/// What to do with the cache entry for a forwarded reply.
#[derive(Debug, PartialEq, Eq)]
enum CacheAction {
    /// Store the reply for this many seconds (clamped by the cache).
    Insert(u32),
    /// The name is gone: drop any stale answer.
    Remove,
    /// Leave the cache alone.
    Skip,
}

fn cache_action(resp: &Message) -> CacheAction {
    // A truncated reply is only good for telling *this* client to retry
    // over TCP; serving it to everyone would break larger answers.
    if resp.metadata.truncation || resp.metadata.message_type != MessageType::Response {
        return CacheAction::Skip;
    }
    match resp.metadata.response_code {
        ResponseCode::NoError => match resp.answers.iter().map(|r| r.ttl).min() {
            Some(ttl) => CacheAction::Insert(ttl),
            // NODATA
            None => CacheAction::Insert(negative_ttl(resp).unwrap_or(DEFAULT_NEGATIVE_TTL_SECS)),
        },
        ResponseCode::NXDomain => {
            negative_ttl(resp).map_or(CacheAction::Remove, CacheAction::Insert)
        }
        _ => CacheAction::Skip,
    }
}

/// RFC 2308 negative-caching TTL: min(SOA record TTL, SOA MINIMUM) from the
/// authority section, if a SOA is present.
fn negative_ttl(resp: &Message) -> Option<u32> {
    resp.authorities.iter().find_map(|r| match &r.data {
        RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
        _ => None,
    })
}

/// Query used for background refreshes (prefetch / serve-stale). Built from
/// the cached question only, never from the triggering client's packet, so a
/// client's flags or EDNS options cannot shape what gets cached for everyone:
/// fresh random ID, RD=1, CD=0, class IN, plain EDNS(0) without DO/options.
fn refresh_query(question: &Query) -> Option<Vec<u8>> {
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    msg.metadata.checking_disabled = false;
    let mut q = Query::query(question.name().to_lowercase(), question.query_type());
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);
    let mut edns = Edns::new();
    edns.set_max_payload(REFRESH_EDNS_PAYLOAD);
    msg.set_edns(edns);
    msg.to_vec().ok()
}

/// Send `packet` upstream, record latency, and (if `cacheable`) update the
/// cache entry under `key` per [`cache_action`].
async fn forward_and_cache(
    upstream: &UpstreamResolver,
    cache: &DnsCache,
    metrics: &MetricsCounters,
    key: String,
    packet: &[u8],
    race: bool,
    cacheable: bool,
) -> Result<(Vec<u8>, String)> {
    let upstream_start = Instant::now();
    let (resp_bytes, upstream_name) = if race {
        upstream.resolve_racing(packet).await?
    } else {
        upstream.resolve(packet).await?
    };
    metrics.record_upstream_latency(upstream_start.elapsed());

    if cacheable {
        if let Ok(parsed_resp) = Message::from_vec(&resp_bytes) {
            match cache_action(&parsed_resp) {
                CacheAction::Insert(ttl) => cache.insert(key, resp_bytes.clone(), ttl).await,
                CacheAction::Remove => cache.remove(&key).await,
                CacheAction::Skip => {}
            }
        }
    }
    Ok((resp_bytes, upstream_name))
}

impl DnsServer {
    pub fn new(
        filter: Arc<FilterEngine>,
        upstream: Arc<UpstreamResolver>,
        bypass: Arc<BypassManager>,
        arp: Arc<ArpTable>,
        local_dns: Arc<LocalDnsStore>,
        cache_capacity: u64,
    ) -> (Arc<Self>, broadcast::Receiver<QueryEvent>) {
        let (event_tx, event_rx) = broadcast::channel(4096);
        let server = Arc::new(Self {
            filter,
            cache: Arc::new(DnsCache::new(cache_capacity)),
            upstream: ArcSwap::from(upstream),
            bypass,
            arp,
            local_dns,
            event_tx,
            metrics: Arc::new(MetricsCounters::default()),
            tuning: Tuning::default(),
            refreshing: Arc::new(Mutex::new(HashSet::new())),
        });
        (server, event_rx)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<QueryEvent> {
        self.event_tx.subscribe()
    }

    /// Snapshot of query counters since start. Cheap (a handful of atomic loads).
    pub fn metrics(&self) -> DnsMetrics {
        self.metrics.snapshot()
    }

    /// Enable/disable cache prefetching (default on): a popular entry served
    /// near the end of its TTL is refreshed from upstream in the background so
    /// clients keep getting cache hits instead of a miss after expiry.
    pub fn set_prefetch(&self, enabled: bool) {
        self.tuning
            .prefetch_enabled
            .store(enabled, Ordering::Relaxed);
    }

    /// Prefetch an entry once it has been served at least `min_hits` times
    /// (counting the current hit) and less than `window_percent`% of its TTL
    /// remains. Defaults: [`DEFAULT_PREFETCH_MIN_HITS`], [`DEFAULT_PREFETCH_WINDOW_PERCENT`].
    pub fn set_prefetch_tuning(&self, min_hits: u32, window_percent: u32) {
        self.tuning
            .prefetch_min_hits
            .store(min_hits.max(1), Ordering::Relaxed);
        self.tuning
            .prefetch_window_percent
            .store(window_percent.min(100), Ordering::Relaxed);
    }

    /// Enable/disable serve-stale (RFC 8767, default on): an expired cache
    /// entry is answered immediately with TTL 30 s while a background refresh
    /// runs; if upstream is down, clients keep getting the stale answer until
    /// the stale window ends.
    pub fn set_serve_stale(&self, enabled: bool) {
        self.cache.set_serve_stale(enabled);
    }

    /// How long past expiry entries may be served stale (default 1 day,
    /// [`crate::cache::DEFAULT_STALE_WINDOW`], clamped to at most
    /// [`crate::cache::MAX_STALE_WINDOW`] = 7 days). Applies to entries cached afterwards.
    pub fn set_serve_stale_window(&self, window: std::time::Duration) {
        self.cache.set_stale_window(window);
    }

    /// Race mode (default off): send each cache miss to the first two
    /// upstreams in parallel and use the first valid answer. Lowers tail
    /// latency at the cost of doubling upstream queries. See
    /// [`UpstreamResolver::resolve_racing`].
    pub fn set_race_upstreams(&self, enabled: bool) {
        self.tuning.race_upstreams.store(enabled, Ordering::Relaxed);
    }

    pub fn race_upstreams_enabled(&self) -> bool {
        self.tuning.race_upstreams.load(Ordering::Relaxed)
    }

    /// Start a background upstream refresh for `key` unless one is already in
    /// flight. Returns whether a refresh was started.
    fn spawn_refresh(&self, key: &str, question: &Query) -> bool {
        let Some(packet) = refresh_query(question) else {
            return false;
        };
        if !self.refreshing.lock().insert(key.to_string()) {
            return false;
        }
        let guard = RefreshGuard {
            set: self.refreshing.clone(),
            key: key.to_string(),
        };
        let upstream = self.upstream.load_full();
        let cache = self.cache.clone();
        let metrics = self.metrics.clone();
        let race = self.race_upstreams_enabled();
        tokio::spawn(async move {
            let key = guard.key.clone();
            let refresh = forward_and_cache(&upstream, &cache, &metrics, key, &packet, race, true);
            if let Err(e) = refresh.await {
                debug!("Background refresh of {} failed: {}", guard.key, e);
            }
            drop(guard);
        });
        true
    }

    fn should_prefetch(&self, hit: &CacheHit) -> bool {
        let t = &self.tuning;
        t.prefetch_enabled.load(Ordering::Relaxed)
            && hit.hits >= t.prefetch_min_hits.load(Ordering::Relaxed)
            && hit.remaining.as_millis() * 100
                <= hit.ttl.as_millis() * t.prefetch_window_percent.load(Ordering::Relaxed) as u128
    }

    pub fn cache(&self) -> Arc<DnsCache> {
        self.cache.clone()
    }

    pub fn replace_upstream(&self, new_resolver: Arc<UpstreamResolver>) {
        self.upstream.store(new_resolver);
    }

    pub fn current_upstreams(&self) -> Vec<String> {
        self.upstream.load().configured_upstreams()
    }

    /// Start both UDP and TCP DNS listeners on `bind_addr` (e.g., `0.0.0.0:5335`)
    pub async fn run(self: Arc<Self>, bind_addr: SocketAddr) -> Result<()> {
        let udp_socket = UdpSocket::bind(bind_addr).await?;
        let tcp_listener = TcpListener::bind(bind_addr).await?;
        self.serve(udp_socket, tcp_listener).await
    }

    /// Serve DNS on already-bound sockets. Lets callers (and tests) bind port 0
    /// and learn the chosen port before serving starts.
    pub async fn serve(
        self: Arc<Self>,
        udp_socket: UdpSocket,
        tcp_listener: TcpListener,
    ) -> Result<()> {
        let udp_socket = Arc::new(udp_socket);
        info!(
            "DNS server listening on UDP {} & TCP {} (upstreams: {:?})",
            udp_socket.local_addr()?,
            tcp_listener.local_addr()?,
            self.current_upstreams()
        );

        let udp_server = self.clone();
        let udp_task = tokio::spawn(async move {
            udp_server.run_udp_loop(udp_socket).await;
        });

        let tcp_server = self.clone();
        let tcp_task = tokio::spawn(async move {
            tcp_server.run_tcp_loop(tcp_listener).await;
        });

        tokio::try_join!(udp_task, tcp_task)?;
        Ok(())
    }

    async fn run_udp_loop(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let packet = buf[..len].to_vec();
                    let srv = self.clone();
                    let sock = socket.clone();
                    tokio::spawn(async move {
                        if let Some(response) = srv.handle_packet(&packet, peer).await {
                            if let Err(e) = sock.send_to(&response, peer).await {
                                warn!("Failed to send UDP response to {}: {}", peer, e);
                            }
                        }
                    });
                }
                Err(e) => {
                    error!("UDP recv_from error: {}", e);
                }
            }
        }
    }

    async fn run_tcp_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer)) => {
                    let srv = self.clone();
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let msg_len = u16::from_be_bytes(len_buf) as usize;
                        if msg_len == 0 || msg_len > 65535 {
                            return;
                        }
                        let mut packet = vec![0u8; msg_len];
                        if stream.read_exact(&mut packet).await.is_err() {
                            return;
                        }

                        if let Some(response) = srv.handle_packet(&packet, peer).await {
                            let resp_len = (response.len() as u16).to_be_bytes();
                            let _ = stream.write_all(&resp_len).await;
                            let _ = stream.write_all(&response).await;
                        }
                    });
                }
                Err(e) => {
                    error!("TCP accept error: {}", e);
                }
            }
        }
    }

    async fn handle_packet(&self, packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        let start = Instant::now();
        let request = match Message::from_vec(packet) {
            Ok(msg) => msg,
            Err(e) => {
                warn!("Invalid DNS packet from {}: {}", peer, e);
                return None;
            }
        };

        let query = match request.queries.first() {
            Some(q) => q,
            None => return None,
        };

        bump(&self.metrics.total_queries);
        let domain = query.name().to_ascii().trim_end_matches('.').to_string();
        let qtype = query.query_type();
        let qtype_str = qtype.to_string();
        let client_ip = peer.ip().to_string();
        let client_mac = self.arp.lookup(peer.ip());

        // 0. Check Local DNS overrides FIRST (before blocklist & cache)
        if let Some((ip, ttl)) = self.local_dns.lookup(&domain, qtype) {
            bump(&self.metrics.local);
            let reply = build_local_response(&request, query.name().clone(), ip, ttl);
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            debug!(
                "LOCAL {} ({}) -> {} (ttl={}s) for {} in {:.2}ms",
                domain, qtype_str, ip, ttl, client_ip, latency_ms
            );

            let _ = self.event_tx.send(QueryEvent {
                timestamp: Utc::now(),
                client_ip,
                client_mac,
                domain,
                query_type: qtype_str,
                status: QueryStatus::Local,
                upstream: Some("local-dns".to_string()),
                latency_ms,
            });

            return reply.to_vec().ok();
        }

        let would_block = self.filter.is_blocked(&domain);
        let is_bypassed = self
            .bypass
            .active_bypass_for(&client_ip, client_mac.as_deref())
            .is_some();

        // 1. Block unless the client has an active bypass
        if would_block && !is_bypassed {
            bump(&self.metrics.blocked);
            let reply = build_blocked_response(&request, query.name().clone(), qtype);
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            debug!(
                "BLOCKED {} ({}) for {} in {:.2}ms",
                domain, qtype_str, client_ip, latency_ms
            );

            let _ = self.event_tx.send(QueryEvent {
                timestamp: Utc::now(),
                client_ip,
                client_mac,
                domain,
                query_type: qtype_str,
                status: QueryStatus::Blocked,
                upstream: None,
                latency_ms,
            });

            return reply.to_vec().ok();
        }

        // 2. Check In-Memory TTL Cache
        let cache_key = format!("{}:{}", domain.to_ascii_lowercase(), qtype_str);
        let cacheable = is_cacheable_query(&request);
        let lookup = if cacheable {
            self.cache
                .lookup_with_stale(&cache_key, request.metadata.id)
                .await
        } else {
            CacheLookup::Miss
        };
        let cached = match lookup {
            CacheLookup::Fresh(hit) => {
                if self.should_prefetch(&hit) && self.spawn_refresh(&cache_key, query) {
                    bump(&self.metrics.prefetches);
                    debug!("PREFETCH {} ({})", domain, qtype_str);
                }
                Some((hit.packet, "cache"))
            }
            CacheLookup::Stale(stale) => {
                // RFC 8767: answer now, refresh in the background.
                bump(&self.metrics.stale_served);
                self.spawn_refresh(&cache_key, query);
                Some((stale, "cache-stale"))
            }
            CacheLookup::Miss => None,
        };
        if let Some((cached_bytes, cache_source)) = cached {
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            let status = if would_block && is_bypassed {
                bump(&self.metrics.bypassed);
                QueryStatus::Bypassed
            } else {
                bump(&self.metrics.cached);
                QueryStatus::Cached
            };
            bump(&self.metrics.cache_hits);
            debug!(
                "CACHED/{:?} {} ({}) for {} in {:.2}ms",
                status, domain, qtype_str, client_ip, latency_ms
            );

            let _ = self.event_tx.send(QueryEvent {
                timestamp: Utc::now(),
                client_ip,
                client_mac,
                domain,
                query_type: qtype_str,
                status,
                upstream: Some(cache_source.to_string()),
                latency_ms,
            });

            return Some(cached_bytes);
        }

        bump(&self.metrics.cache_misses);

        // 3. Forward to Upstream (DoH / DoQ / UDP)
        let upstream = self.upstream.load_full();
        let race = self.race_upstreams_enabled();
        match forward_and_cache(
            &upstream,
            &self.cache,
            &self.metrics,
            cache_key,
            packet,
            race,
            cacheable,
        )
        .await
        {
            Ok((resp_bytes, upstream_name)) => {
                let latency_ms = start.elapsed().as_secs_f64() * 1000.0;

                let status = if would_block && is_bypassed {
                    bump(&self.metrics.bypassed);
                    QueryStatus::Bypassed
                } else {
                    bump(&self.metrics.forwarded);
                    QueryStatus::Forwarded
                };

                debug!(
                    "{:?} {} ({}) via {} in {:.2}ms",
                    status, domain, qtype_str, upstream_name, latency_ms
                );

                let _ = self.event_tx.send(QueryEvent {
                    timestamp: Utc::now(),
                    client_ip,
                    client_mac,
                    domain,
                    query_type: qtype_str,
                    status,
                    upstream: Some(upstream_name),
                    latency_ms,
                });

                Some(resp_bytes)
            }
            Err(e) => {
                bump(&self.metrics.errors);
                let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
                warn!("Upstream resolution failed for {}: {}", domain, e);

                let _ = self.event_tx.send(QueryEvent {
                    timestamp: Utc::now(),
                    client_ip,
                    client_mac,
                    domain,
                    query_type: qtype_str,
                    status: QueryStatus::Error,
                    upstream: None,
                    latency_ms,
                });

                let mut servfail = Message::new(
                    request.metadata.id,
                    MessageType::Response,
                    request.metadata.op_code,
                );

                servfail.metadata.recursion_desired = request.metadata.recursion_desired;

                servfail.metadata.recursion_available = true;

                servfail.metadata.response_code = ResponseCode::ServFail;
                for q in &request.queries {
                    servfail.add_query(q.clone());
                }
                servfail.to_vec().ok()
            }
        }
    }
}

fn build_blocked_response(
    request: &Message,
    qname: hickory_proto::rr::Name,
    qtype: RecordType,
) -> Message {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;

    for q in &request.queries {
        response.add_query(q.clone());
    }

    match qtype {
        RecordType::A => {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_answer(Record::from_rdata(
                qname,
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::UNSPECIFIED)),
            ));
        }
        RecordType::AAAA => {
            response.metadata.response_code = ResponseCode::NoError;
            response.add_answer(Record::from_rdata(
                qname,
                60,
                RData::AAAA(hickory_proto::rr::rdata::AAAA(Ipv6Addr::UNSPECIFIED)),
            ));
        }
        _ => {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
    }

    response
}

fn build_local_response(
    request: &Message,
    qname: hickory_proto::rr::Name,
    ip: IpAddr,
    ttl: u32,
) -> Message {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;

    for q in &request.queries {
        response.add_query(q.clone());
    }

    match ip {
        IpAddr::V4(v4) => {
            response.add_answer(Record::from_rdata(
                qname,
                ttl,
                RData::A(hickory_proto::rr::rdata::A(v4)),
            ));
        }
        IpAddr::V6(v6) => {
            response.add_answer(Record::from_rdata(
                qname,
                ttl,
                RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)),
            ));
        }
    }

    response
}

#[cfg(test)]
#[path = "server_udp_tests.rs"]
mod udp_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_dns::LocalDnsRecord;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::Name;

    fn build_query_packet(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn test_local_dns_takes_priority_over_blocklist() {
        let filter = FilterEngine::new();
        filter.add_blocked("nas.local");

        let upstream = Arc::new(UpstreamResolver::new(&["127.0.0.1:9".to_string()]).unwrap());
        let bypass = BypassManager::new();
        let arp = ArpTable::new();
        let local_dns = LocalDnsStore::new();
        local_dns.replace_all(&[LocalDnsRecord {
            id: 1,
            domain: "nas.local".to_string(),
            record_type: "A".to_string(),
            value: "192.168.10.20".to_string(),
            ttl: 420,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }]);

        let (server, mut rx) = DnsServer::new(filter, upstream, bypass, arp, local_dns, 100);
        let pkt = build_query_packet("nas.local.", RecordType::A, 0x1234);
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let resp_bytes = server.handle_packet(&pkt, peer).await.unwrap();
        let resp = Message::from_vec(&resp_bytes).unwrap();
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].ttl, 420);
        assert_eq!(resp.answers[0].data.to_string(), "192.168.10.20");

        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.status, QueryStatus::Local);
        assert_eq!(ev.upstream.as_deref(), Some("local-dns"));
    }

    #[tokio::test]
    async fn test_hot_swap_upstreams() {
        let filter = FilterEngine::new();
        let upstream = Arc::new(UpstreamResolver::new(&["udp://1.1.1.1:53".to_string()]).unwrap());
        let bypass = BypassManager::new();
        let arp = ArpTable::new();
        let local_dns = LocalDnsStore::new();

        let (server, _rx) = DnsServer::new(filter, upstream, bypass, arp, local_dns, 100);
        assert_eq!(
            server.current_upstreams(),
            vec!["udp://1.1.1.1:53".to_string()]
        );

        let next =
            Arc::new(UpstreamResolver::new(&["https://doh.dns.sb/dns-query".to_string()]).unwrap());
        server.replace_upstream(next);
        assert_eq!(
            server.current_upstreams(),
            vec!["https://doh.dns.sb/dns-query".to_string()]
        );
    }
}
