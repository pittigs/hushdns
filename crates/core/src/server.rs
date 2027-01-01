use crate::arp::ArpTable;
use crate::bypass::BypassManager;
use crate::cache::{CacheHit, CacheLookup, DnsCache};
use crate::filter::FilterEngine;
use crate::local_dns::{is_private_reverse, LocalDnsStore};
use crate::metrics::{bump, DnsMetrics, MetricsCounters};
use crate::upstream::UpstreamResolver;
use crate::wire;
use anyhow::Result;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, Semaphore};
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

/// UDP queries worked on at the same time; further ones are dropped, and
/// clients repeat them. Keeps a flood from using up the memory.
const MAX_UDP_IN_FLIGHT: usize = 4096;
const MAX_TCP_CONNECTIONS: usize = 512;
const MAX_TCP_CONNECTIONS_PER_IP: usize = 32;
/// How long a TCP client may take for its next query, or to read a reply.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a client query may be answered from, and its reply stored in, the
/// shared cache. The cache is keyed by name, type and the DNSSEC flag (DO), so
/// anything else that shapes the answer is excluded: non-IN classes, RD=0 (client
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

fn cache_key(question: &Query, dnssec_ok: bool) -> String {
    format!(
        "{}:{}:{}",
        question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        u16::from(question.query_type()),
        if dnssec_ok { "do" } else { "-" }
    )
}

/// The query sent upstream. Built from the question, never a copy of the
/// client's packet: EDNS only concerns one hop, client options (such as a
/// client subnet) stay private, and the reply suits everyone it is cached for.
fn upstream_query(question: &Query, dnssec_ok: bool) -> Message {
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    // Ask for the AD flag; `wire::fit_reply` clears it for other clients.
    msg.metadata.authentic_data = true;
    let mut q = Query::query(question.name().to_lowercase(), question.query_type());
    q.set_query_class(question.query_class());
    msg.add_query(q);
    let mut edns = Edns::new();
    edns.set_max_payload(wire::EDNS_PAYLOAD);
    edns.set_dnssec_ok(dnssec_ok);
    msg.set_edns(edns);
    msg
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
    let resp_bytes = wire::strip_opt(resp_bytes);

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
    fn spawn_refresh(&self, key: &str, question: &Query, dnssec_ok: bool) -> bool {
        let Ok(packet) = upstream_query(question, dnssec_ok).to_vec() else {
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
        let slots = Arc::new(Semaphore::new(MAX_UDP_IN_FLIGHT));
        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        debug!("Too many queries in progress, dropping one from {peer}");
                        continue;
                    };
                    let packet = buf[..len].to_vec();
                    let srv = self.clone();
                    let sock = socket.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        if let Some(response) = srv.handle_packet(&packet, peer, true).await {
                            if let Err(e) = sock.send_to(&response, peer).await {
                                warn!("Failed to send UDP response to {}: {}", peer, e);
                            }
                        }
                    });
                }
                Err(e) => {
                    error!("UDP recv_from error: {}", e);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }

    async fn run_tcp_loop(self: Arc<Self>, listener: TcpListener) {
        let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
        let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        debug!("Too many TCP connections, closing one from {peer}");
                        continue;
                    };
                    let Some(ip_slot) = IpSlot::acquire(&per_ip, peer.ip()) else {
                        debug!("Too many TCP connections from {peer}");
                        continue;
                    };
                    let srv = self.clone();
                    tokio::spawn(async move {
                        let _slots = (slot, ip_slot);
                        srv.serve_tcp_client(stream, peer).await;
                    });
                }
                Err(e) => {
                    error!("TCP accept error: {}", e);
                    // Out of file descriptors, for example: do not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Answer queries on one connection until the client closes it, stays
    /// silent for [`TCP_IDLE_TIMEOUT`] or sends garbage (RFC 7766).
    async fn serve_tcp_client(&self, mut stream: TcpStream, peer: SocketAddr) {
        let _ = stream.set_nodelay(true);
        loop {
            let read = async {
                let len = stream.read_u16().await?;
                let mut packet = vec![0u8; usize::from(len)];
                stream.read_exact(&mut packet).await?;
                Ok::<_, std::io::Error>(packet)
            };
            let Ok(Ok(packet)) = tokio::time::timeout(TCP_IDLE_TIMEOUT, read).await else {
                return;
            };
            let Some(response) = self.handle_packet(&packet, peer, false).await else {
                return;
            };
            let Ok(len) = u16::try_from(response.len()) else {
                return;
            };
            let mut framed = len.to_be_bytes().to_vec();
            framed.extend_from_slice(&response);
            let write = stream.write_all(&framed);
            if !matches!(
                tokio::time::timeout(TCP_IDLE_TIMEOUT, write).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
    }

    /// Answer one packet, or `None` if it deserves no reply. `udp` limits the
    /// reply to the size the client accepts.
    async fn handle_packet(&self, packet: &[u8], peer: SocketAddr, udp: bool) -> Option<Vec<u8>> {
        let start = Instant::now();
        let request = match Message::from_vec(packet) {
            Ok(msg) => msg,
            Err(e) => {
                debug!("Invalid DNS packet from {}: {}", peer, e);
                return None;
            }
        };
        if request.metadata.message_type == MessageType::Response {
            // Never answer an answer: two servers could keep each other busy.
            return None;
        }
        if request.metadata.op_code != OpCode::Query {
            let reply = reply_to(&request, ResponseCode::NotImp).to_vec().ok()?;
            return Some(wire::fit_reply(reply, &request, packet, udp));
        }
        let [query] = request.queries.as_slice() else {
            return reply_to(&request, ResponseCode::FormErr).to_vec().ok();
        };

        bump(&self.metrics.total_queries);
        // IPv4 clients of a dual-stack socket show up as `::ffff:a.b.c.d`.
        let client_ip = peer.ip().to_canonical();
        let client_mac = self.arp.lookup(client_ip);
        let client_ip = client_ip.to_string();
        // Lowercase, so statistics count every spelling as one domain.
        let mut domain = query.name().to_ascii().to_ascii_lowercase();
        domain.truncate(domain.trim_end_matches('.').len());
        let is_bypassed = self
            .bypass
            .active_bypass_for(&client_ip, client_mac.as_deref())
            .is_some();

        let answer = self.answer(&request, query, &domain, is_bypassed).await;
        bump(match answer.status {
            QueryStatus::Blocked => &self.metrics.blocked,
            QueryStatus::Bypassed => &self.metrics.bypassed,
            QueryStatus::Cached => &self.metrics.cached,
            QueryStatus::Forwarded => &self.metrics.forwarded,
            QueryStatus::Local => &self.metrics.local,
            QueryStatus::Error => &self.metrics.errors,
        });
        let event = QueryEvent {
            timestamp: Utc::now(),
            client_ip,
            client_mac,
            domain,
            query_type: query.query_type().to_string(),
            status: answer.status,
            upstream: answer.source,
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        };
        debug!(
            "{:?} {} ({}) for {} via {:?} in {:.2}ms",
            event.status,
            event.domain,
            event.query_type,
            event.client_ip,
            event.upstream,
            event.latency_ms
        );
        let _ = self.event_tx.send(event);

        Some(wire::fit_reply(answer.packet?, &request, packet, udp))
    }

    async fn answer(
        &self,
        request: &Message,
        query: &Query,
        domain: &str,
        is_bypassed: bool,
    ) -> Answer {
        // 0. Local DNS overrides FIRST (before blocklist & cache)
        if let Some(reply) = self.local_reply(request, query, domain) {
            return Answer::new(reply, QueryStatus::Local, Some("local-dns".to_string()));
        }

        // 1. Block unless the client has an active bypass
        let would_block = self.filter.is_blocked(domain);
        if would_block && !is_bypassed {
            return Answer::blocked(request, query);
        }
        // An allowed or bypassed name may also lead to a blocked one.
        let check_cnames = !is_bypassed && !self.filter.is_allowed(domain);
        let status = |normal| {
            if would_block {
                QueryStatus::Bypassed
            } else {
                normal
            }
        };

        // 2. In-memory TTL cache
        let dnssec_ok = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        let key = cache_key(query, dnssec_ok);
        let cacheable = is_cacheable_query(request);
        let lookup = if cacheable {
            self.cache
                .lookup_with_stale(&key, request.metadata.id)
                .await
        } else {
            CacheLookup::Miss
        };
        let cached = match lookup {
            CacheLookup::Fresh(hit) => {
                if self.should_prefetch(&hit) && self.spawn_refresh(&key, query, dnssec_ok) {
                    bump(&self.metrics.prefetches);
                    debug!("PREFETCH {} ({})", domain, query.query_type());
                }
                Some((hit.packet, "cache"))
            }
            CacheLookup::Stale(stale) => {
                // RFC 8767: answer now, refresh in the background.
                bump(&self.metrics.stale_served);
                self.spawn_refresh(&key, query, dnssec_ok);
                Some((stale, "cache-stale"))
            }
            CacheLookup::Miss => None,
        };
        if let Some((packet, source)) = cached {
            bump(&self.metrics.cache_hits);
            if check_cnames && self.leads_to_blocked(domain, &packet) {
                return Answer::blocked(request, query);
            }
            return Answer {
                packet: Some(packet),
                status: status(QueryStatus::Cached),
                source: Some(source.to_string()),
            };
        }
        bump(&self.metrics.cache_misses);

        // 3. Forward to upstream (DoH / DoQ / UDP)
        let mut outgoing = upstream_query(query, dnssec_ok);
        outgoing.metadata.recursion_desired = request.metadata.recursion_desired;
        outgoing.metadata.checking_disabled = request.metadata.checking_disabled;
        let upstream = self.upstream.load_full();
        let race = self.race_upstreams_enabled();
        let result = match outgoing.to_vec() {
            Ok(packet) => {
                forward_and_cache(
                    &upstream,
                    &self.cache,
                    &self.metrics,
                    key,
                    &packet,
                    race,
                    cacheable,
                )
                .await
            }
            Err(e) => Err(e.into()),
        };
        match result {
            Ok((packet, _)) if check_cnames && self.leads_to_blocked(domain, &packet) => {
                Answer::blocked(request, query)
            }
            Ok((packet, upstream_name)) => Answer {
                packet: Some(packet),
                status: status(QueryStatus::Forwarded),
                source: Some(upstream_name),
            },
            Err(e) => {
                warn!("Upstream resolution failed for {}: {}", domain, e);
                let reply = reply_to(request, ResponseCode::ServFail);
                Answer::new(reply, QueryStatus::Error, None)
            }
        }
    }

    /// Answer for names that must not leave the network: configured local
    /// names (empty for types without a record) and private reverse zones.
    fn local_reply(&self, request: &Message, query: &Query, domain: &str) -> Option<Message> {
        if let Some((ip, ttl)) = self.local_dns.lookup(domain, query.query_type()) {
            let mut reply = reply_to(request, ResponseCode::NoError);
            reply.add_answer(Record::from_rdata(query.name().clone(), ttl, ip_rdata(ip)));
            return Some(reply);
        }
        if self.local_dns.contains(domain) {
            return Some(reply_to(request, ResponseCode::NoError));
        }
        // A router used as the only upstream knows the names of its devices.
        if is_private_reverse(domain) && !self.upstream.load().is_lan_only() {
            return Some(reply_to(request, ResponseCode::NXDomain));
        }
        None
    }

    /// Whether the reply redirects to a blocked name ("CNAME cloaking").
    fn leads_to_blocked(&self, domain: &str, packet: &[u8]) -> bool {
        let Ok(reply) = Message::from_vec(packet) else {
            return false;
        };
        reply.answers.iter().any(|record| match &record.data {
            RData::CNAME(target) => {
                let target = target.0.to_ascii();
                let blocked = self.filter.is_blocked(&target);
                if blocked {
                    debug!("{domain} is an alias of blocked {target}");
                }
                blocked
            }
            _ => false,
        })
    }
}

/// Reply to one query, before it is fitted to the client.
struct Answer {
    packet: Option<Vec<u8>>,
    status: QueryStatus,
    /// Upstream or other source, for the query log.
    source: Option<String>,
}

impl Answer {
    fn new(reply: Message, status: QueryStatus, source: Option<String>) -> Self {
        Self {
            packet: reply.to_vec().ok(),
            status,
            source,
        }
    }

    fn blocked(request: &Message, query: &Query) -> Self {
        let ip: IpAddr = match query.query_type() {
            RecordType::A => Ipv4Addr::UNSPECIFIED.into(),
            RecordType::AAAA => Ipv6Addr::UNSPECIFIED.into(),
            _ => {
                let reply = reply_to(request, ResponseCode::NXDomain);
                return Self::new(reply, QueryStatus::Blocked, None);
            }
        };
        let mut reply = reply_to(request, ResponseCode::NoError);
        reply.add_answer(Record::from_rdata(query.name().clone(), 60, ip_rdata(ip)));
        Self::new(reply, QueryStatus::Blocked, None)
    }
}

/// Counts one TCP connection of a client until it is dropped.
struct IpSlot {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl IpSlot {
    fn acquire(counts: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let mut open = counts.lock();
        let count = open.entry(ip).or_insert(0);
        if *count >= MAX_TCP_CONNECTIONS_PER_IP {
            return None;
        }
        *count += 1;
        Some(Self {
            counts: counts.clone(),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut open = self.counts.lock();
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

fn reply_to(request: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.response_code = code;
    for q in &request.queries {
        reply.add_query(q.clone());
    }
    reply
}

fn ip_rdata(ip: IpAddr) -> RData {
    match ip {
        IpAddr::V4(v4) => RData::A(hickory_proto::rr::rdata::A(v4)),
        IpAddr::V6(v6) => RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)),
    }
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

        let resp_bytes = server.handle_packet(&pkt, peer, true).await.unwrap();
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
