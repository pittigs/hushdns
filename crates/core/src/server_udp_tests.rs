//! End-to-end tests: a real `DnsServer` on an ephemeral 127.0.0.1 UDP port,
//! talking to a fake UDP upstream, queried with real DNS packets.

use super::*;
use crate::bypass::ClientBypass;
use crate::local_dns::LocalDnsRecord;
use crate::test_support::{
    first_a, query_packet, udp_exchange, wait_until, Behavior, FakeUpstream,
};
use std::time::Duration;

pub(crate) fn resolver(upstreams: &[&FakeUpstream]) -> Arc<UpstreamResolver> {
    let urls: Vec<String> = upstreams.iter().map(|u| u.url()).collect();
    Arc::new(
        UpstreamResolver::new(&urls)
            .unwrap()
            .with_udp_timeout(std::time::Duration::from_millis(300)),
    )
}

pub(crate) struct TestServer {
    pub(crate) server: Arc<DnsServer>,
    pub(crate) addr: SocketAddr,
    pub(crate) filter: Arc<FilterEngine>,
    pub(crate) bypass: Arc<BypassManager>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestServer {
    pub(crate) async fn start(upstreams: &[&FakeUpstream]) -> Self {
        Self::start_with(resolver(upstreams), |_| {}).await
    }

    pub(crate) async fn start_with(
        resolver: Arc<UpstreamResolver>,
        configure: impl FnOnce(&DnsServer),
    ) -> Self {
        let filter = FilterEngine::new();
        let bypass = BypassManager::new();
        let local_dns = LocalDnsStore::new();
        local_dns.replace_all(&[LocalDnsRecord {
            id: 1,
            domain: "nas.home".to_string(),
            record_type: "A".to_string(),
            value: "192.168.1.50".to_string(),
            ttl: 300,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }]);
        let (server, _rx) = DnsServer::new(
            filter.clone(),
            resolver,
            bypass.clone(),
            ArpTable::new(),
            local_dns,
            1000,
        );
        configure(&server);

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let task = tokio::spawn(server.clone().serve(udp, tcp));

        Self {
            server,
            addr,
            filter,
            bypass,
            task,
        }
    }

    pub(crate) async fn query(&self, domain: &str, id: u16) -> Message {
        udp_exchange(self.addr, &query_packet(domain, RecordType::A, id)).await
    }
}

#[tokio::test]
async fn udp_local_dns_answer() {
    let up = FakeUpstream::start(Behavior::answer([1, 2, 3, 4], 60)).await;
    let ts = TestServer::start(&[&up]).await;

    let resp = ts.query("nas.home.", 0x0101).await;
    assert_eq!(resp.metadata.id, 0x0101);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&resp).as_deref(), Some("192.168.1.50"));
    assert_eq!(up.queries(), 0, "local answers never reach upstream");
}

#[tokio::test]
async fn udp_blocked_answer_is_null_ip_without_upstream() {
    let up = FakeUpstream::start(Behavior::answer([1, 2, 3, 4], 60)).await;
    let ts = TestServer::start(&[&up]).await;
    ts.filter.add_blocked("ads.example.com");

    let resp = ts.query("tracker.ads.example.com.", 0x0202).await;
    assert_eq!(resp.metadata.id, 0x0202);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&resp).as_deref(), Some("0.0.0.0"));
    assert_eq!(up.queries(), 0);

    // Non-A/AAAA queries for blocked names get NXDOMAIN.
    let txt = udp_exchange(
        ts.addr,
        &query_packet("ads.example.com.", RecordType::TXT, 7),
    )
    .await;
    assert_eq!(txt.metadata.response_code, ResponseCode::NXDomain);
}

#[tokio::test]
async fn udp_punycode_names_match_rules_in_both_spellings() {
    let up = FakeUpstream::start(Behavior::answer([1, 2, 3, 4], 60)).await;
    let ts = TestServer::start(&[&up]).await;
    ts.filter.add_blocked("xn--bcher-kva.example");
    ts.filter.add_blocked("münchen.example");

    for name in ["xn--bcher-kva.example.", "www.XN--MNCHEN-3YA.example."] {
        let resp = ts.query(name, 0x0303).await;
        assert_eq!(first_a(&resp).as_deref(), Some("0.0.0.0"), "{name}");
    }
    ts.filter.add_allowed("bücher.example");
    let resp = ts.query("xn--bcher-kva.example.", 0x0304).await;
    assert_eq!(first_a(&resp).as_deref(), Some("1.2.3.4"));
}

#[tokio::test]
async fn udp_upstream_answer_then_cache_hit() {
    let up = FakeUpstream::start(Behavior::answer([93, 184, 216, 34], 300)).await;
    let ts = TestServer::start(&[&up]).await;

    let first = ts.query("example.org.", 0x1111).await;
    assert_eq!(first.metadata.id, 0x1111);
    assert_eq!(first_a(&first).as_deref(), Some("93.184.216.34"));
    assert_eq!(up.queries(), 1);
    assert_eq!(ts.server.cache().entry_count().await, 1);

    let second = ts.query("EXAMPLE.org.", 0x2222).await;
    assert_eq!(
        second.metadata.id, 0x2222,
        "cached reply carries the new ID"
    );
    assert_eq!(first_a(&second).as_deref(), Some("93.184.216.34"));
    assert_eq!(up.queries(), 1, "second query must be served from cache");
}

#[tokio::test]
async fn udp_bypassed_client_resolves_blocked_domain() {
    let up = FakeUpstream::start(Behavior::answer([5, 6, 7, 8], 60)).await;
    let ts = TestServer::start(&[&up]).await;
    ts.filter.add_blocked("blocked.example");

    let blocked = ts.query("blocked.example.", 1).await;
    assert_eq!(first_a(&blocked).as_deref(), Some("0.0.0.0"));

    ts.bypass.replace_all(vec![ClientBypass {
        id: 1,
        client_ip: Some("127.0.0.1".into()),
        client_mac: None,
        device_name: None,
        reason: None,
        created_by: "test".into(),
        created_at: Utc::now(),
        expires_at: None,
    }]);
    let resp = ts.query("blocked.example.", 2).await;
    assert_eq!(first_a(&resp).as_deref(), Some("5.6.7.8"));
    assert_eq!(up.queries(), 1);
}

#[tokio::test]
async fn udp_upstream_failure_returns_servfail() {
    let up = FakeUpstream::start(Behavior::Silent).await;
    let ts = TestServer::start(&[&up]).await;

    let resp = ts.query("down.example.", 9).await;
    assert_eq!(resp.metadata.id, 9);
    assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn metrics_count_every_outcome() {
    let up = FakeUpstream::start(Behavior::answer_after(
        [1, 2, 3, 4],
        300,
        std::time::Duration::from_millis(20),
    ))
    .await;
    let dead = FakeUpstream::start(Behavior::Silent).await;
    let ts = TestServer::start(&[&up]).await;
    ts.filter.add_blocked("blocked.example");
    ts.filter.add_blocked("bypass.example");

    assert_eq!(ts.server.metrics(), crate::metrics::DnsMetrics::default());

    ts.query("nas.home.", 1).await; // local
    ts.query("blocked.example.", 2).await; // blocked
    ts.query("fresh.example.", 3).await; // forwarded (miss)
    ts.query("fresh.example.", 4).await; // cached (hit)
    ts.query("fresh.example.", 5).await; // cached (hit)

    ts.bypass.replace_all(vec![ClientBypass {
        id: 1,
        client_ip: Some("127.0.0.1".into()),
        client_mac: None,
        device_name: None,
        reason: None,
        created_by: "test".into(),
        created_at: Utc::now(),
        expires_at: None,
    }]);
    ts.query("bypass.example.", 6).await; // bypassed via upstream (miss)
    ts.query("bypass.example.", 7).await; // bypassed via cache (hit)

    // Swap to a dead upstream for an error.
    ts.server.replace_upstream(Arc::new(
        UpstreamResolver::new(&[dead.url()])
            .unwrap()
            .with_udp_timeout(std::time::Duration::from_millis(100)),
    ));
    ts.query("down.example.", 8).await; // error (miss)

    let m = ts.server.metrics();
    assert_eq!(m.total_queries, 8);
    assert_eq!(m.local, 1);
    assert_eq!(m.blocked, 1);
    assert_eq!(m.forwarded, 1);
    assert_eq!(m.cached, 2);
    assert_eq!(m.bypassed, 2);
    assert_eq!(m.errors, 1);
    assert_eq!(m.cache_hits, 3);
    assert_eq!(m.cache_misses, 3);
    assert_eq!(
        m.total_queries,
        m.blocked + m.local + m.cached + m.forwarded + m.bypassed + m.errors
    );
    assert!(
        m.upstream_latency_ms_avg >= 15.0,
        "two upstream answers delayed 20ms each, got {}",
        m.upstream_latency_ms_avg
    );
    assert_eq!((m.stale_served, m.prefetches), (0, 0));
}

/// Server with 1s minimum cache TTL; prefetch after 2 hits in the last 50%
/// of the TTL (wide window keeps timing-based tests robust).
async fn prefetch_server(up: &FakeUpstream) -> TestServer {
    TestServer::start_with(resolver(&[up]), |s| {
        s.cache().set_min_ttl(1);
        s.set_prefetch_tuning(2, 50);
    })
    .await
}

#[tokio::test]
async fn prefetch_refreshes_popular_entry_before_expiry() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 2)).await;
    let ts = prefetch_server(&up).await;

    ts.query("pop.example.", 1).await; // miss -> upstream #1
    ts.query("pop.example.", 2).await; // hit 1, early in TTL: no prefetch
    assert_eq!(up.queries(), 1);
    assert_eq!(ts.server.metrics().prefetches, 0);

    tokio::time::sleep(Duration::from_millis(1200)).await; // < 50% of 2s left
    let resp = ts.query("pop.example.", 3).await; // hit 2 in window: prefetch
    assert_eq!(
        first_a(&resp).as_deref(),
        Some("1.1.1.1"),
        "served from cache"
    );
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);
    assert_eq!(ts.server.metrics().prefetches, 1);

    // Original entry would have expired at 2s; the refreshed one is still fresh.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    ts.query("pop.example.", 4).await;
    assert_eq!(up.queries(), 2, "served from the prefetched entry");
    let m = ts.server.metrics();
    assert_eq!((m.cache_misses, m.cache_hits, m.prefetches), (1, 3, 1));
}

#[tokio::test]
async fn prefetch_needs_enough_hits() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 2)).await;
    let ts = prefetch_server(&up).await;
    ts.server.set_prefetch_tuning(3, 50);

    ts.query("rare.example.", 1).await; // miss
    tokio::time::sleep(Duration::from_millis(1200)).await;
    ts.query("rare.example.", 2).await; // hit 1
    ts.query("rare.example.", 3).await; // hit 2 < 3
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(up.queries(), 1);
    assert_eq!(ts.server.metrics().prefetches, 0);
}

#[tokio::test]
async fn prefetch_can_be_disabled() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 2)).await;
    let ts = prefetch_server(&up).await;
    ts.server.set_prefetch(false);

    ts.query("off.example.", 1).await;
    ts.query("off.example.", 2).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    ts.query("off.example.", 3).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(up.queries(), 1);
    assert_eq!(ts.server.metrics().prefetches, 0);
}

#[tokio::test]
async fn at_most_one_prefetch_in_flight_per_key() {
    // Slow upstream so the first refresh is still running while more hits arrive.
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 2)).await;
    let ts = prefetch_server(&up).await;

    ts.query("busy.example.", 1).await; // miss
    up.set_behavior(Behavior::answer_after(
        [1, 1, 1, 1],
        2,
        Duration::from_millis(400),
    ));
    ts.query("busy.example.", 2).await; // hit 1
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let handles: Vec<_> = (10..20u16)
        .map(|id| {
            let pkt = query_packet("busy.example.", RecordType::A, id);
            let addr = ts.addr;
            tokio::spawn(async move { udp_exchange(addr, &pkt).await })
        })
        .collect();
    for h in handles {
        assert_eq!(first_a(&h.await.unwrap()).as_deref(), Some("1.1.1.1"));
    }
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(up.queries(), 2, "only one refresh for ten in-window hits");
    assert_eq!(ts.server.metrics().prefetches, 1);
}

/// Server with 1s minimum cache TTL and prefetch off, for serve-stale tests.
async fn stale_server(up: &FakeUpstream) -> TestServer {
    TestServer::start_with(resolver(&[up]), |s| {
        s.cache().set_min_ttl(1);
        s.set_prefetch(false);
    })
    .await
}

#[tokio::test]
async fn serve_stale_answers_immediately_and_survives_upstream_outage() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 1)).await;
    let ts = stale_server(&up).await;

    ts.query("stale.example.", 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await; // expired
    up.set_behavior(Behavior::Silent); // upstream outage

    let t0 = std::time::Instant::now();
    let resp = ts.query("stale.example.", 2).await;
    assert!(
        t0.elapsed() < Duration::from_millis(250),
        "stale answer must not wait for the (300ms) upstream timeout"
    );
    assert_eq!(resp.metadata.id, 2);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&resp).as_deref(), Some("1.1.1.1"));
    assert_eq!(resp.answers[0].ttl, 30, "RFC 8767 stale TTL");

    // The background refresh hits the dead upstream and fails...
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // ...so the stale answer keeps being served.
    let again = ts.query("stale.example.", 3).await;
    assert_eq!(first_a(&again).as_deref(), Some("1.1.1.1"));

    let m = ts.server.metrics();
    assert_eq!(m.stale_served, 2);
    assert_eq!(m.cached, 2);
    assert_eq!(m.errors, 0);
}

#[tokio::test]
async fn serve_stale_refreshes_entry_in_background() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 1)).await;
    let ts = stale_server(&up).await;

    ts.query("moved.example.", 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    up.set_behavior(Behavior::answer([2, 2, 2, 2], 60));

    let stale = ts.query("moved.example.", 2).await;
    assert_eq!(first_a(&stale).as_deref(), Some("1.1.1.1"));
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let fresh = ts.query("moved.example.", 3).await;
    assert_eq!(first_a(&fresh).as_deref(), Some("2.2.2.2"));
    assert_eq!(fresh.answers[0].ttl, 60);
    assert_eq!(up.queries(), 2);
    assert_eq!(ts.server.metrics().stale_served, 1);
}

#[tokio::test]
async fn serve_stale_disabled_goes_to_upstream() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 1)).await;
    let ts = stale_server(&up).await;
    ts.server.set_serve_stale(false);

    ts.query("nostale.example.", 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    up.set_behavior(Behavior::Silent);

    let resp = ts.query("nostale.example.", 2).await;
    assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(ts.server.metrics().stale_served, 0);
}

#[tokio::test]
async fn nxdomain_on_refresh_drops_stale_entry() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 1)).await;
    let ts = stale_server(&up).await;

    ts.query("gone.example.", 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    up.set_behavior(Behavior::Rcode(ResponseCode::NXDomain));

    ts.query("gone.example.", 2).await; // stale + refresh -> NXDOMAIN
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let resp = ts.query("gone.example.", 3).await;
    assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(up.queries(), 3);
}

#[tokio::test]
async fn race_mode_uses_fastest_upstream_and_is_off_by_default() {
    let slow = FakeUpstream::start(Behavior::answer_after(
        [1, 1, 1, 1],
        60,
        Duration::from_millis(250),
    ))
    .await;
    let fast = FakeUpstream::start(Behavior::answer([2, 2, 2, 2], 60)).await;
    let ts = TestServer::start(&[&slow, &fast]).await;
    assert!(!ts.server.race_upstreams_enabled());

    // Default: sequential, the slow first upstream answers.
    let resp = ts.query("seq.example.", 1).await;
    assert_eq!(first_a(&resp).as_deref(), Some("1.1.1.1"));
    assert_eq!(fast.queries(), 0);

    ts.server.set_race_upstreams(true);
    let t0 = std::time::Instant::now();
    let resp = ts.query("race.example.", 2).await;
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(first_a(&resp).as_deref(), Some("2.2.2.2"));
    assert_eq!((slow.queries(), fast.queries()), (2, 1));

    // The winning answer is cached like any other.
    let cached = ts.query("race.example.", 3).await;
    assert_eq!(first_a(&cached).as_deref(), Some("2.2.2.2"));
    assert_eq!((slow.queries(), fast.queries()), (2, 1));
}

// --- What may enter the shared cache ---------------------------------------

fn soa_record(ttl: u32, minimum: u32) -> Record {
    use hickory_proto::rr::rdata::SOA;
    use hickory_proto::rr::Name;
    let zone = Name::from_ascii("example.").unwrap();
    Record::from_rdata(
        zone.clone(),
        ttl,
        RData::SOA(SOA::new(
            zone.clone(),
            Name::from_ascii("hostmaster.example.").unwrap(),
            1,
            3600,
            600,
            86400,
            minimum,
        )),
    )
}

fn truncated(req: &Message) -> Vec<u8> {
    let mut m = Message::from_vec(&crate::test_support::response(
        req,
        ResponseCode::NoError,
        Some([1, 1, 1, 1].into()),
        300,
    ))
    .unwrap();
    m.metadata.truncation = true;
    m.to_vec().unwrap()
}

fn nodata_with_soa(req: &Message) -> Vec<u8> {
    let mut m = Message::from_vec(&crate::test_support::response(
        req,
        ResponseCode::NoError,
        None,
        0,
    ))
    .unwrap();
    m.add_authority(soa_record(300, 120));
    m.to_vec().unwrap()
}

fn nxdomain_with_soa(req: &Message) -> Vec<u8> {
    let mut m = Message::from_vec(&crate::test_support::response(
        req,
        ResponseCode::NXDomain,
        None,
        0,
    ))
    .unwrap();
    m.add_authority(soa_record(90, 900));
    m.to_vec().unwrap()
}

fn packet_with(domain: &str, id: u16, edit: impl FnOnce(&mut Message)) -> Vec<u8> {
    let mut m = Message::from_vec(&query_packet(domain, RecordType::A, id)).unwrap();
    edit(&mut m);
    m.to_vec().unwrap()
}

#[tokio::test]
async fn truncated_reply_is_not_cached() {
    let up = FakeUpstream::start(Behavior::Custom(truncated)).await;
    let ts = TestServer::start(&[&up]).await;
    let resp = ts.query("big.example.", 1).await;
    assert!(resp.metadata.truncation, "TC=1 is passed to the client");
    ts.query("big.example.", 2).await;
    assert_eq!(up.queries(), 2);
    assert_eq!(ts.server.cache().entry_count().await, 0);
}

#[tokio::test]
async fn rd0_cd1_and_non_in_queries_bypass_the_cache() {
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 300)).await;
    let ts = TestServer::start(&[&up]).await;

    let rd0 = packet_with("shape.example.", 1, |m| {
        m.metadata.recursion_desired = false
    });
    let cd1 = packet_with("shape.example.", 2, |m| m.metadata.checking_disabled = true);
    let chaos = packet_with("shape.example.", 3, |m| {
        m.queries[0].set_query_class(DNSClass::CH);
    });
    for pkt in [&rd0, &cd1, &chaos] {
        udp_exchange(ts.addr, pkt).await;
    }
    assert_eq!(up.queries(), 3);
    assert_eq!(ts.server.cache().entry_count().await, 0, "nothing cached");

    // A normal query populates the cache; the shaped queries still bypass it.
    ts.query("shape.example.", 4).await;
    assert_eq!(ts.server.cache().entry_count().await, 1);
    for pkt in [&rd0, &cd1, &chaos] {
        udp_exchange(ts.addr, pkt).await;
    }
    assert_eq!(
        up.queries(),
        7,
        "shaped queries are never served from cache"
    );
    ts.query("shape.example.", 5).await;
    assert_eq!(up.queries(), 7, "normal query is a cache hit");
}

#[tokio::test]
async fn nodata_ttl_comes_from_soa() {
    let up = FakeUpstream::start(Behavior::Custom(nodata_with_soa)).await;
    let ts = TestServer::start(&[&up]).await;
    let resp = ts.query("nodata.example.", 1).await;
    assert!(resp.answers.is_empty());
    let hit = ts
        .server
        .cache()
        .lookup("nodata.example:A", 2)
        .await
        .unwrap();
    assert_eq!(
        hit.ttl,
        Duration::from_secs(120),
        "min(SOA TTL 300, MINIMUM 120)"
    );

    // Without SOA: the default negative TTL.
    up.set_behavior(Behavior::Rcode(ResponseCode::NoError));
    ts.query("nosoa.example.", 3).await;
    let hit = ts
        .server
        .cache()
        .lookup("nosoa.example:A", 4)
        .await
        .unwrap();
    assert_eq!(
        hit.ttl,
        Duration::from_secs(DEFAULT_NEGATIVE_TTL_SECS as u64)
    );
}

#[tokio::test]
async fn nxdomain_with_soa_is_negatively_cached() {
    let up = FakeUpstream::start(Behavior::Custom(nxdomain_with_soa)).await;
    let ts = TestServer::start(&[&up]).await;
    let resp = ts.query("nx.example.", 1).await;
    assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
    let again = ts.query("nx.example.", 2).await;
    assert_eq!(again.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(again.metadata.id, 2);
    assert_eq!(up.queries(), 1);
    let hit = ts.server.cache().lookup("nx.example:A", 3).await.unwrap();
    assert_eq!(
        hit.ttl,
        Duration::from_secs(90),
        "min(SOA TTL 90, MINIMUM 900)"
    );
}

#[tokio::test]
async fn refresh_query_is_normalized_not_the_clients_packet() {
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
    let up = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 1)).await;
    let ts = stale_server(&up).await;

    let client_pkt = |id| {
        packet_with("NoRm.Example.", id, |m| {
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            edns.set_dnssec_ok(true);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    [192, 168, 1, 0].into(),
                    24,
                    0,
                )));
            m.set_edns(edns);
        })
    };
    udp_exchange(ts.addr, &client_pkt(0x7777)).await;
    tokio::time::sleep(Duration::from_millis(1100)).await; // expired
    udp_exchange(ts.addr, &client_pkt(0x7777)).await; // stale + refresh
    assert!(wait_until(Duration::from_secs(2), || up.queries() == 2).await);

    let refresh = &up.received()[1];
    assert_eq!(refresh.metadata.message_type, MessageType::Query);
    assert!(refresh.metadata.recursion_desired);
    assert!(!refresh.metadata.checking_disabled);
    assert_eq!(refresh.queries.len(), 1);
    let q = &refresh.queries[0];
    assert_eq!(q.name().to_ascii(), "norm.example.");
    assert_eq!(q.query_type(), RecordType::A);
    assert_eq!(q.query_class(), DNSClass::IN);
    let edns = refresh.edns.as_ref().expect("plain EDNS(0)");
    assert!(!edns.flags().dnssec_ok, "client DO bit not copied");
    assert_eq!(edns.max_payload(), REFRESH_EDNS_PAYLOAD);
    assert!(
        edns.options().options.is_empty(),
        "client options not copied"
    );
}

#[test]
fn cache_action_rules() {
    let q = Query::query(
        hickory_proto::rr::Name::from_ascii("x.example.").unwrap(),
        RecordType::A,
    );
    let mut req = Message::new(1, MessageType::Query, OpCode::Query);
    req.add_query(q);
    let parse = |b: Vec<u8>| Message::from_vec(&b).unwrap();

    let ok = parse(crate::test_support::response(
        &req,
        ResponseCode::NoError,
        Some([1, 1, 1, 1].into()),
        42,
    ));
    assert_eq!(cache_action(&ok), CacheAction::Insert(42));
    assert_eq!(cache_action(&parse(truncated(&req))), CacheAction::Skip);
    assert_eq!(
        cache_action(&parse(nodata_with_soa(&req))),
        CacheAction::Insert(120)
    );
    assert_eq!(
        cache_action(&parse(nxdomain_with_soa(&req))),
        CacheAction::Insert(90)
    );
    let nx = parse(crate::test_support::response(
        &req,
        ResponseCode::NXDomain,
        None,
        0,
    ));
    assert_eq!(cache_action(&nx), CacheAction::Remove);
    let sf = parse(crate::test_support::response(
        &req,
        ResponseCode::ServFail,
        None,
        0,
    ));
    assert_eq!(cache_action(&sf), CacheAction::Skip);
}
