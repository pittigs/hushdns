//! End-to-end tests: a real `DnsServer` on an ephemeral 127.0.0.1 UDP port,
//! talking to a fake UDP upstream, queried with real DNS packets.

use super::*;
use crate::bypass::ClientBypass;
use crate::local_dns::LocalDnsRecord;
use crate::test_support::{first_a, query_packet, udp_exchange, Behavior, FakeUpstream};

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
        let urls: Vec<String> = upstreams.iter().map(|u| u.url()).collect();
        let resolver = UpstreamResolver::new(&urls)
            .unwrap()
            .with_udp_timeout(std::time::Duration::from_millis(300));
        Self::start_with(Arc::new(resolver), |_| {}).await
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
    assert_eq!(resp.id(), 0x0101);
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(first_a(&resp).as_deref(), Some("192.168.1.50"));
    assert_eq!(up.queries(), 0, "local answers never reach upstream");
}

#[tokio::test]
async fn udp_blocked_answer_is_null_ip_without_upstream() {
    let up = FakeUpstream::start(Behavior::answer([1, 2, 3, 4], 60)).await;
    let ts = TestServer::start(&[&up]).await;
    ts.filter.add_blocked("ads.example.com");

    let resp = ts.query("tracker.ads.example.com.", 0x0202).await;
    assert_eq!(resp.id(), 0x0202);
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(first_a(&resp).as_deref(), Some("0.0.0.0"));
    assert_eq!(up.queries(), 0);

    // Non-A/AAAA queries for blocked names get NXDOMAIN.
    let txt = udp_exchange(
        ts.addr,
        &query_packet("ads.example.com.", RecordType::TXT, 7),
    )
    .await;
    assert_eq!(txt.response_code(), ResponseCode::NXDomain);
}

#[tokio::test]
async fn udp_upstream_answer_then_cache_hit() {
    let up = FakeUpstream::start(Behavior::answer([93, 184, 216, 34], 300)).await;
    let ts = TestServer::start(&[&up]).await;

    let first = ts.query("example.org.", 0x1111).await;
    assert_eq!(first.id(), 0x1111);
    assert_eq!(first_a(&first).as_deref(), Some("93.184.216.34"));
    assert_eq!(up.queries(), 1);
    assert_eq!(ts.server.cache().entry_count().await, 1);

    let second = ts.query("EXAMPLE.org.", 0x2222).await;
    assert_eq!(second.id(), 0x2222, "cached reply carries the new ID");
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
    assert_eq!(resp.id(), 9);
    assert_eq!(resp.response_code(), ResponseCode::ServFail);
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
