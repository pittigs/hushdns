use anyhow::{anyhow, Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use quinn::{ClientConfig as QuinnClientConfig, Connection, Endpoint};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

const DNS_MESSAGE_MIME: &str = "application/dns-message";

/// Default DNS.SB DoH endpoint
pub const DEFAULT_DNS_SB_DOH: &str = "https://doh.dns.sb/dns-query";
/// Default DNS.SB IPv4 addresses (used for bootstrap so DoH never loops)
pub const DNS_SB_IPV4_1: Ipv4Addr = Ipv4Addr::new(185, 222, 222, 222);
pub const DNS_SB_IPV4_2: Ipv4Addr = Ipv4Addr::new(45, 11, 45, 11);

#[derive(Clone, Debug)]
pub enum UpstreamProtocol {
    /// DNS-over-HTTPS (RFC 8484), e.g. https://doh.dns.sb/dns-query
    DoH { url: String },
    /// DNS-over-QUIC (RFC 9250), e.g. quic://unfiltered.adguard-dns.com:853
    DoQ { host: String, port: u16 },
    /// Plain UDP DNS fallback, e.g. udp://185.222.222.222:53
    Udp { addr: SocketAddr },
}

impl UpstreamProtocol {
    /// Parse an upstream URL string:
    /// - `https://...` -> DoH
    /// - `quic://host[:port]` or `doq://host[:port]` -> DoQ (default port 853)
    /// - `udp://ip[:port]` or `ip:port` -> UDP (default port 53)
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("Upstream URL must not be empty"));
        }
        if trimmed.starts_with("https://") {
            let parsed = Url::parse(trimmed).context("Invalid DoH URL")?;
            let host = parsed
                .host_str()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow!("Missing host in DoH URL"))?;
            let _ = host;
            Ok(Self::DoH {
                url: parsed.to_string(),
            })
        } else if trimmed.starts_with("quic://") || trimmed.starts_with("doq://") {
            let normalized = if let Some(rest) = trimmed.strip_prefix("doq://") {
                format!("quic://{rest}")
            } else {
                trimmed.to_string()
            };
            let parsed = Url::parse(&normalized).context("Invalid DoQ URL")?;
            let host = parsed
                .host_str()
                // Brackets belong to the URL syntax, not to the address
                .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow!("Missing host in DoQ URL"))?
                .to_string();
            let port = parsed.port().unwrap_or(853);
            Ok(Self::DoQ { host, port })
        } else if trimmed.contains("://") && !trimmed.starts_with("udp://") {
            Err(anyhow!("Unsupported upstream protocol: {trimmed}"))
        } else {
            let addr_str = trimmed.strip_prefix("udp://").unwrap_or(trimmed);
            let addr: SocketAddr = if let Ok(sock) = addr_str.parse::<SocketAddr>() {
                sock
            } else if let Ok(ip) = addr_str
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
            {
                SocketAddr::new(ip, 53)
            } else {
                return Err(anyhow!("Invalid UDP upstream address: {trimmed}"));
            };
            Ok(Self::Udp { addr })
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Self::DoH { url } => url.clone(),
            Self::DoQ { host, port } if host.contains(':') => format!("quic://[{host}]:{port}"),
            Self::DoQ { host, port } => format!("quic://{host}:{port}"),
            Self::Udp { addr } => format!("udp://{addr}"),
        }
    }
}

/// After this many failures in a row an upstream is skipped for
/// [`DOWN_PERIOD`], as long as another one is available.
const FAILURES_UNTIL_DOWN: u32 = 2;
const DOWN_PERIOD: Duration = Duration::from_secs(30);
/// Limit for one query over all upstreams. Clients give up about then, too.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Health(parking_lot::Mutex<HealthState>);

#[derive(Default)]
struct HealthState {
    failures: u32,
    down_until: Option<Instant>,
}

impl Health {
    /// Whether to use this upstream now. When the down period is over, one
    /// caller gets `true` to probe it; the others wait for its result.
    fn is_available(&self) -> bool {
        let mut state = self.0.lock();
        let now = Instant::now();
        match state.down_until {
            None => true,
            Some(until) if now < until => false,
            Some(_) => {
                state.down_until = Some(now + DOWN_PERIOD);
                true
            }
        }
    }

    fn record(&self, ok: bool) {
        let mut state = self.0.lock();
        if ok {
            *state = HealthState::default();
        } else {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= FAILURES_UNTIL_DOWN {
                state.down_until = Some(Instant::now() + DOWN_PERIOD);
            }
        }
    }
}

struct DoqSession {
    host: String,
    port: u16,
    state: Mutex<DoqState>,
}

#[derive(Default)]
struct DoqState {
    connection: Option<Connection>,
    last_failure: Option<(Instant, String)>,
}

impl DoqSession {
    /// The open connection, or a new one. Callers that arrive during an
    /// attempt share its result instead of starting their own afterwards.
    async fn connection(&self, endpoints: &DoqEndpoints, limit: Duration) -> Result<Connection> {
        let asked_at = Instant::now();
        let mut state = self.state.lock().await;
        if let Some(conn) = &state.connection {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
        if let Some((failed_at, reason)) = &state.last_failure {
            if *failed_at >= asked_at {
                return Err(anyhow!("{reason}"));
            }
        }
        let attempt = tokio::time::timeout(limit, self.connect(endpoints)).await;
        match attempt.unwrap_or_else(|_| Err(anyhow!("DoQ connect timeout"))) {
            Ok(conn) => {
                state.connection = Some(conn.clone());
                Ok(conn)
            }
            Err(e) => {
                state.last_failure = Some((Instant::now(), format!("{e:#}")));
                Err(e)
            }
        }
    }

    async fn connect(&self, endpoints: &DoqEndpoints) -> Result<Connection> {
        let addrs = lookup_host(&self.host, self.port).await?;
        let addr = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .copied()
            .ok_or_else(|| anyhow!("No IP addresses resolved for DoQ host {}", self.host))?;
        debug!("Establishing new DoQ connection to {} ({addr})", self.host);
        endpoints
            .for_addr(addr)?
            .connect(addr, &self.host)?
            .await
            .context("DoQ handshake failed")
    }
}

/// QUIC client sockets; an IPv4 socket cannot reach IPv6 servers.
struct DoqEndpoints {
    v4: Option<Endpoint>,
    v6: Option<Endpoint>,
}

impl DoqEndpoints {
    fn for_addr(&self, addr: SocketAddr) -> Result<&Endpoint> {
        let (endpoint, family) = if addr.is_ipv4() {
            (&self.v4, "IPv4")
        } else {
            (&self.v6, "IPv6")
        };
        endpoint
            .as_ref()
            .ok_or_else(|| anyhow!("No {family} socket for DoQ"))
    }
}

pub struct UpstreamResolver {
    upstreams: Vec<UpstreamProtocol>,
    /// Same order as `upstreams`.
    health: Vec<Health>,
    http_client: reqwest::Client,
    doq_endpoints: Option<Arc<DoqEndpoints>>,
    doq_sessions: Vec<Arc<DoqSession>>,
    udp_timeout: Duration,
    doq_timeout: Duration,
}

const DEFAULT_DOQ_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for a plain-UDP upstream before failing over.
pub const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(3);

impl UpstreamResolver {
    pub fn new(upstream_urls: &[String]) -> Result<Self> {
        let mut upstreams = Vec::new();
        for u in upstream_urls {
            upstreams.push(UpstreamProtocol::parse(u)?);
        }
        if upstreams.is_empty() {
            upstreams.push(UpstreamProtocol::DoH {
                url: DEFAULT_DNS_SB_DOH.to_string(),
            });
        }

        // Build HTTP client for DoH with DNS.SB bootstrap IPs so it works even
        // when this server is the host's primary DNS resolver.
        let dns_sb_addrs = [
            SocketAddr::new(IpAddr::V4(DNS_SB_IPV4_1), 443),
            SocketAddr::new(IpAddr::V4(DNS_SB_IPV4_2), 443),
        ];

        let http_client = build_doh_client(&dns_sb_addrs)?;

        // Prepare QUIC client endpoint only if any DoQ upstream is configured
        let has_doq = upstreams
            .iter()
            .any(|u| matches!(u, UpstreamProtocol::DoQ { .. }));

        let doq_endpoints = if has_doq {
            Some(Arc::new(build_doq_endpoints()?))
        } else {
            None
        };

        let doq_sessions = upstreams
            .iter()
            .filter_map(|u| match u {
                UpstreamProtocol::DoQ { host, port } => Some(Arc::new(DoqSession {
                    host: host.clone(),
                    port: *port,
                    state: Mutex::default(),
                })),
                _ => None,
            })
            .collect();

        Ok(Self {
            health: upstreams.iter().map(|_| Health::default()).collect(),
            upstreams,
            http_client,
            doq_endpoints,
            doq_sessions,
            udp_timeout: DEFAULT_UDP_TIMEOUT,
            doq_timeout: DEFAULT_DOQ_TIMEOUT,
        })
    }

    #[cfg(test)]
    fn with_doq_timeout(mut self, timeout: Duration) -> Self {
        self.doq_timeout = timeout;
        self
    }

    /// Whether every upstream is a server in the local network (a router, for
    /// example), which may know local names that public servers do not.
    pub fn is_lan_only(&self) -> bool {
        self.upstreams.iter().all(|u| match u {
            UpstreamProtocol::Udp { addr } => match addr.ip().to_canonical() {
                IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
                IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
            },
            _ => false,
        })
    }

    /// Indices of the upstreams in the order to try them: as configured, but
    /// with those that recently failed at the end.
    fn order(&self) -> Vec<usize> {
        let (mut order, down): (Vec<_>, Vec<_>) =
            (0..self.upstreams.len()).partition(|i| self.health[*i].is_available());
        order.extend(down);
        order
    }

    /// Override how long a plain-UDP upstream may take before it counts as
    /// failed and the next upstream is tried (default [`DEFAULT_UDP_TIMEOUT`]).
    pub fn with_udp_timeout(mut self, timeout: Duration) -> Self {
        self.udp_timeout = timeout;
        self
    }

    pub fn configured_upstreams(&self) -> Vec<String> {
        self.upstreams.iter().map(|u| u.display_name()).collect()
    }

    /// Forward a raw DNS query packet to configured upstreams in order until one succeeds.
    ///
    /// "Succeeds" means a DNS reply arrived: any response code (NXDOMAIN,
    /// SERVFAIL, ...) is passed through as-is and stops the failover. Only
    /// transport failures (timeout, connection/HTTP error) move on to the next
    /// upstream. Upstreams that keep failing are tried last for a while.
    pub async fn resolve(&self, query_packet: &[u8]) -> Result<(Vec<u8>, String)> {
        tokio::time::timeout(RESOLVE_TIMEOUT, self.resolve_in_order(query_packet))
            .await
            .context("No upstream answered in time")?
    }

    async fn resolve_in_order(&self, query_packet: &[u8]) -> Result<(Vec<u8>, String)> {
        let mut last_err = anyhow!("No upstreams configured");

        for i in self.order() {
            let upstream = &self.upstreams[i];
            match self.query_one(i, query_packet).await {
                Ok(response) => return Ok((response, upstream.display_name())),
                Err(err) => {
                    warn!("Upstream {} failed: {}", upstream.display_name(), err);
                    last_err = err;
                }
            }
        }

        Err(last_err)
    }

    /// Race mode: send the query to the first two upstreams in parallel and
    /// return the first *valid* reply (NOERROR or NXDOMAIN). A SERVFAIL/REFUSED
    /// or transport error from one racer just waits for the other. If neither
    /// yields a valid reply, the remaining upstreams are tried in order; as a
    /// last resort an invalid reply (e.g. SERVFAIL) is returned, else the error.
    /// With fewer than two upstreams this is the same as [`resolve`](Self::resolve).
    ///
    /// Trades upstream load (2x queries per cache miss) for tail latency.
    pub async fn resolve_racing(&self, query_packet: &[u8]) -> Result<(Vec<u8>, String)> {
        tokio::time::timeout(RESOLVE_TIMEOUT, self.race(query_packet))
            .await
            .context("No upstream answered in time")?
    }

    async fn race(&self, query_packet: &[u8]) -> Result<(Vec<u8>, String)> {
        let order = self.order();
        let [first, second, ref rest @ ..] = order[..] else {
            return self.resolve_in_order(query_packet).await;
        };

        let mut fallback: Option<(Vec<u8>, String)> = None;
        let mut last_err = anyhow!("No upstreams configured");
        let mut consider = |res: Result<Vec<u8>>, i: usize| {
            let upstream = &self.upstreams[i];
            match res {
                Ok(resp) if is_valid_reply(&resp) => Some((resp, upstream.display_name())),
                Ok(resp) => {
                    fallback.get_or_insert((resp, upstream.display_name()));
                    None
                }
                Err(err) => {
                    warn!("Upstream {} failed: {}", upstream.display_name(), err);
                    last_err = err;
                    None
                }
            }
        };

        let fut_a = self.query_one(first, query_packet);
        let fut_b = self.query_one(second, query_packet);
        tokio::pin!(fut_a, fut_b);
        let (mut a_done, mut b_done) = (false, false);
        while !(a_done && b_done) {
            // Dropping the losing future cancels it (its UDP socket / HTTP
            // request is released); a late reply is simply discarded.
            let winner = tokio::select! {
                res = &mut fut_a, if !a_done => { a_done = true; consider(res, first) }
                res = &mut fut_b, if !b_done => { b_done = true; consider(res, second) }
            };
            if let Some(answer) = winner {
                return Ok(answer);
            }
        }

        for &i in rest {
            let res = self.query_one(i, query_packet).await;
            if let Some(answer) = consider(res, i) {
                return Ok(answer);
            }
        }

        fallback.ok_or(last_err)
    }

    async fn query_one(&self, index: usize, query_packet: &[u8]) -> Result<Vec<u8>> {
        let result = match &self.upstreams[index] {
            UpstreamProtocol::DoH { url } => self.query_doh(url, query_packet).await,
            UpstreamProtocol::DoQ { host, port } => self.query_doq(host, *port, query_packet).await,
            UpstreamProtocol::Udp { addr } => {
                query_plain(*addr, query_packet, self.udp_timeout).await
            }
        };
        self.health[index].record(result.is_ok());
        result
    }

    async fn query_doh(&self, url: &str, query_packet: &[u8]) -> Result<Vec<u8>> {
        let mut resp = self
            .http_client
            .post(url)
            .header(CONTENT_TYPE, DNS_MESSAGE_MIME)
            .header(ACCEPT, DNS_MESSAGE_MIME)
            .body(query_packet.to_vec())
            .send()
            .await
            .context("DoH HTTP request failed")?;

        if !resp.status().is_success() {
            return Err(anyhow!("DoH server returned HTTP {}", resp.status()));
        }

        // A DNS message is at most 65,535 bytes: refuse anything larger without
        // buffering it (announced length first, then a capped streaming read).
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_DNS_MESSAGE_BYTES as u64)
        {
            return Err(anyhow!(
                "DoH response body exceeds {MAX_DNS_MESSAGE_BYTES} bytes"
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("Failed reading DoH body")? {
            if body.len() + chunk.len() > MAX_DNS_MESSAGE_BYTES {
                return Err(anyhow!(
                    "DoH response body exceeds {MAX_DNS_MESSAGE_BYTES} bytes"
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let question = sent_question(query_packet)?;
        if !reply_matches(&body, None, &question) {
            return Err(anyhow!("DoH reply does not match the query"));
        }
        Ok(body)
    }

    async fn query_doq(&self, host: &str, port: u16, query_packet: &[u8]) -> Result<Vec<u8>> {
        let endpoints = self
            .doq_endpoints
            .clone()
            .ok_or_else(|| anyhow!("QUIC endpoint not initialized"))?;
        let session = self
            .doq_sessions
            .iter()
            .find(|s| s.host == host && s.port == port)
            .cloned()
            .ok_or_else(|| anyhow!("DoQ session not found for {host}:{port}"))?;

        // In its own task: when this query is cancelled (it lost a race), the
        // handshake still completes for the next one.
        let limit = self.doq_timeout;
        let conn = tokio::spawn(async move { session.connection(&endpoints, limit).await })
            .await
            .context("DoQ connect task failed")??;

        // RFC 9250 Section 4.2.1: Message ID SHOULD be set to 0 over DoQ
        let orig_id = if query_packet.len() >= 2 {
            [query_packet[0], query_packet[1]]
        } else {
            return Err(anyhow!("DNS query packet too short"));
        };

        let mut payload = query_packet.to_vec();
        payload[0] = 0;
        payload[1] = 0;

        let len_prefix = (payload.len() as u16).to_be_bytes();

        let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
            .await
            .context("DoQ open_bi timeout")?
            .context("Failed to open DoQ stream")?;

        send.write_all(&len_prefix).await?;
        send.write_all(&payload).await?;
        send.finish()?;

        // Read 2-byte big-endian length prefix
        let mut resp_len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut resp_len_buf))
            .await
            .context("DoQ read length timeout")?
            .context("Failed to read DoQ response length")?;

        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut resp_buf))
            .await
            .context("DoQ read payload timeout")?
            .context("Failed to read DoQ response payload")?;

        let question = sent_question(query_packet)?;
        if !reply_matches(&resp_buf, None, &question) {
            return Err(anyhow!("DoQ reply does not match the query"));
        }

        // Restore original DNS Transaction ID
        if resp_buf.len() >= 2 {
            resp_buf[0] = orig_id[0];
            resp_buf[1] = orig_id[1];
        }

        Ok(resp_buf)
    }
}

/// Ask a plain DNS server over UDP, and over TCP if the reply was cut off.
async fn query_plain(addr: SocketAddr, query_packet: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let question = sent_question(query_packet)?;
    let client_id = [query_packet[0], query_packet[1]];
    // Never forward the client-chosen transaction ID: a fresh random ID per
    // attempt (plus the random source port) is what makes off-path reply
    // spoofing hard. The reply is rewritten back to the client's ID.
    let sent_id = random_id();
    let mut payload = query_packet.to_vec();
    payload[..2].copy_from_slice(&sent_id.to_be_bytes());

    let udp = exchange_udp(addr, &payload, sent_id, &question);
    let mut reply = tokio::time::timeout(timeout, udp)
        .await
        .context("UDP upstream timeout")??;
    let truncated = reply[2] & 0x02 != 0;
    if truncated {
        let tcp = exchange_tcp(addr, &payload, sent_id, &question);
        match tokio::time::timeout(timeout, tcp).await {
            Ok(Ok(full)) => reply = full,
            // The short reply still tells the client that there is more.
            Ok(Err(e)) => debug!("TCP retry at {addr} failed: {e:#}"),
            Err(_) => debug!("TCP retry at {addr} timed out"),
        }
    }
    reply[..2].copy_from_slice(&client_id);
    Ok(reply)
}

async fn exchange_udp(
    addr: SocketAddr,
    payload: &[u8],
    sent_id: u16,
    question: &Query,
) -> Result<Vec<u8>> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    // connect() makes the kernel drop datagrams from any other source address.
    socket.connect(addr).await?;
    socket.send(payload).await?;

    let mut buf = vec![0u8; 4096];
    loop {
        let len = socket.recv(&mut buf).await?;
        // Ignore anything that is not a response to exactly this query (late
        // answers to an earlier query or spoofing attempts) and keep waiting.
        if reply_matches(&buf[..len], Some(sent_id), question) {
            buf.truncate(len);
            return Ok(buf);
        }
        debug!("Ignoring non-matching UDP reply from {}", addr);
    }
}

async fn exchange_tcp(
    addr: SocketAddr,
    payload: &[u8],
    sent_id: u16,
    question: &Query,
) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(payload);
    stream.write_all(&framed).await?;

    let mut reply = vec![0u8; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut reply).await?;
    if !reply_matches(&reply, Some(sent_id), question) {
        return Err(anyhow!("TCP reply does not match the query"));
    }
    Ok(reply)
}

// --- Finding the addresses of DoH/DoQ servers ---

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);

static BOOTSTRAP_SERVERS: OnceLock<Vec<SocketAddr>> = OnceLock::new();

/// Set the plain DNS servers that resolve the host names of DoH and DoQ
/// upstreams. Asking them directly avoids a loop when this server is also the
/// system's resolver. Call once at startup; the default is DNS.SB. With an
/// empty list, only the system's resolver is used.
pub fn set_bootstrap_servers(servers: &[IpAddr]) {
    let servers = servers.iter().map(|ip| SocketAddr::new(*ip, 53)).collect();
    if BOOTSTRAP_SERVERS.set(servers).is_err() {
        warn!("Bootstrap DNS servers are already set");
    }
}

fn bootstrap_servers() -> &'static [SocketAddr] {
    BOOTSTRAP_SERVERS.get_or_init(|| {
        [DNS_SB_IPV4_1, DNS_SB_IPV4_2]
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), 53))
            .to_vec()
    })
}

async fn lookup_host(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Names without a dot only exist on this machine or network.
    if host.contains('.') {
        for server in bootstrap_servers() {
            match bootstrap_lookup(*server, host).await {
                Ok(ips) if !ips.is_empty() => {
                    return Ok(ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }
                Ok(_) => break, // does not exist publicly
                Err(e) => debug!("Bootstrap lookup of {host} at {server} failed: {e:#}"),
            }
        }
    }
    Ok(tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("Failed to resolve upstream host {host}"))?
        .collect())
}

/// IPv4 addresses of `host`, or its IPv6 addresses if there are none.
async fn bootstrap_lookup(server: SocketAddr, host: &str) -> Result<Vec<IpAddr>> {
    let name = Name::from_ascii(format!("{}.", host.trim_end_matches('.')))?;
    for qtype in [RecordType::A, RecordType::AAAA] {
        let mut msg = Message::query();
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(name.clone(), qtype));
        let reply = query_plain(server, &msg.to_vec()?, BOOTSTRAP_TIMEOUT).await?;
        let reply = Message::from_vec(&reply)?;
        let ips: Vec<IpAddr> = reply
            .answers
            .iter()
            .filter_map(|r| r.data.ip_addr())
            .collect();
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    Ok(Vec::new())
}

/// Lets the DoH client use [`lookup_host`].
struct DohResolver;

impl reqwest::dns::Resolve for DohResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs = lookup_host(name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Largest possible DNS message (16-bit length on TCP/DoQ).
const MAX_DNS_MESSAGE_BYTES: usize = 65_535;

/// Random 16-bit transaction ID from hickory's CSPRNG-backed `Message::query()`
/// (avoids pulling in an RNG crate just for this).
fn random_id() -> u16 {
    Message::query().metadata.id
}

/// The (single) question of an outgoing query.
fn sent_question(query_packet: &[u8]) -> Result<Query> {
    if query_packet.len() < 12 {
        return Err(anyhow!("DNS query packet too short"));
    }
    let msg = Message::from_vec(query_packet).context("Unparseable DNS query")?;
    match msg.queries.as_slice() {
        [q] => Ok(q.clone()),
        _ => Err(anyhow!("DNS query must carry exactly one question")),
    }
}

/// Whether `reply` answers our query: QR=1, the expected ID (if given) and the
/// same question (name case-insensitively, type and class).
fn reply_matches(reply: &[u8], expected_id: Option<u16>, question: &Query) -> bool {
    let Ok(msg) = Message::from_vec(reply) else {
        return false;
    };
    msg.metadata.message_type == MessageType::Response
        && expected_id.is_none_or(|id| msg.metadata.id == id)
        && matches!(msg.queries.as_slice(), [q]
            if q.name() == question.name() // hickory's Name equality ignores case
                && q.query_type() == question.query_type()
                && q.query_class() == question.query_class())
}

/// HTTP client for DoH, tuned so that one warm connection per upstream is
/// reused across queries instead of paying TCP + TLS (+ ALPN/h2 setup), i.e.
/// 2-3 extra RTTs, again after quiet periods.
/// A reply worth returning in race mode: a parseable response that is an
/// authoritative outcome (NOERROR/NXDOMAIN), not a server-side failure.
fn is_valid_reply(resp: &[u8]) -> bool {
    Message::from_vec(resp).is_ok_and(|m| {
        m.metadata.message_type == MessageType::Response
            && matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
    })
}

fn build_doh_client(dns_sb_addrs: &[SocketAddr]) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_rustls_tls()
        // Whole-request budget (connect + TLS + exchange) before failover.
        .timeout(Duration::from_secs(5))
        // A dead/unreachable upstream should fail fast so failover kicks in;
        // a healthy TCP+TLS handshake is well under this.
        .connect_timeout(Duration::from_secs(3))
        // Keep idle pooled connections much longer than reqwest's 90 s default.
        // Home networks often go minutes without a cache miss; dropping the
        // connection then would make the next miss pay a full handshake. The
        // server may still close it earlier, in which case we just reconnect.
        .pool_idle_timeout(Duration::from_secs(300))
        // DoH servers speak HTTP/2: all queries multiplex over one connection,
        // so a single idle connection per host is all we need to keep.
        .pool_max_idle_per_host(2)
        // HTTP/2 PING every 30 s, also while no request is in flight. This keeps
        // NAT/conntrack entries and middleboxes from silently dropping the idle
        // connection (common NAT UDP/TCP idle timeouts are 30-300 s) and detects
        // a dead connection proactively, instead of on the next client query.
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        // TCP-level keepalive as a backstop for HTTP/1.1 fallbacks.
        .tcp_keepalive(Duration::from_secs(60))
        // DNS messages are tiny; don't let Nagle delay them.
        .tcp_nodelay(true)
        .dns_resolver(Arc::new(DohResolver))
        .resolve_to_addrs("doh.dns.sb", dns_sb_addrs)
        .build()
        .context("Failed to build DoH HTTP client")
}

fn build_doq_endpoints() -> Result<DoqEndpoints> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(root_store)
    .with_no_client_auth();

    // RFC 9250 ALPN identifier for DNS-over-QUIC
    tls_config.alpn_protocols = vec![b"doq".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| anyhow!("Failed to create QUIC TLS config: {e}"))?;

    let client_config = QuinnClientConfig::new(Arc::new(quic_crypto));

    let open = |ip: IpAddr| match Endpoint::client(SocketAddr::new(ip, 0)) {
        Ok(mut endpoint) => {
            endpoint.set_default_client_config(client_config.clone());
            Some(endpoint)
        }
        Err(e) => {
            debug!("No DoQ socket on {ip}: {e}");
            None
        }
    };
    Ok(DoqEndpoints {
        v4: open(Ipv4Addr::UNSPECIFIED.into()),
        v6: open(Ipv6Addr::UNSPECIFIED.into()),
    })
}

/// Test a single upstream server by sending a real DNS `A` query for `example.com.`.
pub async fn test_upstream(upstream_url: &str) -> Result<(f64, Vec<String>)> {
    let trimmed = upstream_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Upstream URL must not be empty"));
    }

    let resolver = UpstreamResolver::new(&[trimmed.to_string()])?;

    let qname = Name::from_ascii("example.com.").context("Invalid test query domain")?;
    let tx_id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        & 0xffff) as u16;

    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);

    msg.metadata.recursion_desired = true;

    msg.add_query(Query::query(qname, RecordType::A));

    let query_bytes = msg.to_vec().context("Failed to serialize DNS test query")?;

    let start = Instant::now();
    let (resp_bytes, _) = resolver.resolve(&query_bytes).await?;
    let latency_ms = start.elapsed().as_secs_f64() * 1000.0;

    let resp = Message::from_vec(&resp_bytes).context("Failed to parse DNS test response")?;
    if resp.metadata.response_code != ResponseCode::NoError {
        return Err(anyhow!(
            "Upstream returned DNS response code {}",
            resp.metadata.response_code
        ));
    }

    let answers: Vec<String> = resp
        .answers
        .iter()
        .map(|record| record.data.to_string())
        .collect();

    Ok((latency_ms, answers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{RData, Record};

    #[test]
    fn test_upstream_protocol_parse() {
        assert!(matches!(
            UpstreamProtocol::parse("https://doh.dns.sb/dns-query").unwrap(),
            UpstreamProtocol::DoH { .. }
        ));
        assert!(matches!(
            UpstreamProtocol::parse("doq://unfiltered.adguard-dns.com").unwrap(),
            UpstreamProtocol::DoQ { port: 853, .. }
        ));
        assert!(matches!(
            UpstreamProtocol::parse("1.1.1.1").unwrap(),
            UpstreamProtocol::Udp { .. }
        ));
        assert!(matches!(
            UpstreamProtocol::parse("udp://[::1]:5353").unwrap(),
            UpstreamProtocol::Udp { .. }
        ));
        assert!(UpstreamProtocol::parse("").is_err());
        assert!(UpstreamProtocol::parse("http://insecure.example/dns-query").is_err());
        assert!(UpstreamProtocol::parse("not-an-upstream").is_err());
    }

    #[tokio::test]
    async fn test_upstream_live_roundtrip_udp() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut resp =
                    Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
                    ));
                }
                let bytes = resp.to_vec().unwrap();
                let _ = socket.send_to(&bytes, peer).await;
            }
        });

        let upstream_str = format!("udp://{addr}");
        let (latency_ms, answers) = test_upstream(&upstream_str).await.unwrap();
        assert!(latency_ms >= 0.0);
        assert_eq!(answers, vec!["93.184.216.34".to_string()]);
    }

    use crate::test_support::{query_packet, Behavior, FakeUpstream, Spoof};

    fn resolver_for(ups: &[&FakeUpstream]) -> UpstreamResolver {
        let urls: Vec<String> = ups.iter().map(|u| u.url()).collect();
        UpstreamResolver::new(&urls)
            .unwrap()
            .with_udp_timeout(Duration::from_millis(200))
    }

    fn rcode(bytes: &[u8]) -> ResponseCode {
        Message::from_vec(bytes).unwrap().metadata.response_code
    }

    #[tokio::test]
    async fn failover_silent_first_upstream_falls_back_to_second() {
        let dead = FakeUpstream::start(Behavior::Silent).await;
        let live = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 60)).await;
        let r = resolver_for(&[&dead, &live]);

        let (resp, name) = r
            .resolve(&query_packet("a.example.", RecordType::A, 42))
            .await
            .unwrap();
        assert_eq!(name, live.url());
        assert_eq!(rcode(&resp), ResponseCode::NoError);
        assert_eq!((dead.queries(), live.queries()), (1, 1));
    }

    #[tokio::test]
    async fn failover_tries_upstreams_in_configured_order() {
        let a = FakeUpstream::start(Behavior::Silent).await;
        let b = FakeUpstream::start(Behavior::Silent).await;
        let c = FakeUpstream::start(Behavior::answer([3, 3, 3, 3], 60)).await;
        let d = FakeUpstream::start(Behavior::answer([4, 4, 4, 4], 60)).await;
        let r = resolver_for(&[&a, &b, &c, &d]);

        let (_, name) = r
            .resolve(&query_packet("a.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, c.url());
        assert_eq!(
            (a.queries(), b.queries(), c.queries(), d.queries()),
            (1, 1, 1, 0),
            "stops at the first upstream that answers"
        );
    }

    #[tokio::test]
    async fn first_healthy_upstream_is_used_and_later_ones_untouched() {
        let a = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 60)).await;
        let b = FakeUpstream::start(Behavior::answer([2, 2, 2, 2], 60)).await;
        let r = resolver_for(&[&a, &b]);
        let (_, name) = r
            .resolve(&query_packet("a.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, a.url());
        assert_eq!(b.queries(), 0);
    }

    #[tokio::test]
    async fn nxdomain_is_passed_through_not_failed_over() {
        let nx = FakeUpstream::start(Behavior::Rcode(ResponseCode::NXDomain)).await;
        let other = FakeUpstream::start(Behavior::answer([2, 2, 2, 2], 60)).await;
        let r = resolver_for(&[&nx, &other]);

        let (resp, name) = r
            .resolve(&query_packet("nope.example.", RecordType::A, 7))
            .await
            .unwrap();
        assert_eq!(name, nx.url());
        assert_eq!(rcode(&resp), ResponseCode::NXDomain);
        assert_eq!(other.queries(), 0);
    }

    #[tokio::test]
    async fn servfail_is_currently_passed_through_too() {
        // Documented behaviour: any DNS reply ends failover; only transport
        // errors move on to the next upstream.
        let sf = FakeUpstream::start(Behavior::Rcode(ResponseCode::ServFail)).await;
        let other = FakeUpstream::start(Behavior::answer([2, 2, 2, 2], 60)).await;
        let r = resolver_for(&[&sf, &other]);
        let (resp, _) = r
            .resolve(&query_packet("x.example.", RecordType::A, 7))
            .await
            .unwrap();
        assert_eq!(rcode(&resp), ResponseCode::ServFail);
        assert_eq!(other.queries(), 0);
    }

    #[tokio::test]
    async fn all_upstreams_failing_returns_error() {
        let a = FakeUpstream::start(Behavior::Silent).await;
        let b = FakeUpstream::start(Behavior::Silent).await;
        let r = resolver_for(&[&a, &b]);
        let err = r
            .resolve(&query_packet("x.example.", RecordType::A, 7))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timeout"), "{err}");
        assert_eq!((a.queries(), b.queries()), (1, 1));
    }

    #[tokio::test]
    async fn udp_reply_with_wrong_id_is_ignored() {
        let up = FakeUpstream::start(Behavior::WrongIdThenAnswer {
            ip: Ipv4Addr::new(9, 9, 9, 9),
        })
        .await;
        let r = resolver_for(&[&up]);
        let (resp, _) = r
            .resolve(&query_packet("x.example.", RecordType::A, 0x4242))
            .await
            .unwrap();
        let msg = Message::from_vec(&resp).unwrap();
        assert_eq!(msg.metadata.id, 0x4242);
        assert_eq!(msg.answers[0].data.to_string(), "9.9.9.9");
    }

    async fn resolve_a(r: &UpstreamResolver, id: u16) -> Message {
        let (resp, _) = r
            .resolve(&query_packet("x.example.", RecordType::A, id))
            .await
            .unwrap();
        Message::from_vec(&resp).unwrap()
    }

    #[tokio::test]
    async fn udp_upstream_sees_random_id_not_the_clients() {
        let up = FakeUpstream::start(Behavior::answer([1, 2, 3, 4], 60)).await;
        let r = resolver_for(&[&up]);
        for _ in 0..4 {
            assert_eq!(resolve_a(&r, 0x4242).await.metadata.id, 0x4242);
        }
        let ids: Vec<u16> = up.received().iter().map(|m| m.metadata.id).collect();
        assert_eq!(ids.len(), 4);
        assert!(ids.iter().any(|&id| id != 0x4242), "{ids:?}");
    }

    #[tokio::test]
    async fn udp_forged_replies_are_ignored() {
        for spoof in [
            Spoof::Id(0x4242), // attacker knows/chose the client's ID
            Spoof::NotResponse,
            Spoof::WrongName,
            Spoof::WrongType,
        ] {
            let up = FakeUpstream::start(Behavior::SpoofThenAnswer {
                spoof,
                ip: Ipv4Addr::new(9, 9, 9, 9),
            })
            .await;
            let r = resolver_for(&[&up]);
            let msg = resolve_a(&r, 0x4242).await;
            assert_eq!(msg.metadata.id, 0x4242, "{spoof:?}");
            assert_eq!(msg.answers[0].data.to_string(), "9.9.9.9", "{spoof:?}");
        }
    }

    #[tokio::test]
    async fn udp_question_match_ignores_name_case() {
        fn upper(req: &Message) -> Vec<u8> {
            let mut m = req.clone();
            let name = m.queries[0].name().to_ascii().to_uppercase();
            m.queries[0].set_name(Name::from_ascii(&name).unwrap());
            crate::test_support::response(&m, ResponseCode::NoError, Some([7, 7, 7, 7].into()), 60)
        }
        let up = FakeUpstream::start(Behavior::Custom(upper)).await;
        let r = resolver_for(&[&up]);
        assert_eq!(
            resolve_a(&r, 1).await.answers[0].data.to_string(),
            "7.7.7.7"
        );
    }

    #[tokio::test]
    async fn udp_only_forged_replies_time_out() {
        fn wrong_name(req: &Message) -> Vec<u8> {
            let mut m = req.clone();
            m.queries[0].set_name(Name::from_ascii("evil.example.").unwrap());
            crate::test_support::response(&m, ResponseCode::NoError, Some([6, 6, 6, 6].into()), 60)
        }
        let up = FakeUpstream::start(Behavior::Custom(wrong_name)).await;
        let r = resolver_for(&[&up]);
        let err = r
            .resolve(&query_packet("x.example.", RecordType::A, 1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timeout"), "{err}");
    }

    #[test]
    fn reply_matching_rules() {
        let q = Query::query(Name::from_ascii("x.example.").unwrap(), RecordType::A);
        let mut req = Message::new(5, MessageType::Query, OpCode::Query);
        req.add_query(q.clone());
        let ok = crate::test_support::response(&req, ResponseCode::NoError, None, 0);
        assert!(reply_matches(&ok, Some(5), &q));
        assert!(reply_matches(&ok, None, &q));
        assert!(!reply_matches(&ok, Some(6), &q));
        assert!(!reply_matches(&req.to_vec().unwrap(), Some(5), &q), "QR=0");
        let mut other_class = q.clone();
        other_class.set_query_class(hickory_proto::rr::DNSClass::CH);
        assert!(!reply_matches(&ok, Some(5), &other_class));
        let empty = Message::new(5, MessageType::Response, OpCode::Query);
        assert!(!reply_matches(&empty.to_vec().unwrap(), Some(5), &q));
        assert!(!reply_matches(&[0, 5], Some(5), &q));
    }

    /// Minimal HTTP/1.1 DoH responder that counts accepted TCP connections.
    async fn spawn_counting_doh_server() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let counter = conns.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        // Read one request: headers, then Content-Length body.
                        let header_end = loop {
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p + 4;
                            }
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        };
                        let headers =
                            String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
                        let body_len: usize = headers
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map(|v| v.trim().parse().unwrap())
                            .unwrap_or(0);
                        while buf.len() < header_end + body_len {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let req =
                            Message::from_vec(&buf[header_end..header_end + body_len]).unwrap();
                        buf.drain(..header_end + body_len);
                        let mut resp = Message::new(
                            req.metadata.id,
                            MessageType::Response,
                            hickory_proto::op::OpCode::Query,
                        );
                        resp.metadata.response_code = ResponseCode::NoError;
                        for q in &req.queries {
                            resp.add_query(q.clone());
                        }
                        let body = resp.to_vec().unwrap();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(head.as_bytes()).await.is_err()
                            || stream.write_all(&body).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (addr, conns)
    }

    /// One-shot HTTP/1.1 server answering a single request with `body`;
    /// without `content_length` the body is delimited by closing the connection.
    async fn spawn_raw_doh(body: Vec<u8>, with_length: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let len = if with_length {
                format!("content-length: {}\r\n", body.len())
            } else {
                "connection: close\r\n".to_string()
            };
            let head =
                format!("HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\n{len}\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        });
        format!("http://{addr}/dns-query")
    }

    fn doh_resolver() -> UpstreamResolver {
        UpstreamResolver::new(&["udp://127.0.0.1:9".to_string()]).unwrap()
    }

    #[tokio::test]
    async fn doh_reply_with_wrong_question_is_rejected() {
        let mut other = Message::new(1, MessageType::Query, OpCode::Query);
        other.add_query(Query::query(
            Name::from_ascii("evil.example.").unwrap(),
            RecordType::A,
        ));
        let body = crate::test_support::response(&other, ResponseCode::NoError, None, 0);
        let url = spawn_raw_doh(body, true).await;
        let err = doh_resolver()
            .query_doh(&url, &query_packet("x.example.", RecordType::A, 1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[tokio::test]
    async fn doh_oversized_body_is_rejected() {
        for with_length in [true, false] {
            let url = spawn_raw_doh(vec![0u8; MAX_DNS_MESSAGE_BYTES + 1], with_length).await;
            let err = doh_resolver()
                .query_doh(&url, &query_packet("x.example.", RecordType::A, 1))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("exceeds"), "{with_length}: {err}");
        }
    }

    #[tokio::test]
    async fn doh_connection_is_reused_after_idle_gap() {
        use std::sync::atomic::Ordering;
        let (addr, conns) = spawn_counting_doh_server().await;
        let r = UpstreamResolver::new(&["udp://127.0.0.1:9".to_string()]).unwrap();
        let url = format!("http://{addr}/dns-query");

        let pkt = query_packet("warm.example.", RecordType::A, 1);
        r.query_doh(&url, &pkt).await.unwrap();
        // Idle for a while (longer than typical short keep-alive defaults of
        // some clients) - the pooled connection must still be used.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let pkt = query_packet("warm.example.", RecordType::A, 2);
        let resp = r.query_doh(&url, &pkt).await.unwrap();
        assert_eq!(Message::from_vec(&resp).unwrap().metadata.id, 2);
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "TCP connection must be reused"
        );
    }

    #[tokio::test]
    async fn race_fast_second_upstream_beats_slow_first() {
        let slow = FakeUpstream::start(Behavior::answer_after(
            [1, 1, 1, 1],
            60,
            Duration::from_millis(400),
        ))
        .await;
        let fast = FakeUpstream::start(Behavior::answer([2, 2, 2, 2], 60)).await;
        let r = resolver_for(&[&slow, &fast]).with_udp_timeout(Duration::from_secs(2));

        let t0 = Instant::now();
        let (_, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, fast.url());
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "{:?}",
            t0.elapsed()
        );
        assert_eq!((slow.queries(), fast.queries()), (1, 1), "both raced");

        // Sequential mode for comparison waits for the slow first upstream.
        let (_, name) = r
            .resolve(&query_packet("race.example.", RecordType::A, 2))
            .await
            .unwrap();
        assert_eq!(name, slow.url());
    }

    #[tokio::test]
    async fn race_fast_first_upstream_wins() {
        let fast = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 60)).await;
        let slow = FakeUpstream::start(Behavior::answer_after(
            [2, 2, 2, 2],
            60,
            Duration::from_millis(300),
        ))
        .await;
        let r = resolver_for(&[&fast, &slow]);
        let (_, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, fast.url());
    }

    #[tokio::test]
    async fn race_ignores_fast_servfail_and_waits_for_valid_answer() {
        let broken = FakeUpstream::start(Behavior::Rcode(ResponseCode::ServFail)).await;
        let slow = FakeUpstream::start(Behavior::answer_after(
            [2, 2, 2, 2],
            60,
            Duration::from_millis(100),
        ))
        .await;
        let r = resolver_for(&[&broken, &slow]);
        let (resp, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, slow.url());
        assert_eq!(rcode(&resp), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn race_nxdomain_counts_as_valid() {
        let nx = FakeUpstream::start(Behavior::Rcode(ResponseCode::NXDomain)).await;
        let slow = FakeUpstream::start(Behavior::answer_after(
            [2, 2, 2, 2],
            60,
            Duration::from_millis(150),
        ))
        .await;
        let r = resolver_for(&[&nx, &slow]);
        let (resp, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, nx.url());
        assert_eq!(rcode(&resp), ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn race_falls_back_to_remaining_upstreams_then_to_invalid_reply() {
        let dead = FakeUpstream::start(Behavior::Silent).await;
        let sf = FakeUpstream::start(Behavior::Rcode(ResponseCode::ServFail)).await;
        let third = FakeUpstream::start(Behavior::answer([3, 3, 3, 3], 60)).await;
        let r = resolver_for(&[&dead, &sf, &third]);
        let (_, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, third.url());

        // Only SERVFAIL available: it is returned rather than an error.
        let r = resolver_for(&[&dead, &sf]);
        let (resp, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 2))
            .await
            .unwrap();
        assert_eq!(name, sf.url());
        assert_eq!(rcode(&resp), ResponseCode::ServFail);

        // Nothing answers at all: error.
        let dead2 = FakeUpstream::start(Behavior::Silent).await;
        let r = resolver_for(&[&dead, &dead2]);
        assert!(r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 3))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn race_with_single_upstream_behaves_like_resolve() {
        let only = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 60)).await;
        let r = resolver_for(&[&only]);
        let (_, name) = r
            .resolve_racing(&query_packet("race.example.", RecordType::A, 1))
            .await
            .unwrap();
        assert_eq!(name, only.url());
    }

    #[tokio::test]
    async fn failing_upstream_is_skipped_until_a_probe_succeeds() {
        let dead = FakeUpstream::start(Behavior::Silent).await;
        let live = FakeUpstream::start(Behavior::answer([1, 1, 1, 1], 60)).await;
        let r = resolver_for(&[&dead, &live]);
        for id in 0..5 {
            resolve_a(&r, id).await;
        }
        assert_eq!((dead.queries(), live.queries()), (2, 5));

        // Down period over: exactly one query tries it again
        dead.set_behavior(Behavior::answer([2, 2, 2, 2], 60));
        r.health[0].0.lock().down_until = Some(Instant::now());
        assert_eq!(r.order(), [0, 1]);
        assert_eq!(r.order(), [1, 0], "others wait for the probe");
        r.health[0].0.lock().down_until = Some(Instant::now());
        for id in 0..3 {
            resolve_a(&r, id).await;
        }
        assert_eq!((dead.queries(), live.queries()), (5, 5));
    }

    #[tokio::test]
    async fn upstreams_that_are_all_down_are_still_tried() {
        let a = FakeUpstream::start(Behavior::Silent).await;
        let r = resolver_for(&[&a]);
        for _ in 0..2 {
            let packet = query_packet("x.example.", RecordType::A, 1);
            assert!(r.resolve(&packet).await.is_err());
        }
        a.set_behavior(Behavior::answer([1, 1, 1, 1], 60));
        assert_eq!(resolve_a(&r, 1).await.answers.len(), 1);
    }

    #[tokio::test]
    async fn parallel_queries_share_one_attempt_at_a_dead_doq_server() {
        // Receives the handshake but never answers
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("quic://{}", silent.local_addr().unwrap());
        let limit = Duration::from_millis(400);
        let r = UpstreamResolver::new(&[url])
            .unwrap()
            .with_doq_timeout(limit);
        let packet = query_packet("x.example.", RecordType::A, 1);
        let start = Instant::now();
        let results = tokio::join!(
            r.resolve(&packet),
            r.resolve(&packet),
            r.resolve(&packet),
            r.resolve(&packet)
        );
        assert!(results.0.is_err() && results.1.is_err());
        assert!(results.2.is_err() && results.3.is_err());
        assert!(start.elapsed() < limit * 2, "{:?}", start.elapsed());
    }

    #[tokio::test]
    async fn doq_accepts_ipv6_addresses() {
        let p = UpstreamProtocol::parse("quic://[2001:db8::1]:8853").unwrap();
        assert!(matches!(&p, UpstreamProtocol::DoQ { host, port: 8853 } if host == "2001:db8::1"));
        assert_eq!(p.display_name(), "quic://[2001:db8::1]:8853");
        assert!(UpstreamProtocol::parse(&p.display_name()).is_ok());
        assert_eq!(
            lookup_host("2001:db8::1", 853).await.unwrap(),
            ["[2001:db8::1]:853".parse().unwrap()]
        );

        // The handshake packets arrive at an IPv6 server
        let Ok(server) = UdpSocket::bind("[::1]:0").await else {
            return; // no IPv6 on this machine
        };
        let url = format!("quic://{}", server.local_addr().unwrap());
        let r = UpstreamResolver::new(&[url])
            .unwrap()
            .with_doq_timeout(Duration::from_millis(300));
        let packet = query_packet("x.example.", RecordType::A, 1);
        let mut buf = [0u8; 2048];
        let (_, received) = tokio::join!(
            r.resolve(&packet),
            tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
        );
        assert!(received.unwrap().unwrap().0 >= 1200, "QUIC Initial");
    }

    #[tokio::test]
    async fn bootstrap_server_resolves_upstream_hosts() {
        let up = FakeUpstream::start(Behavior::answer([9, 8, 7, 6], 60)).await;
        let ips = bootstrap_lookup(up.addr, "dns.example").await.unwrap();
        assert_eq!(ips, [IpAddr::from([9, 8, 7, 6])]);

        up.set_behavior(Behavior::Rcode(ResponseCode::NXDomain));
        let ips = bootstrap_lookup(up.addr, "gone.example").await.unwrap();
        assert!(ips.is_empty());
        assert_eq!(
            up.received().last().unwrap().queries[0].query_type(),
            RecordType::AAAA
        );
    }

    #[test]
    fn lan_only_upstreams() {
        let lan_only = |urls: &[&str]| {
            let urls: Vec<String> = urls.iter().map(|u| u.to_string()).collect();
            UpstreamResolver::new(&urls).unwrap().is_lan_only()
        };
        assert!(lan_only(&["192.168.1.1"]));
        assert!(lan_only(&["udp://10.0.0.1:53", "udp://[fd00::1]:53"]));
        assert!(!lan_only(&["192.168.1.1", "1.1.1.1"]));
        assert!(!lan_only(&["127.0.0.1:5353"]));
        assert!(!lan_only(&[]));
    }
}
