//! Test helpers: a scriptable fake UDP upstream and a tiny DNS client.
//! Only compiled for `cargo test`.
#![allow(dead_code)]

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use parking_lot::Mutex;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

/// How the fake upstream reacts to a query.
#[derive(Clone, Debug)]
pub(crate) enum Behavior {
    /// Answer every question with an `A` record after `delay`.
    Answer {
        ip: Ipv4Addr,
        ttl: u32,
        delay: Duration,
    },
    /// Never reply (simulates a dead upstream / timeout).
    Silent,
    /// Reply with the given response code and no answers.
    Rcode(ResponseCode),
    /// First send a reply with a wrong transaction ID (spoof attempt), then a
    /// proper `A` answer.
    WrongIdThenAnswer { ip: Ipv4Addr },
    /// First send a forged reply (see [`Spoof`]) for `6.6.6.6`, then the
    /// proper `A` answer for `ip` 50 ms later.
    SpoofThenAnswer { spoof: Spoof, ip: Ipv4Addr },
    /// Reply with whatever the function builds from the request.
    Custom(fn(&Message) -> Vec<u8>),
}

/// Kinds of forged replies an attacker might race against the real one.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Spoof {
    /// Uses the given transaction ID (e.g. the one the *client* chose).
    Id(u16),
    /// Correct ID and question, but QR=0 (a query, not a response).
    NotResponse,
    /// Correct ID, but answers a different name.
    WrongName,
    /// Correct ID and name, but a different record type.
    WrongType,
}

impl Behavior {
    pub(crate) fn answer(ip: [u8; 4], ttl: u32) -> Self {
        Self::Answer {
            ip: Ipv4Addr::from(ip),
            ttl,
            delay: Duration::ZERO,
        }
    }

    pub(crate) fn answer_after(ip: [u8; 4], ttl: u32, delay: Duration) -> Self {
        Self::Answer {
            ip: Ipv4Addr::from(ip),
            ttl,
            delay,
        }
    }
}

/// A DNS "server" on 127.0.0.1 that counts queries and replies per [`Behavior`].
pub(crate) struct FakeUpstream {
    pub(crate) addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<Message>>>,
    behavior: Arc<Mutex<Behavior>>,
    task: JoinHandle<()>,
}

impl FakeUpstream {
    pub(crate) async fn start(behavior: Behavior) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let behavior = Arc::new(Mutex::new(behavior));

        let (q, r, b) = (queries.clone(), received.clone(), behavior.clone());
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                q.fetch_add(1, Ordering::SeqCst);
                let Ok(req) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                r.lock().push(req.clone());
                let behavior = b.lock().clone();
                let sock = socket.clone();
                // One task per query so a delayed answer never blocks others.
                tokio::spawn(async move {
                    match behavior {
                        Behavior::Silent => {}
                        Behavior::Rcode(code) => {
                            let resp = response(&req, code, None, 0);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                        Behavior::Answer { ip, ttl, delay } => {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let resp = response(&req, ResponseCode::NoError, Some(ip), ttl);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                        Behavior::WrongIdThenAnswer { ip } => {
                            let mut spoof = response(
                                &req,
                                ResponseCode::NoError,
                                Some([6, 6, 6, 6].into()),
                                60,
                            );
                            spoof[0] ^= 0xFF;
                            let _ = sock.send_to(&spoof, peer).await;
                            let resp = response(&req, ResponseCode::NoError, Some(ip), 60);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                        Behavior::SpoofThenAnswer { spoof, ip } => {
                            let _ = sock.send_to(&spoofed(&req, spoof), peer).await;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let resp = response(&req, ResponseCode::NoError, Some(ip), 60);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                        Behavior::Custom(build) => {
                            let _ = sock.send_to(&build(&req), peer).await;
                        }
                    }
                });
            }
        });

        Self {
            addr,
            queries,
            received,
            behavior,
            task,
        }
    }

    /// Upstream string accepted by `UpstreamResolver::new`.
    pub(crate) fn url(&self) -> String {
        format!("udp://{}", self.addr)
    }

    pub(crate) fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }

    /// Every query received so far, in arrival order.
    pub(crate) fn received(&self) -> Vec<Message> {
        self.received.lock().clone()
    }

    pub(crate) fn set_behavior(&self, behavior: Behavior) {
        *self.behavior.lock() = behavior;
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answer TCP queries on `addr` (also the address of a [`FakeUpstream`]).
pub(crate) async fn serve_tcp(addr: SocketAddr, build: fn(&Message) -> Vec<u8>) {
    let listener = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            if let Some(req) = tcp_receive(&mut stream).await {
                tcp_send(&mut stream, &build(&req)).await;
            }
        }
    });
}

pub(crate) async fn tcp_send(stream: &mut TcpStream, packet: &[u8]) {
    stream.write_u16(packet.len() as u16).await.unwrap();
    stream.write_all(packet).await.unwrap();
}

/// The next message, or `None` when the connection is closed.
pub(crate) async fn tcp_receive(stream: &mut TcpStream) -> Option<Message> {
    let read = async {
        let mut packet = vec![0u8; usize::from(stream.read_u16().await.ok()?)];
        stream.read_exact(&mut packet).await.ok()?;
        Message::from_vec(&packet).ok()
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("no TCP data")
}

fn spoofed(req: &Message, spoof: Spoof) -> Vec<u8> {
    let evil = Some(Ipv4Addr::new(6, 6, 6, 6));
    let mut forged = req.clone();
    match spoof {
        Spoof::Id(id) => forged.metadata.id = id,
        Spoof::NotResponse => {
            let mut bytes = response(req, ResponseCode::NoError, evil, 60);
            bytes[2] &= 0x7F; // clear QR
            return bytes;
        }
        Spoof::WrongName => {
            forged.queries[0].set_name(Name::from_ascii("evil.example.").unwrap());
        }
        Spoof::WrongType => {
            forged.queries[0].set_query_type(RecordType::TXT);
        }
    }
    response(&forged, ResponseCode::NoError, evil, 60)
}

pub(crate) fn response(
    req: &Message,
    code: ResponseCode,
    ip: Option<Ipv4Addr>,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = code;
    for q in &req.queries {
        resp.add_query(q.clone());
        if let Some(ip) = ip {
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                ttl,
                RData::A(hickory_proto::rr::rdata::A(ip)),
            ));
        }
    }
    resp.to_vec().unwrap()
}

pub(crate) fn query_packet(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
    msg.to_vec().unwrap()
}

/// Send `packet` over real UDP to `server` and return the parsed reply.
pub(crate) async fn udp_exchange(server: SocketAddr, packet: &[u8]) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(packet, server).await.unwrap();
    let mut buf = [0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("no reply from DNS server")
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

/// First `A` answer of a reply, as a string.
pub(crate) fn first_a(msg: &Message) -> Option<String> {
    msg.answers.first().map(|r| r.data.to_string())
}

/// Poll `cond` every 10 ms until it is true or `timeout` passes.
pub(crate) async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}
