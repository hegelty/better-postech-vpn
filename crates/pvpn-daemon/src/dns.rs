//! Local scoped DNS service.
//!
//! The operating system sends only queries for rule domains here (see
//! [`crate::net::DnsSetup::Split`]). Queries matched by an inclusion rule are
//! forwarded through the tunnel to the VPN's DNS servers; others (exclusions,
//! apex names under a wildcard suffix) go to the system's normal DNS servers.
//! Answers are inspected (A, AAAA and CNAME chains) and the resulting
//! addresses are routed *before* the answer is returned to the application,
//! so the first connection already takes the intended path.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
pub use pvpn_core::dns::{DOH_CANARY, forward, records};
use pvpn_core::dns::{error_response, forward_udp};
use pvpn_core::dynamic::resolve_chain;
use pvpn_core::policy::RoutingPolicy;
use pvpn_core::rules::{RuleAction, normalize_query_name};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const LEARN_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub policy: RoutingPolicy,
    pub vpn_dns: Vec<SocketAddr>,
    pub upstream: Vec<SocketAddr>,
    pub listen: SocketAddr,
}

/// Addresses learned from an answer; the controller acks after routing them.
#[derive(Debug)]
pub struct Learned {
    pub name: String,
    pub rule_id: String,
    pub action: RuleAction,
    pub addrs: Vec<(IpAddr, u32)>,
    pub ack: oneshot::Sender<()>,
}

pub struct DnsProxy {
    pub config: Arc<RwLock<ProxyConfig>>,
    pub local_addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for DnsProxy {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl DnsProxy {
    pub async fn start(
        config: ProxyConfig,
        learned: mpsc::Sender<Learned>,
    ) -> std::io::Result<DnsProxy> {
        let udp = Arc::new(UdpSocket::bind(config.listen).await?);
        let local_addr = udp.local_addr()?;
        let tcp = TcpListener::bind(local_addr).await?;
        let config = Arc::new(RwLock::new(config));
        let mut tasks = Vec::new();

        let (cfg, tx, sock) = (config.clone(), learned.clone(), udp.clone());
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                let query = buf[..n].to_vec();
                let (cfg, tx, sock) = (cfg.clone(), tx.clone(), sock.clone());
                tokio::spawn(async move {
                    if let Some(resp) = handle_query(&query, &cfg, &tx).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        }));

        let (cfg, tx) = (config.clone(), learned);
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp.accept().await else {
                    continue;
                };
                let (cfg, tx) = (cfg.clone(), tx.clone());
                tokio::spawn(async move {
                    let _ = serve_tcp(stream, cfg, tx).await;
                });
            }
        }));

        Ok(DnsProxy {
            config,
            local_addr,
            tasks,
        })
    }

    pub fn update(&self, f: impl FnOnce(&mut ProxyConfig)) {
        f(&mut self.config.write().expect("lock"));
    }
}

async fn serve_tcp(
    mut stream: TcpStream,
    cfg: Arc<RwLock<ProxyConfig>>,
    tx: mpsc::Sender<Learned>,
) -> std::io::Result<()> {
    loop {
        let len = match tokio::time::timeout(Duration::from_secs(10), stream.read_u16()).await {
            Ok(Ok(l)) => l as usize,
            _ => return Ok(()),
        };
        let mut q = vec![0u8; len];
        stream.read_exact(&mut q).await?;
        if let Some(resp) = handle_query(&q, &cfg, &tx).await {
            stream.write_u16(resp.len() as u16).await?;
            stream.write_all(&resp).await?;
        }
    }
}

pub(crate) async fn handle_query(
    query: &[u8],
    cfg: &RwLock<ProxyConfig>,
    learned: &mpsc::Sender<Learned>,
) -> Option<Vec<u8>> {
    let msg = Message::from_vec(query).ok()?;
    let q = msg.queries.first()?;
    let raw_name = q.name().to_ascii();
    let name = normalize_query_name(&raw_name).unwrap_or_default();
    if name == DOH_CANARY {
        return error_response(query, 3);
    }
    let (matched, vpn_dns, upstream, listen) = {
        let c = cfg.read().expect("lock");
        (
            c.policy.match_domain(&name),
            c.vpn_dns.clone(),
            c.upstream.clone(),
            c.listen,
        )
    };
    let via_vpn = matches!(&matched, Some(m) if m.action == RuleAction::Vpn);
    let servers: Vec<SocketAddr> = if via_vpn { vpn_dns } else { upstream }
        .into_iter()
        .filter(|s| *s != listen)
        .collect();
    let Some(resp) = forward(query, &servers).await else {
        return error_response(query, 2);
    };
    if let Some(m) = matched
        && let Ok(answer) = Message::from_vec(&resp)
    {
        let addrs = resolve_chain(&name, &records(&answer));
        if !addrs.is_empty() {
            let (ack_tx, ack_rx) = oneshot::channel();
            let sent = learned
                .send(Learned {
                    name: name.clone(),
                    rule_id: m.rule_id,
                    action: m.action,
                    addrs,
                    ack: ack_tx,
                })
                .await;
            if sent.is_ok() {
                let _ = tokio::time::timeout(LEARN_TIMEOUT, ack_rx).await;
            }
        }
    }
    Some(resp)
}

/// Builds a recursive query.
pub fn build_query(name: &str, rtype: RecordType) -> Option<Vec<u8>> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).ok()?;
    let mut msg = Message::query();
    msg.metadata.id = u16::from_be_bytes(id);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(name).ok()?, rtype));
    msg.to_vec().ok()
}

/// Resolves A and AAAA records for a name via the given servers.
pub async fn resolve(name: &str, servers: &[SocketAddr]) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    for rtype in [RecordType::A, RecordType::AAAA] {
        let Some(q) = build_query(name, rtype) else {
            continue;
        };
        if let Some(resp) = forward(&q, servers).await
            && let Ok(m) = Message::from_vec(&resp)
        {
            out.extend(resolve_chain(name, &records(&m)));
        }
    }
    out
}

/// Measures the round trip of one query to `server` (through the tunnel
/// when the server is a VPN DNS server).
pub async fn probe_latency(server: SocketAddr) -> Option<u32> {
    let q = build_query(pvpn_core::OFFICIAL_SERVER_HOST, RecordType::A)?;
    let start = Instant::now();
    forward_udp(&q, server).await?;
    Some(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, ResponseCode};
    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::{RData, Record};
    use pvpn_core::config::Config;

    /// A tiny authoritative-ish server answering from a fixed table.
    async fn fake_upstream(answers: Vec<(&'static str, Vec<Record>)>) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                let q = Message::from_vec(&buf[..n]).unwrap();
                let qname = q.queries[0].name().to_ascii();
                let mut r = Message::response(q.metadata.id, q.metadata.op_code);
                r.metadata.message_type = MessageType::Response;
                r.add_queries(q.queries.clone());
                match answers
                    .iter()
                    .find(|(n, _)| qname.trim_end_matches('.').eq_ignore_ascii_case(n))
                {
                    Some((_, recs)) if q.queries[0].query_type() == RecordType::A => {
                        r.add_answers(recs.clone());
                    }
                    Some(_) => {}
                    None => {
                        r.metadata.response_code = ResponseCode::NXDomain;
                    }
                }
                sock.send_to(&r.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        addr
    }

    fn a(name: &str, ttl: u32, ip: [u8; 4]) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            ttl,
            RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
        )
    }
    fn cname(name: &str, target: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        )
    }

    #[tokio::test]
    async fn routes_by_rule_and_learns_addresses_before_answering() {
        let vpn = fake_upstream(vec![(
            "lib.postech.ac.kr",
            vec![
                cname("lib.postech.ac.kr.", "web.postech.ac.kr."),
                a("web.postech.ac.kr.", 60, [141, 223, 5, 5]),
            ],
        )])
        .await;
        let public = fake_upstream(vec![
            (
                "example.postech.ac.kr",
                vec![a("example.postech.ac.kr.", 60, [203, 0, 113, 9])],
            ),
            (
                "www.example.org",
                vec![a("www.example.org.", 60, [198, 51, 100, 1])],
            ),
        ])
        .await;
        let mut c = Config::default();
        c.add_custom_rule("example.postech.ac.kr", RuleAction::Direct)
            .unwrap();
        let cfg = RwLock::new(ProxyConfig {
            policy: RoutingPolicy::from_config(&c),
            vpn_dns: vec![vpn],
            upstream: vec![public],
            listen: "127.0.0.1:1".parse().unwrap(),
        });
        let (tx, mut rx) = mpsc::channel::<Learned>(8);
        let learned = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(l) = rx.recv().await {
                got.push((l.name.clone(), l.action, l.addrs.clone()));
                let _ = l.ack.send(());
            }
            got
        });

        // Included name: forwarded to the VPN server, CNAME chain followed.
        let q = build_query("LIB.postech.ac.kr.", RecordType::A).unwrap();
        let r = Message::from_vec(&handle_query(&q, &cfg, &tx).await.unwrap()).unwrap();
        assert_eq!(r.answers.len(), 2);
        // Excluded name: forwarded to the system resolver.
        let q = build_query("example.postech.ac.kr", RecordType::A).unwrap();
        let r = Message::from_vec(&handle_query(&q, &cfg, &tx).await.unwrap()).unwrap();
        assert_eq!(
            records(&r)[0].data,
            pvpn_core::dynamic::DnsData::Address("203.0.113.9".parse().unwrap())
        );
        // Unmatched name: system resolver, nothing learned.
        let q = build_query("www.example.org", RecordType::A).unwrap();
        assert!(handle_query(&q, &cfg, &tx).await.is_some());
        // DoH canary is refused locally.
        let q = build_query(DOH_CANARY, RecordType::A).unwrap();
        let r = Message::from_vec(&handle_query(&q, &cfg, &tx).await.unwrap()).unwrap();
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);

        drop(tx);
        let got = learned.await.unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0],
            (
                "lib.postech.ac.kr".into(),
                RuleAction::Vpn,
                vec![("141.223.5.5".parse().unwrap(), 60)]
            )
        );
        assert_eq!(got[1].1, RuleAction::Direct);
    }

    #[tokio::test]
    async fn unreachable_upstream_yields_servfail() {
        let cfg = RwLock::new(ProxyConfig {
            policy: RoutingPolicy::from_config(&Config::default()),
            vpn_dns: vec![],
            upstream: vec![],
            listen: "127.0.0.1:1".parse().unwrap(),
        });
        let (tx, _rx) = mpsc::channel(1);
        let q = build_query("www.postech.ac.kr", RecordType::A).unwrap();
        let r = Message::from_vec(&handle_query(&q, &cfg, &tx).await.unwrap()).unwrap();
        assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(r.queries.len(), 1);
    }

    #[tokio::test]
    async fn proxy_serves_udp_and_tcp() {
        let up = fake_upstream(vec![(
            "a.postech.ac.kr",
            vec![a("a.postech.ac.kr.", 30, [141, 223, 1, 1])],
        )])
        .await;
        let (tx, mut rx) = mpsc::channel::<Learned>(8);
        tokio::spawn(async move {
            while let Some(l) = rx.recv().await {
                let _ = l.ack.send(());
            }
        });
        let proxy = DnsProxy::start(
            ProxyConfig {
                policy: RoutingPolicy::from_config(&Config::default()),
                vpn_dns: vec![up],
                upstream: vec![],
                listen: "127.0.0.1:0".parse().unwrap(),
            },
            tx,
        )
        .await
        .unwrap();
        let addr = proxy.local_addr;
        let got = resolve("a.postech.ac.kr", &[addr]).await;
        assert_eq!(got, vec![("141.223.1.1".parse().unwrap(), 30)]);
        let q = build_query("a.postech.ac.kr", RecordType::A).unwrap();
        let tcp = pvpn_core::dns::forward_tcp(&q, addr, 0).await.unwrap();
        assert_eq!(records(&Message::from_vec(&tcp).unwrap()).len(), 1);
    }
}
