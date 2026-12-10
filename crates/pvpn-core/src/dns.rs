//! DNS wire helpers shared by the desktop proxy and Android VPN interface.
use crate::dynamic::{DnsData, DnsRecord};
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::serialize::binary::BinEncodable;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};

/// Firefox checks this name before enabling DNS over HTTPS by default.
/// Answering NXDOMAIN keeps Firefox on system DNS so domain rules apply.
pub const DOH_CANARY: &str = "use-application-dns.net";

const UDP_TIMEOUT: Duration = Duration::from_millis(2500);
/// Builds a minimal response with the given RCODE, echoing the question.
pub fn error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut r = query.to_vec();
    r[2] = 0x80 | (query[2] & 0x79); // QR=1, keep opcode and RD
    r[3] = 0x80 | (rcode & 0x0f); // RA=1
    // ANCOUNT, NSCOUNT, ARCOUNT = 0; drop everything after the question.
    for b in &mut r[6..12] {
        *b = 0;
    }
    let msg = Message::from_vec(query).ok()?;
    let mut end = 12;
    for q in &msg.queries {
        end += q.name().to_bytes().ok()?.len() + 4;
    }
    r.truncate(end.min(r.len()));
    Some(r)
}

/// Converts answer records into the protocol-independent form.
pub fn records(msg: &Message) -> Vec<DnsRecord> {
    msg.answers
        .iter()
        .filter_map(|r| {
            let data = match &r.data {
                RData::A(a) => DnsData::Address(IpAddr::V4(a.0)),
                RData::AAAA(a) => DnsData::Address(IpAddr::V6(a.0)),
                RData::CNAME(c) => DnsData::Cname(c.0.to_ascii()),
                _ => return None,
            };
            Some(DnsRecord {
                name: r.name.to_ascii(),
                ttl: r.ttl,
                data,
            })
        })
        .collect()
}

/// Forwards a raw query to the first server that answers.
pub async fn forward(query: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
    forward_on(query, servers, 0).await
}

/// Selects an Android network for upstream sockets. Zero uses the routing table.
pub async fn forward_on(query: &[u8], servers: &[SocketAddr], network: u64) -> Option<Vec<u8>> {
    for server in servers {
        if let Some(resp) = udp_on(query, *server, network).await {
            let truncated = resp.len() > 2 && resp[2] & 0x02 != 0;
            if truncated && let Some(full) = forward_tcp(query, *server, network).await {
                return Some(full);
            }
            return Some(resp);
        }
    }
    None
}

pub async fn forward_udp(query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    udp_on(query, server, 0).await
}

#[cfg(target_os = "android")]
fn select_network(socket: &impl std::os::fd::AsRawFd, network: u64) -> Option<()> {
    #[link(name = "android")]
    unsafe extern "C" {
        fn android_setsocknetwork(network: u64, socket: i32) -> i32;
    }
    (network == 0 || unsafe { android_setsocknetwork(network, socket.as_raw_fd()) } == 0)
        .then_some(())
}
#[cfg(not(target_os = "android"))]
fn select_network<T>(_: &T, network: u64) -> Option<()> {
    (network == 0).then_some(())
}

async fn udp_on(query: &[u8], server: SocketAddr, network: u64) -> Option<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    select_network(&sock, network)?;
    sock.connect(server).await.ok()?;
    sock.send(query).await.ok()?;
    let mut buf = vec![0u8; 65535];
    let deadline = Instant::now() + UDP_TIMEOUT;
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let n = tokio::time::timeout(remaining, sock.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        // Accept only a reply with the same transaction id.
        if n >= 12 && buf[..2] == query[..2] {
            buf.truncate(n);
            return Some(buf);
        }
    }
}

pub async fn forward_tcp(query: &[u8], server: SocketAddr, network: u64) -> Option<Vec<u8>> {
    let socket = if server.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .ok()?;
    select_network(&socket, network)?;
    let mut s = tokio::time::timeout(UDP_TIMEOUT, socket.connect(server))
        .await
        .ok()?
        .ok()?;
    s.write_u16(query.len() as u16).await.ok()?;
    s.write_all(query).await.ok()?;
    let len = tokio::time::timeout(UDP_TIMEOUT, s.read_u16())
        .await
        .ok()?
        .ok()? as usize;
    let mut buf = vec![0u8; len];
    tokio::time::timeout(UDP_TIMEOUT, s.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf)
}
