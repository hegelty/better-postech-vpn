//! OpenConnect keeps one datagram socket for its whole lifetime. Android can
//! replace the TUN after DNS learning without interrupting PPP or TLS.
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::net::UnixDatagram as StdDatagram;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use futures_util::{FutureExt, SinkExt, StreamExt};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use ipnet::IpNet;
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket};
use pvpn_core::config::RoutingMode;
use pvpn_core::dns::{DOH_CANARY, error_response, forward_on, records};
use pvpn_core::dynamic::{DynamicRoutes, resolve_chain};
use pvpn_core::plan::plan_routes;
use pvpn_core::policy::RoutingPolicy;
use pvpn_core::rules::RuleAction;
use tokio::io::{AsyncReadExt, AsyncWriteExt, unix::AsyncFd};
use tokio::net::UnixDatagram;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

use super::{Request, policy};

struct Session {
    stop: oneshot::Sender<()>,
    settings: watch::Sender<Request>,
    worker: JoinHandle<()>,
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

struct Interface {
    vm: JavaVM,
    java: GlobalRef,
}

impl Interface {
    fn install(&self, prefixes: &[IpNet], dns: IpAddr, full: bool) -> io::Result<AsyncFd<File>> {
        let mut env = self.vm.attach_current_thread().map_err(io::Error::other)?;
        let fd: i32 = env
            .with_local_frame(8, |env| -> jni::errors::Result<_> {
                let prefixes = env.new_string(
                    prefixes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                )?;
                let dns = env.new_string(dns.to_string())?;
                env.call_method(
                    &self.java,
                    "install",
                    "(Ljava/lang/String;Ljava/lang/String;Z)I",
                    &[
                        JValue::Object(&prefixes),
                        JValue::Object(&dns),
                        JValue::Bool(full.into()),
                    ],
                )?
                .i()
            })
            .map_err(io::Error::other)?;
        if fd < 0 {
            return Err(io::Error::other("Android refused the tunnel configuration"));
        }
        // Android's Builder returns a nonblocking fd, detached for sole ownership here.
        // File owns the fd until AsyncFd deregisters and drops it.
        Ok(unsafe { AsyncFd::register(File::from_raw_fd(fd)) }?)
    }

    fn failed(&self) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            let _ = env.call_method(&self.java, "failed", "()V", &[]);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_bpvpn_android_Routes_start(
    mut env: JNIEnv,
    _: JClass,
    host: JObject,
    json: JString,
) -> i32 {
    let result = (|| -> Result<i32, Box<dyn std::error::Error>> {
        let mut slot = SESSION.lock().map_err(|_| "bridge unavailable")?;
        if slot.is_some() {
            return Err("bridge already running".into());
        }
        let json: String = env.get_string(&json)?.into();
        let request: Request = serde_json::from_str(&json)?;
        let iface = Interface {
            vm: env.get_java_vm()?,
            java: env.new_global_ref(host)?,
        };
        let (openconnect, bridge) = StdDatagram::pair()?;
        bridge.set_nonblocking(true)?;
        let (stop, stop_rx) = oneshot::channel();
        let (settings, settings_rx) = watch::channel(request);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let worker = std::thread::Builder::new()
            .name("vpn-packets".into())
            .spawn(move || {
                if rt
                    .block_on(run(&iface, bridge, settings_rx, stop_rx))
                    .is_err()
                {
                    iface.failed();
                }
            })?;
        *slot = Some(Session {
            stop,
            settings,
            worker,
        });
        Ok(openconnect.into_raw_fd())
    })();
    match result {
        Ok(fd) => fd,
        Err(e) => {
            let _ = env.throw_new("java/lang/IllegalStateException", e.to_string());
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_bpvpn_android_Routes_update(
    mut env: JNIEnv,
    _: JClass,
    json: JString,
) {
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let json: String = env.get_string(&json)?.into();
        let settings: Request = serde_json::from_str(&json)?;
        policy(&settings)?;
        let slot = SESSION.lock().map_err(|_| "bridge unavailable")?;
        let session = slot.as_ref().ok_or("bridge inactive")?;
        session.settings.send_modify(|r| {
            r.mode = settings.mode;
            r.campus = settings.campus;
            r.campus_domain = settings.campus_domain;
            r.include = settings.include;
            r.exclude = settings.exclude;
        });
        Ok(())
    })();
    if let Err(e) = result {
        let _ = env.throw_new("java/lang/IllegalStateException", e.to_string());
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_bpvpn_android_Routes_network(
    mut env: JNIEnv,
    _: JClass,
    json: JString,
) {
    let parsed = env
        .get_string(&json)
        .ok()
        .and_then(|json| serde_json::from_str::<Request>(&String::from(json)).ok());
    if let Some(link) = parsed
        && let Ok(slot) = SESSION.lock()
        && let Some(session) = slot.as_ref()
    {
        session.settings.send_if_modified(|r| {
            if r.network == link.network
                && r.protected == link.protected
                && r.direct_dns == link.direct_dns
            {
                return false;
            }
            r.network = link.network;
            r.protected = link.protected;
            r.direct_dns = link.direct_dns;
            true
        });
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_bpvpn_android_Routes_stop(_: JNIEnv, _: JClass) {
    let session = SESSION.lock().ok().and_then(|mut slot| slot.take());
    if let Some(session) = session {
        let _ = session.stop.send(());
        let _ = session.worker.join();
    }
}

fn virtual_dns(r: &Request) -> io::Result<IpAddr> {
    let candidates = if r.tunnel_v4 {
        ["198.18.0.53", "198.19.255.53", "192.0.2.53"]
    } else {
        ["fd00:706f:7374::53", "fd00:646e:7300::53", "2001:db8::53"]
    };
    candidates
        .into_iter()
        .filter_map(|s| s.parse().ok())
        .find(|ip| {
            !r.addresses.contains(ip)
                && !r.vpn_dns.contains(ip)
                && !r.transport.contains(ip)
                && !r
                    .protected
                    .iter()
                    .chain(&r.server_excludes)
                    .any(|net| net.contains(ip))
        })
        .ok_or_else(|| io::Error::other("virtual DNS address conflict"))
}

struct Resolver {
    policy: RoutingPolicy,
    vpn: Vec<SocketAddr>,
    direct: Vec<SocketAddr>,
    physical_network: u64,
    learn: mpsc::Sender<Claim>,
}

struct Claim {
    name: String,
    rule: String,
    action: RuleAction,
    addrs: Vec<(IpAddr, u32)>,
    applied: oneshot::Sender<bool>,
}

impl Resolver {
    async fn answer(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let request = Message::from_vec(wire).ok()?;
        let question = request.queries.first()?;
        let name = question.name().to_ascii();
        let matched = self.policy.match_domain(&name);
        let full = self.policy.mode == RoutingMode::Full;
        let via_vpn = full
            || matched
                .as_ref()
                .is_some_and(|m| m.action == RuleAction::Vpn);
        if name.trim_end_matches('.').eq_ignore_ascii_case(DOH_CANARY) {
            return error_response(wire, 3);
        }
        let (servers, network) = if via_vpn {
            (&self.vpn, 0)
        } else {
            (&self.direct, self.physical_network)
        };
        let reply = forward_on(wire, servers, network).await?;
        let message = Message::from_vec(&reply).ok()?;
        if message.metadata.message_type != MessageType::Response
            || message.queries != request.queries
        {
            return None;
        }
        if !full
            && let Some(m) = matched
            && message.metadata.response_code == ResponseCode::NoError
        {
            let addrs = resolve_chain(&name, &records(&message));
            if !addrs.is_empty() {
                let (applied, ack) = oneshot::channel();
                self.learn
                    .send(Claim {
                        name,
                        rule: m.rule_id,
                        action: m.action,
                        addrs,
                        applied,
                    })
                    .await
                    .ok()?;
                if !ack.await.ok()? {
                    return None;
                }
            }
        }
        Some(reply)
    }
}

async fn answer(wire: &[u8], resolver: &Resolver) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(10), resolver.answer(wire))
        .await
        .ok()
        .flatten()
        .or_else(|| error_response(wire, 2))
}

async fn serve_udp(socket: UdpSocket, resolver: watch::Receiver<Arc<Resolver>>, dns: IpAddr) {
    let (mut input, output) = socket.split();
    let output = Arc::new(tokio::sync::Mutex::new(output));
    let limit = Arc::new(Semaphore::new(64));
    while let Some((wire, client, dest)) = input.next().await {
        if dest != SocketAddr::new(dns, 53) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let version = resolver.borrow().clone();
        let config = resolver.clone();
        let output = output.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(mut reply) = answer(&wire, &version).await {
                if !Arc::ptr_eq(&version, &config.borrow()) {
                    return;
                }
                let limit =
                    Message::from_vec(&wire).map_or(512, |m| m.max_payload().min(1232) as usize);
                if reply.len() > limit {
                    let Some(truncated) = Message::from_vec(&reply)
                        .ok()
                        .and_then(|m| m.truncate().to_vec().ok())
                    else {
                        return;
                    };
                    reply = truncated;
                }
                let _ = output.lock().await.send((reply, dest, client)).await;
            }
        });
    }
}

async fn serve_tcp(
    mut listener: TcpListener,
    resolver: watch::Receiver<Arc<Resolver>>,
    dns: IpAddr,
) {
    let limit = Arc::new(Semaphore::new(32));
    while let Some((mut stream, _, dest)) = listener.next().await {
        if dest != SocketAddr::new(dns, 53) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let mut wire = vec![0; stream.read_u16().await? as usize];
                    stream.read_exact(&mut wire).await?;
                    let version = resolver.borrow().clone();
                    let reply = answer(&wire, &version)
                        .await
                        .ok_or_else(|| io::Error::other("invalid DNS"))?;
                    if !Arc::ptr_eq(&version, &resolver.borrow()) {
                        return Ok::<(), io::Error>(());
                    }
                    stream.write_u16(reply.len() as u16).await?;
                    stream.write_all(&reply).await?;
                }
            })
            .await;
        });
    }
}

fn dest(packet: &[u8]) -> Option<IpAddr> {
    use netstack_smoltcp::smoltcp::wire::{IpVersion, Ipv4Packet, Ipv6Packet};
    match IpVersion::of_packet(packet).ok()? {
        IpVersion::Ipv4 => Some(Ipv4Packet::new_checked(packet).ok()?.dst_addr().into()),
        IpVersion::Ipv6 => Some(Ipv6Packet::new_checked(packet).ok()?.dst_addr().into()),
    }
}

fn dns_transport(frame: &[u8]) -> bool {
    use netstack_smoltcp::smoltcp::wire::{
        IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket,
    };
    let (protocol, payload) = match IpVersion::of_packet(frame) {
        Ok(IpVersion::Ipv4) => {
            let Ok(ip) = Ipv4Packet::new_checked(frame) else {
                return false;
            };
            if ip.frag_offset() != 0 || ip.more_frags() {
                return false;
            }
            (ip.next_header(), ip.payload())
        }
        Ok(IpVersion::Ipv6) => {
            let Ok(ip) = Ipv6Packet::new_checked(frame) else {
                return false;
            };
            (ip.next_header(), ip.payload())
        }
        _ => return false,
    };
    match protocol {
        IpProtocol::Udp => UdpPacket::new_checked(payload).is_ok_and(|udp| udp.dst_port() == 53),
        IpProtocol::Tcp => TcpPacket::new_checked(payload).is_ok_and(|tcp| tcp.dst_port() == 53),
        _ => false,
    }
}

async fn read_tun(fd: &AsyncFd<File>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut ready = fd.readable().await?;
        if let Ok(result) = ready.try_io(|f| f.get_ref().read(buf)) {
            return result;
        }
    }
}

// Packet devices cannot accept partial frames. Drop on backpressure just as
// the kernel would when an interface queue fills, never block DNS or teardown.
fn write_tun(fd: &AsyncFd<File>, packet: &[u8]) -> io::Result<()> {
    match fd.get_ref().write(packet) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
    }
}

fn resolver(r: &Request, learn: &mpsc::Sender<Claim>) -> io::Result<Arc<Resolver>> {
    let policy = policy(r).map_err(io::Error::other)?;
    let plan = plan_routes(&policy, &r.input());
    Ok(Arc::new(Resolver {
        policy,
        vpn: r
            .vpn_dns
            .iter()
            .filter(|ip| plan.routes_through_tunnel(**ip))
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect(),
        direct: r.direct_dns.clone(),
        physical_network: r.network,
        learn: learn.clone(),
    }))
}

fn prefixes(r: &Request, policy: &RoutingPolicy, learned: &DynamicRoutes) -> Vec<IpNet> {
    let mut input = r.input();
    input.learned = learned.effective();
    plan_routes(policy, &input).tunnel
}

async fn run(
    iface: &Interface,
    bridge: StdDatagram,
    mut settings: watch::Receiver<Request>,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    let peer = UnixDatagram::from_std(bridge)?;
    let mut r = settings.borrow().clone();
    let dns = virtual_dns(&r)?;
    let (learn, mut claims) = mpsc::channel(64);
    let mut current = resolver(&r, &learn)?;
    let (config, rx) = watch::channel(current.clone());
    let mut learned = DynamicRoutes::new();
    let mut routes = prefixes(&r, &current.policy, &learned);
    let mut tun = iface.install(&routes, dns, r.mode == RoutingMode::Full)?;
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_udp(true)
        .enable_tcp(true)
        .mtu(r.mtu.clamp(1280, 65535))
        .tcp_recv_buffer_size(65536)
        .tcp_send_buffer_size(65536)
        .build()?;
    tokio::spawn(runner.expect("TCP enabled"));
    tokio::spawn(serve_udp(udp.expect("UDP enabled"), rx.clone(), dns));
    tokio::spawn(serve_tcp(tcp.expect("TCP enabled"), rx, dns));
    let (mut stack_in, mut stack_out) = stack.split();
    let mut out = vec![0; 65535];
    let mut incoming = vec![0; 65535];
    let mut expire = tokio::time::interval(Duration::from_secs(5));
    loop {
        let mut ack = None;
        let old_mode = r.mode;
        tokio::select! {
            _ = &mut stop => return Ok(()),
            ready = settings.changed() => {
                ready.map_err(io::Error::other)?;
                r = settings.borrow_and_update().clone();
                current = resolver(&r, &learn)?;
                learned.reclassify(&current.policy);
                config.send_replace(current.clone());
            }
            Some(claim) = claims.recv() => {
                if current.policy.mode == RoutingMode::Full || !current.policy.match_domain(&claim.name)
                    .is_some_and(|m| m.rule_id == claim.rule && m.action == claim.action) {
                    let _ = claim.applied.send(false);
                    continue;
                }
                if claim.action == RuleAction::Vpn && claim.addrs.iter().any(|(ip,_)| if ip.is_ipv4() { !r.tunnel_v4 } else { !r.tunnel_v6 }) {
                    let _ = claim.applied.send(false);
                    continue;
                }
                let changed = learned.record(&claim.name, &claim.rule, claim.action, &claim.addrs, Instant::now());
                if !changed { let _ = claim.applied.send(true); continue; }
                ack = Some(claim.applied);
            }
            _ = expire.tick() => { if !learned.expire(Instant::now()) { continue; } }
            n = read_tun(&tun, &mut out) => {
                let packet = &out[..n?];
                if packet.is_empty() { return Err(io::Error::other("TUN closed")); }
                if dest(packet) == Some(dns) {
                    if !dns_transport(packet) { continue; }
                    // A saturated DNS queue must not stall tunnel traffic or prevent cancellation.
                    if let Some(result) = stack_in.send(packet.to_vec()).now_or_never() { result?; }
                } else if let Err(e) = peer.try_send(packet) && e.kind() != io::ErrorKind::WouldBlock { return Err(e); }
                continue;
            }
            n = peer.recv(&mut incoming) => { write_tun(&tun, &incoming[..n?])?; continue; }
            Some(packet) = stack_out.next() => { write_tun(&tun, &packet?)?; continue; }
        }
        let new_routes = prefixes(&r, &current.policy, &learned);
        if new_routes != routes || r.mode != old_mode {
            tun = iface.install(&new_routes, dns, r.mode == RoutingMode::Full)?;
            routes = new_routes;
        }
        if let Some(ack) = ack {
            let _ = ack.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{
        Name, RData, Record, RecordType,
        rdata::{A, CNAME},
    };

    #[tokio::test]
    async fn dns_waits_for_cname_route_installation() {
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = dns.local_addr().unwrap();
        let name = Name::from_ascii("lab.postech.ac.kr.").unwrap();
        let alias = Name::from_ascii("edge.example.").unwrap();
        let mut query = Message::query();
        query.add_query(Query::query(name.clone(), RecordType::A));
        let wire = query.to_vec().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0; 2048];
            let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
            let mut response = Message::from_vec(&buf[..n]).unwrap();
            response.metadata.message_type = MessageType::Response;
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::CNAME(CNAME(alias.clone())),
            ));
            response.add_answer(Record::from_rdata(
                alias,
                300,
                RData::A(A::new(192, 0, 2, 1)),
            ));
            dns.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let (learn, mut claims) = mpsc::channel(1);
        let request = Request {
            campus_domain: true,
            tunnel_v4: true,
            ..Default::default()
        };
        let policy = policy(&request).unwrap();
        let resolver = Resolver {
            policy: policy.clone(),
            vpn: vec![addr],
            direct: vec![],
            physical_network: 0,
            learn,
        };
        let client = tokio::spawn(async move { resolver.answer(&wire).await });
        let claim = tokio::time::timeout(Duration::from_secs(2), claims.recv())
            .await
            .unwrap()
            .unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(claim.addrs, vec![(ip, 60)]);
        assert!(!client.is_finished());
        let mut learned = DynamicRoutes::new();
        learned.record(
            &claim.name,
            &claim.rule,
            claim.action,
            &claim.addrs,
            Instant::now(),
        );
        assert!(
            prefixes(&request, &policy, &learned)
                .iter()
                .any(|n| n.contains(&ip))
        );
        claim.applied.send(true).unwrap();
        assert!(client.await.unwrap().is_some());
        upstream.await.unwrap();
    }
}
