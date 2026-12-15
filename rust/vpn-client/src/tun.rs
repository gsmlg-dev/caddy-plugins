use crate::{engine::Engine, transport::PacketTunnel};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use gsmlg_vpn_protocol::{Flow, Reply, parse_ip, rewrite_addresses};
use gsmlg_vpn_rules::Metadata;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

/// Packet interface suitable for Linux TUN or an embedded platform VPN extension.
/// A cancelled read or write must release its wait immediately.
#[async_trait::async_trait]
pub trait PacketDevice: Send + Sync {
    async fn read_packet(&self) -> Result<Bytes>;
    async fn write_packet(&self, packet: &[u8]) -> Result<()>;
    async fn reconfigure(
        &self,
        _previous: &crate::config::Tun,
        _next: &crate::config::Tun,
    ) -> Result<()> {
        bail!("packet device does not support changing negotiated configuration")
    }
}

/// A bounded packet device pair for integration tests and mobile VPN embedders.
pub fn memory_pair(capacity: usize) -> (Arc<dyn PacketDevice>, Arc<dyn PacketDevice>) {
    let (a, ar) = mpsc::channel(capacity.max(1));
    let (b, br) = mpsc::channel(capacity.max(1));
    (
        Arc::new(Memory {
            send: a,
            receive: Mutex::new(br),
        }),
        Arc::new(Memory {
            send: b,
            receive: Mutex::new(ar),
        }),
    )
}
struct Memory {
    send: mpsc::Sender<Bytes>,
    receive: Mutex<mpsc::Receiver<Bytes>>,
}
#[async_trait::async_trait]
impl PacketDevice for Memory {
    async fn read_packet(&self) -> Result<Bytes> {
        self.receive
            .lock()
            .await
            .recv()
            .await
            .context("packet device closed")
    }
    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.send
            .send(Bytes::copy_from_slice(packet))
            .await
            .context("packet device closed")
    }
}

#[cfg(target_os = "linux")]
pub async fn run(engine: Arc<Engine>) -> Result<()> {
    let mut config = engine
        .config
        .tun
        .clone()
        .context("missing TUN configuration")?;
    let (name, remote) = engine.select_ip(&engine.config.default_outbound).await?;
    let remote = remote.context(
        "TUN default outbound must select a VPN endpoint for primary address assignment",
    )?;
    let primary = tokio::time::timeout(
        Duration::from_secs(15),
        open_ip(&engine, &name, &*remote, config.mtu),
    )
    .await
    .context("primary IP association timeout")??;
    if primary.info.mtu != 1280 {
        bail!("peer did not assign the v1 MTU 1280 profile");
    }
    config = effective_config(&config, &primary.info, &engine.config.outbounds[&name])?;
    let direct = if let Some(cfg) = &engine.config.direct_device {
        Some(crate::platform::Device::open(cfg).await? as Arc<dyn PacketDevice>)
    } else {
        None
    };
    let device = crate::platform::Device::open(&config).await?;
    tracing::info!(device=%config.name,protocol=primary.protocol,outbound=%name,"TUN ready");
    route_configured(engine, device, name, primary, direct, Some(config)).await
}
#[cfg(not(target_os = "linux"))]
pub async fn run(_engine: Arc<Engine>) -> Result<()> {
    bail!(
        "built-in TUN setup is Linux-only; embed tun::route with a platform PacketDevice for this OS"
    )
}

fn effective_config(
    local: &crate::config::Tun,
    info: &Reply,
    outbound: &crate::config::Outbound,
) -> Result<crate::config::Tun> {
    let mut config = local.clone();
    let capability = |name: &str| info.capabilities.iter().any(|value| value == name);
    if capability("dhcpv4") {
        let lease: ipnet::IpNet = info
            .addresses
            .first()
            .context("DHCP peer assigned no IPv4 address")?
            .parse()?;
        if !lease.addr().is_ipv4() || lease.prefix_len() != 32 {
            bail!("DHCP peer must assign an individual IPv4 /32 first");
        }
        if let IpAddr::V4(address) = lease.addr()
            && (address.is_unspecified()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_broadcast())
        {
            bail!("DHCP peer assigned an invalid client address");
        }
        for local in &config.addresses {
            let local: ipnet::IpNet = local.parse()?;
            if local.addr().is_ipv4() && local.addr() != lease.addr() {
                bail!("explicit TUN IPv4 address conflicts with DHCP lease");
            }
        }
        if !config.addresses.is_empty()
            && !config.addresses.iter().any(|value| {
                value
                    .parse::<ipnet::IpNet>()
                    .is_ok_and(|prefix| prefix.addr().is_ipv4())
            })
        {
            config.addresses.insert(0, lease.to_string());
        }
    }
    if config.addresses.is_empty() {
        config.addresses = info.addresses.clone();
    }
    if config.addresses.is_empty() {
        bail!("VPN peer assigned no IP addresses");
    }
    if config.routes.is_empty() {
        if capability("dhcp-routes") {
            let outer = outbound
                .address
                .parse::<std::net::SocketAddr>()
                .ok()
                .map(|addr| addr.ip());
            for raw in &info.routes {
                let route: ipnet::IpNet = raw.parse()?;
                if route.prefix_len() == 0
                    || outer.is_none()
                    || outer.is_some_and(|ip| route.contains(&ip))
                {
                    bail!("DHCP route would replace the default or VPN outer path");
                }
            }
        }
        config.routes = info.routes.clone();
    }
    if config.dns.is_empty() && !capability("dhcp-dns") {
        config.dns = info.dns.clone();
    }
    Ok(config)
}

struct Session {
    send: mpsc::Sender<Bytes>,
    addresses: Vec<String>,
    generation: u64,
    lease_ipv4: Option<IpAddr>,
    quic_connection: Option<quinn::Connection>,
    _events: Option<crate::events::Session>,
    _discovery: Option<crate::transport::TaskGuard>,
}
impl Drop for Session {
    fn drop(&mut self) {
        drop(self._discovery.take());
        if let Some(mut events) = self._events.take() {
            let cause = self
                .quic_connection
                .as_ref()
                .and_then(|connection| connection.close_reason());
            events.disconnect(crate::transport::quic_disconnect_reason(cause.as_ref()));
        }
    }
}
struct Binding {
    outbound: String,
    source: IpAddr,
    reverse: Flow,
    last: Instant,
}
enum Incoming {
    Packet(String, u64, Bytes),
    Closed(String, u64),
}

/// Route full L3 packets. The device boundary is independent of Linux and Caddy.
/// Rules choose an outbound once per flow; retransmissions retain that choice.
pub async fn route(
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    primary_name: String,
    primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
) -> Result<()> {
    route_configured(engine, device, primary_name, primary, direct, None).await
}

async fn route_configured(
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    primary_name: String,
    mut primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
    mut effective: Option<crate::config::Tun>,
) -> Result<()> {
    let primary_outbound = primary_name.clone();
    let discovery = start_discovery(&engine, &primary_name, &mut primary).await?;
    let event = session_events(&engine, &primary_name, &primary).await?;
    let mut sessions: HashMap<String, Session> = HashMap::new();
    let mut tasks = JoinSet::new();
    let (incoming, mut receive) = mpsc::channel(512);
    let mut generation = 1;
    attach(
        &mut sessions,
        &mut tasks,
        &incoming,
        primary_name,
        primary,
        generation,
        event,
        discovery,
    );
    if let Some(direct) = direct {
        generation += 1;
        let config = engine
            .config
            .direct_device
            .as_ref()
            .context("DIRECT packet backend requires direct_device configuration")?;
        attach(
            &mut sessions,
            &mut tasks,
            &incoming,
            "direct".into(),
            device_tunnel(direct, config.mtu, config.addresses.clone()),
            generation,
            None,
            None,
        );
    }
    let mut flows: HashMap<Flow, Binding> = HashMap::new();
    let mut reverse: HashMap<(String, Flow), Flow> = HashMap::new();
    let mut pending_dns = PendingDns::default();
    let mut expire = tokio::time::interval(Duration::from_secs(30));
    expire.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            packet=device.read_packet()=>{
                let packet=packet?;if packet.len()>1280{tracing::debug!(size=packet.len(),"dropping packet above negotiated TUN MTU");continue;}
                let Ok(parsed)=parse_ip(&packet)else{continue};if parsed.fragmented{continue;}let key=parsed.flow.clone();let now=Instant::now();
                if !flows.contains_key(&key){
                    if flows.len()>=8192{expire_flows(&mut flows,&mut reverse,now);if flows.len()>=8192{continue;}}
                    let mut meta=Metadata{src_ip:key.src.to_string(),dst_ip:key.dst.to_string(),src_port:key.src_port,dst_port:key.dst_port,network:parsed.network.into(),inbound:"tun".into(),..Default::default()};
                    meta.domain=engine.domain_for(key.dst,now);
                    if key.protocol==17&&key.dst_port==53&& let Some(message)=dns_message(&packet,&parsed)&& let Some(question)=message.queries().first(){meta.domain=question.name().to_utf8().trim_end_matches('.').to_ascii_lowercase();}
                    let decision=engine.policy.decide(&meta);let selection=engine.select_ip(&decision.outbound).await;let Ok((name,remote))=selection else{continue};
                    if sessions.get(&name).is_some_and(|session|session.send.is_closed()) {
                        sessions.remove(&name);flows.retain(|_,binding|binding.outbound!=name);reverse.retain(|(outbound,_),_|outbound!=&name);pending_dns.requests.retain(|(flow,_),_|flows.contains_key(flow));
                    }
                    if !sessions.contains_key(&name){
                        let Some(remote)=remote else{continue};
                        let association=tokio::time::timeout(Duration::from_secs(15),open_ip(&engine,&name,&*remote,1280)).await;
                        let Ok(Ok(mut tunnel))=association else{continue};
                        if name==primary_outbound && let Some(previous)=effective.as_ref() {
                            let next=effective_config(engine.config.tun.as_ref().context("missing TUN configuration")?, &tunnel.info, &engine.config.outbounds[&name])?;
                            if previous.addresses!=next.addresses || previous.routes!=next.routes || previous.dns!=next.dns {
                                device.reconfigure(previous,&next).await.context("replace negotiated TUN configuration")?;
                                effective=Some(next);
                            }
                        }
                        let discovery=start_discovery(&engine,&name,&mut tunnel).await?;
                        let event=session_events(&engine,&name,&tunnel).await?;
                        generation+=1;attach(&mut sessions,&mut tasks,&incoming,name.clone(),tunnel,generation,event,discovery);
                    }
                    let session=&sessions[&name];
                    if name==primary_outbound && key.src.is_ipv4() && session.lease_ipv4.is_some_and(|lease|lease!=key.src){continue;}
                    let source=if name=="direct"{key.src}else{let Ok(source)=assigned_source(&session.addresses,key.src)else{continue};source};
                    let reverse_key=Flow{src:key.dst,dst:source,src_port:key.dst_port,dst_port:key.src_port,protocol:key.protocol};
                    if reverse.contains_key(&(name.clone(),reverse_key.clone())){continue;}
                    reverse.insert((name.clone(),reverse_key.clone()),key.clone());flows.insert(key.clone(),Binding{outbound:name,source,reverse:reverse_key,last:now});
                }
                let binding=flows.get_mut(&key).unwrap();binding.last=now;
                let Ok(packet)=rewrite_addresses(&packet,Some(binding.source),None)else{continue};
                let query=if key.protocol==17&&key.dst_port==53{dns_message(&packet,&parsed)}else{None};
                if let Some(session)=sessions.get(&binding.outbound)&& session.send.try_send(Bytes::from(packet)).is_ok()&& let Some(query)=query{pending_dns.record(key,&query,now);}
            },
            packet=receive.recv()=>match packet{
                Some(Incoming::Packet(name,id,packet))=>{
                    let Some((outbound,session))=sessions.get_key_value(&name).filter(|(_,s)|s.generation==id)else{continue};
                    if packet.len()>1280{continue;}
                    let Ok(parsed)=parse_ip(&packet)else{continue};if parsed.fragmented{continue;}
                    let key=match gsmlg_vpn_protocol::icmp_quoted_packet(&packet){Ok(Some(quoted))=>Flow{src:quoted.flow.dst,dst:quoted.flow.src,src_port:quoted.flow.dst_port,dst_port:quoted.flow.src_port,protocol:quoted.flow.protocol},Ok(None)=>parsed.flow.clone(),Err(_)=>continue};
                    let Some(original)=reverse.get(&(name,key))else{
                        if allow_peer_ping(&engine.config, outbound, session, &parsed, &packet){
                            device.write_packet(&packet).await?;
                        }
                        continue;
                    };
                    let Some(binding)=flows.get_mut(original)else{continue};binding.last=Instant::now();
                    let Ok(packet)=rewrite_addresses(&packet,None,Some(original.src))else{continue};
                    let Ok(restored)=parse_ip(&packet)else{continue};
                    if restored.flow.protocol==17&&restored.flow.src_port==53&&restored.flow.src==original.dst&&restored.flow.dst==original.src&&restored.flow.dst_port==original.src_port&& let Some(message)=dns_message(&packet,&restored)&& pending_dns.accept(original,&message,Instant::now()){crate::dns::remember_answers(&engine,&message);}
                    device.write_packet(&packet).await?;
                },
                Some(Incoming::Closed(name,id))=>{
                    if sessions.get(&name).is_some_and(|s|s.generation==id){sessions.remove(&name);flows.retain(|_,b|b.outbound!=name);reverse.retain(|(outbound,_),_|outbound!=&name);pending_dns.requests.retain(|(flow,_),_|flows.contains_key(flow));tracing::warn!(outbound=%name,"IP association closed; subsequent flows may reconnect");}
                },None=>bail!("all packet associations closed"),
            },
            _=expire.tick()=>{let now=Instant::now();expire_flows(&mut flows,&mut reverse,now);pending_dns.requests.retain(|_,request|request.expires>now);},
            _=tasks.join_next(),if !tasks.is_empty()=>{},
        }
    }
}
fn allow_peer_ping(
    config: &crate::config::Config,
    outbound: &str,
    session: &Session,
    parsed: &gsmlg_vpn_protocol::Packet,
    packet: &[u8],
) -> bool {
    if config
        .outbounds
        .get(outbound)
        .and_then(|o| o.allow_ping_from)
        != Some(parsed.flow.src)
        || session.send.is_closed()
        || parsed.fragmented
    {
        return false;
    }
    let dst = parsed.flow.dst;
    let (echo, bits) = match (dst, parsed.header_len, parsed.flow.protocol) {
        (IpAddr::V4(_), 20, 1) => (8, 32),
        (IpAddr::V6(_), 40, 58) => (128, 128),
        _ => return false,
    };
    let payload = &packet[parsed.header_len..];
    // A local subnet or a delegated prefix alone must never authorize a host.
    payload.len() >= 8
        && payload[..2] == [echo, 0]
        && config.tun.as_ref().is_some_and(|tun| {
            tun.addresses.iter().any(|addr| {
                addr.parse::<ipnet::IpNet>()
                    .is_ok_and(|net| net.addr() == dst)
            })
        })
        && session.addresses.iter().any(|addr| {
            addr.parse::<ipnet::IpNet>()
                .is_ok_and(|net| net.addr() == dst && net.prefix_len() == bits)
        })
}
fn dns_message(
    packet: &[u8],
    parsed: &gsmlg_vpn_protocol::Packet,
) -> Option<hickory_proto::op::Message> {
    let payload = packet.get(parsed.header_len..)?;
    if payload.len() < 8 || u16::from_be_bytes([payload[4], payload[5]]) as usize != payload.len() {
        return None;
    }
    hickory_proto::op::Message::from_vec(&payload[8..]).ok()
}
#[derive(Default)]
struct PendingDns {
    requests: HashMap<(Flow, u16), PendingQuery>,
}
struct PendingQuery {
    questions: Vec<hickory_proto::op::Query>,
    opcode: hickory_proto::op::OpCode,
    expires: Instant,
}
impl PendingDns {
    fn record(&mut self, flow: Flow, message: &hickory_proto::op::Message, now: Instant) {
        if message.message_type() != hickory_proto::op::MessageType::Query
            || message.queries().is_empty()
        {
            return;
        }
        let key = (flow, message.id());
        if self.requests.len() >= 4096 && !self.requests.contains_key(&key) {
            self.requests.retain(|_, query| query.expires > now);
            if self.requests.len() >= 4096 {
                return;
            }
        }
        self.requests.insert(
            key,
            PendingQuery {
                questions: message.queries().to_vec(),
                opcode: message.op_code(),
                expires: now + Duration::from_secs(30),
            },
        );
    }
    fn accept(&mut self, flow: &Flow, message: &hickory_proto::op::Message, now: Instant) -> bool {
        let key = (flow.clone(), message.id());
        let Some(query) = self.requests.get(&key) else {
            return false;
        };
        if query.expires <= now
            || message.message_type() != hickory_proto::op::MessageType::Response
            || query.opcode != message.op_code()
            || query.questions != message.queries()
        {
            return false;
        }
        self.requests.remove(&key);
        true
    }
}
async fn open_ip(
    engine: &Engine,
    name: &str,
    remote: &dyn crate::transport::Remote,
    mtu: u32,
) -> Result<PacketTunnel> {
    if let Some(mdns) = engine
        .config
        .outbounds
        .get(name)
        .and_then(|outbound| outbound.mdns.as_ref())
    {
        remote.ip_with_discovery(mtu, &mdns.offer()?).await
    } else {
        remote.ip(mtu).await
    }
}
async fn start_discovery(
    engine: &Engine,
    name: &str,
    tunnel: &mut PacketTunnel,
) -> Result<Option<crate::transport::TaskGuard>> {
    let Some(config) = engine
        .config
        .outbounds
        .get(name)
        .and_then(|outbound| outbound.mdns.as_ref())
    else {
        return Ok(None);
    };
    let Some(selection) = crate::mdns::Selection::accepted(config, &tunnel.info.capabilities)?
    else {
        return Ok(None);
    };
    let channel = tunnel
        .discovery
        .take()
        .context("selected mDNS channel is missing")?;
    Ok(Some(crate::mdns::start(config, selection, channel).await?))
}

async fn session_events(
    engine: &Engine,
    name: &str,
    tunnel: &PacketTunnel,
) -> Result<Option<crate::events::Session>> {
    let Some(config) = engine.config.outbounds.get(name) else {
        return Ok(None);
    };
    let interface = engine
        .config
        .tun
        .as_ref()
        .map(|tun| tun.name.clone())
        .unwrap_or_default();
    let client_ip = tunnel
        .info
        .addresses
        .first()
        .and_then(|value| value.parse::<ipnet::IpNet>().ok())
        .map(|prefix| prefix.addr().to_string())
        .unwrap_or_default();
    engine
        .events
        .connect(
            name,
            config,
            crate::events::Metadata {
                session_id: tunnel.info.session_id.clone(),
                interface,
                client_ip,
                remote_addr: tunnel.remote_addr.clone(),
                protocol: tunnel.protocol.into(),
            },
        )
        .await
}

fn attach(
    sessions: &mut HashMap<String, Session>,
    tasks: &mut JoinSet<()>,
    incoming: &mpsc::Sender<Incoming>,
    name: String,
    mut tunnel: PacketTunnel,
    generation: u64,
    events: Option<crate::events::Session>,
    discovery: Option<crate::transport::TaskGuard>,
) {
    sessions.insert(
        name.clone(),
        Session {
            send: tunnel.send.clone(),
            addresses: tunnel.info.addresses.clone(),
            generation,
            lease_ipv4: if tunnel
                .info
                .capabilities
                .iter()
                .any(|value| value == "dhcpv4")
            {
                tunnel
                    .info
                    .addresses
                    .first()
                    .and_then(|value| value.parse::<ipnet::IpNet>().ok())
                    .map(|prefix| prefix.addr())
            } else {
                None
            },
            quic_connection: tunnel.quic_connection.clone(),
            _events: events,
            _discovery: discovery,
        },
    );
    let incoming = incoming.clone();
    tasks.spawn(async move {
        let mut last_data = Instant::now();
        while let Some(packet) = tunnel.receive.recv().await {
            last_data = Instant::now();
            if incoming
                .send(Incoming::Packet(name.clone(), generation, packet))
                .await
                .is_err()
            {
                return;
            }
        }
        let cause = tunnel.quic_connection.as_ref().and_then(|connection| connection.close_reason());
        if let Some(elapsed) = crate::transport::quic_timeout_elapsed(cause.as_ref(), last_data, Instant::now()) {
            tracing::warn!(outbound=%name,protocol=tunnel.protocol,session_id=%tunnel.info.session_id,last_data_elapsed_ms=elapsed.as_millis() as u64,"VPN transport timeout confirmed");
        }
        let _ = incoming.send(Incoming::Closed(name, generation)).await;
    });
}
fn assigned_source(addresses: &[String], original: IpAddr) -> Result<IpAddr> {
    let mut candidate = None;
    for address in addresses {
        let net: ipnet::IpNet = address.parse()?;
        let ip = net.addr();
        if ip.is_ipv4() == original.is_ipv4() {
            if net.contains(&original) {
                return Ok(original);
            }
            if net.prefix_len() == if ip.is_ipv4() { 32 } else { 128 } {
                candidate.get_or_insert(ip);
            }
        }
    }
    candidate.context("outbound did not assign an address for this IP family")
}
fn expire_flows(
    flows: &mut HashMap<Flow, Binding>,
    reverse: &mut HashMap<(String, Flow), Flow>,
    now: Instant,
) {
    flows.retain(|key, binding| {
        let keep = now.duration_since(binding.last)
            < Duration::from_secs(if key.protocol == 17 { 60 } else { 300 });
        if !keep {
            reverse.remove(&(binding.outbound.clone(), binding.reverse.clone()));
        }
        keep
    });
}
fn device_tunnel(device: Arc<dyn PacketDevice>, mtu: u32, addresses: Vec<String>) -> PacketTunnel {
    let (tx, mut outgoing) = mpsc::channel::<Bytes>(256);
    let (incoming, rx) = mpsc::channel(256);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {packet=outgoing.recv()=>match packet{Some(packet)=>if device.write_packet(&packet).await.is_err(){break},None=>break},packet=device.read_packet()=>match packet{Ok(packet)=>{let _=incoming.try_send(packet);},Err(_)=>break}}
        }
    });
    PacketTunnel::new(
        tx,
        rx,
        Reply {
            version: 1,
            status: "ok".into(),
            mtu,
            addresses,
            ..Default::default()
        },
        "direct-device",
        vec![task],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{Remote, Stream, TaskGuard};

    fn ping_config(peer: &str) -> Result<crate::config::Config> {
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":"127.0.0.1:443","server_name":"vpn.test","token":"test","allow_ping_from":peer}},
            "default_outbound":"edge",
            "tun":{"name":"vpn0","addresses":["10.77.0.2/24","fd00::2/64"]}
        }))?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn leased_configuration_rejects_static_conflicts_and_outer_routes() -> Result<()> {
        let cfg = ping_config("10.77.0.1")?;
        let mut info = Reply {
            version: 1,
            status: "ok".into(),
            mtu: 1280,
            addresses: vec!["10.77.0.3/32".into()],
            capabilities: vec!["dhcpv4".into()],
            ..Default::default()
        };
        assert!(
            effective_config(cfg.tun.as_ref().unwrap(), &info, &cfg.outbounds["edge"]).is_err()
        );
        let mut local = cfg.tun.clone().unwrap();
        local.addresses.clear();
        local.addresses = vec!["fd00::2/64".into()];
        assert_eq!(
            effective_config(&local, &info, &cfg.outbounds["edge"])?.addresses,
            ["10.77.0.3/32", "fd00::2/64"]
        );
        local.addresses.clear();
        for invalid in [
            "0.0.0.0/32",
            "224.0.0.1/32",
            "127.0.0.1/32",
            "169.254.1.1/32",
            "10.77.0.0/24",
        ] {
            info.addresses = vec![invalid.into()];
            assert!(effective_config(&local, &info, &cfg.outbounds["edge"]).is_err());
        }
        info.addresses = vec!["10.77.0.3/32".into()];
        info.dns = vec!["192.0.2.53".into()];
        info.capabilities.push("dhcp-dns".into());
        assert!(
            effective_config(&local, &info, &cfg.outbounds["edge"])?
                .dns
                .is_empty()
        );
        info.routes = vec!["0.0.0.0/0".into()];
        info.capabilities.push("dhcp-routes".into());
        assert!(effective_config(&local, &info, &cfg.outbounds["edge"]).is_err());
        info.routes = vec!["127.0.0.0/8".into()];
        assert!(effective_config(&local, &info, &cfg.outbounds["edge"]).is_err());
        info.routes = vec!["192.0.2.0/24".into()];
        assert_eq!(
            effective_config(&local, &info, &cfg.outbounds["edge"])?.addresses,
            ["10.77.0.3/32"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn reconnect_updates_primary_device_before_forwarding_new_lease() -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ChangingDevice {
            inner: Arc<dyn PacketDevice>,
            changed: Arc<AtomicBool>,
        }
        #[async_trait::async_trait]
        impl PacketDevice for ChangingDevice {
            async fn read_packet(&self) -> Result<Bytes> {
                self.inner.read_packet().await
            }
            async fn write_packet(&self, packet: &[u8]) -> Result<()> {
                self.inner.write_packet(packet).await
            }
            async fn reconfigure(
                &self,
                previous: &crate::config::Tun,
                next: &crate::config::Tun,
            ) -> Result<()> {
                assert_eq!(previous.addresses, ["10.77.0.2/32"]);
                assert_eq!(next.addresses, ["10.77.0.3/32"]);
                self.changed.store(true, Ordering::SeqCst);
                Ok(())
            }
        }
        struct LeaseRemote {
            changed: Arc<AtomicBool>,
            forwarded: mpsc::Sender<Bytes>,
        }
        #[async_trait::async_trait]
        impl Remote for LeaseRemote {
            fn protocol(&self) -> &'static str {
                "memory"
            }
            fn closed(&self) -> bool {
                false
            }
            async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
                let (tx, mut outgoing) = mpsc::channel::<Bytes>(8);
                let (incoming, receive) = mpsc::channel(8);
                let changed = self.changed.clone();
                let forwarded = self.forwarded.clone();
                let task = tokio::spawn(async move {
                    let _incoming = incoming;
                    while let Some(packet) = outgoing.recv().await {
                        assert!(
                            changed.load(Ordering::SeqCst),
                            "forwarded before replacing leased address"
                        );
                        let _ = forwarded.send(packet).await;
                    }
                });
                Ok(PacketTunnel::new(
                    tx,
                    receive,
                    Reply {
                        version: 1,
                        status: "ok".into(),
                        mtu: 1280,
                        addresses: vec!["10.77.0.3/32".into()],
                        capabilities: vec!["dhcpv4".into()],
                        ..Default::default()
                    },
                    "memory",
                    vec![task],
                ))
            }
            async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
                unreachable!()
            }
            async fn tcp(&self, _target: &str) -> Result<Stream> {
                unreachable!()
            }
        }
        let mut cfg = ping_config("10.77.0.1")?;
        cfg.tun.as_mut().unwrap().addresses.clear();
        cfg.tun.as_mut().unwrap().configure = true;
        let initial = Reply {
            version: 1,
            status: "ok".into(),
            mtu: 1280,
            addresses: vec!["10.77.0.2/32".into()],
            capabilities: vec!["dhcpv4".into()],
            ..Default::default()
        };
        let effective =
            effective_config(cfg.tun.as_ref().unwrap(), &initial, &cfg.outbounds["edge"])?;
        let engine = Engine::new(cfg)?;
        let changed = Arc::new(AtomicBool::new(false));
        let (forwarded, mut packets) = mpsc::channel(8);
        engine
            .inject_remote(
                "edge",
                Arc::new(LeaseRemote {
                    changed: changed.clone(),
                    forwarded,
                }),
            )
            .await;
        let (device, host) = memory_pair(8);
        let device = Arc::new(ChangingDevice {
            inner: device,
            changed: changed.clone(),
        });
        let (send, _outgoing) = mpsc::channel(8);
        let (close, receive) = mpsc::channel(8);
        let primary = PacketTunnel::new(send, receive, initial, "memory", vec![]);
        let task = tokio::spawn(route_configured(
            engine.clone(),
            device,
            "edge".into(),
            primary,
            None,
            Some(effective),
        ));
        drop(close);
        drop(_outgoing);
        let packet = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 77, 0, 2, 192, 0, 2, 7, 0x9c, 0x40, 0,
            53, 0, 8, 0, 0,
        ];
        host.write_packet(&packet).await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !changed.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let mut packet = packet;
        packet[15] = 3;
        packet[21] = 0x41;
        host.write_packet(&packet).await?;
        let received = tokio::time::timeout(Duration::from_secs(2), packets.recv())
            .await?
            .context("new lease did not forward")?;
        assert!(changed.load(Ordering::SeqCst));
        assert_eq!(parse_ip(&received)?.flow.src_port, 40001);
        assert_eq!(
            parse_ip(&received)?.flow.src,
            "10.77.0.3".parse::<IpAddr>()?
        );
        task.abort();
        let _ = task.await;
        Ok(())
    }

    #[tokio::test]
    async fn denied_ip_retries_never_promote_direct() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Denied(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl Remote for Denied {
            fn protocol(&self) -> &'static str {
                "memory"
            }
            fn closed(&self) -> bool {
                false
            }
            async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
                self.0.fetch_add(1, Ordering::SeqCst);
                bail!("VPN denied lease_unavailable");
            }
            async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
                unreachable!()
            }
            async fn tcp(&self, _target: &str) -> Result<Stream> {
                unreachable!()
            }
        }
        let mut cfg = ping_config("10.77.0.1")?;
        cfg.groups.insert(
            "auto".into(),
            crate::config::Group {
                kind: "fallback".into(),
                members: vec!["edge".into(), "direct".into()],
                selected: String::new(),
                interval_seconds: 30,
                url: String::new(),
            },
        );
        cfg.default_outbound = "auto".into();
        let mut direct = cfg.tun.clone().unwrap();
        direct.name = "direct0".into();
        cfg.direct_device = Some(direct);
        let engine = Engine::new(cfg)?;
        let attempts = Arc::new(AtomicUsize::new(0));
        engine
            .inject_remote("edge", Arc::new(Denied(attempts.clone())))
            .await;
        let (device, host) = memory_pair(8);
        let (direct, physical) = memory_pair(8);
        let (send, outgoing) = mpsc::channel(8);
        let (close, receive) = mpsc::channel(8);
        drop(close);
        drop(outgoing);
        let primary = PacketTunnel::new(
            send,
            receive,
            Reply {
                version: 1,
                status: "ok".into(),
                mtu: 1280,
                addresses: vec!["10.77.0.2/32".into()],
                ..Default::default()
            },
            "memory",
            vec![],
        );
        let task = tokio::spawn(route(
            engine.clone(),
            device,
            "edge".into(),
            primary,
            Some(direct),
        ));
        let packet = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 77, 0, 2, 192, 0, 2, 7, 0x9c, 0x40, 0,
            53, 0, 8, 0, 0,
        ];
        for expected in 1..=2 {
            host.write_packet(&packet).await?;
            tokio::time::timeout(Duration::from_secs(2), async {
                while attempts.load(Ordering::SeqCst) < expected {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
        }
        assert_eq!(engine.candidates("auto"), ["edge", "direct"]);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), physical.read_packet())
                .await
                .is_err()
        );
        task.abort();
        let _ = task.await;
        Ok(())
    }

    #[test]
    fn ping_peer_requires_one_unicast_ip() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "::ffff:10.77.0.1",
            "fd00::1%eth0",
            "10.77.0.0/24",
        ] {
            assert!(ping_config(ip).is_err(), "accepted {ip}");
        }
    }

    #[tokio::test]
    async fn fresh_tunnel_only_delivers_peer_echo_requests() -> Result<()> {
        let engine = Engine::new(ping_config("10.77.0.1")?)?;
        let (device, host) = memory_pair(8);
        let (remote, peer) = memory_pair(16);
        let tunnel = device_tunnel(remote, 1280, vec!["10.77.0.2/32".into()]);
        let _guard = TaskGuard(vec![tokio::spawn(async move {
            route(engine, device, "edge".into(), tunnel, None)
                .await
                .unwrap();
        })]);
        let echo = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 10, 77, 0, 1, 10, 77, 0, 2, 8, 0, 0, 0, 0, 0,
            0, 0,
        ];
        // The following valid request also acts as a FIFO barrier for dropped packets.
        for (index, value) in [(15, 3), (19, 3), (20, 0), (21, 1), (9, 17), (6, 0x20)] {
            let mut invalid = echo;
            invalid[index] = value;
            peer.write_packet(&invalid).await?;
        }
        let mut options = echo.to_vec();
        options[0] = 0x46;
        options[3] = 32;
        options.splice(20..20, [0; 4]);
        peer.write_packet(&options).await?;
        peer.write_packet(&echo).await?;
        let received = tokio::time::timeout(Duration::from_secs(2), host.read_packet()).await??;
        assert_eq!(&received[..], &echo);
        Ok(())
    }

    #[test]
    fn peer_ping_requires_exact_local_address_and_active_host_assignment() -> Result<()> {
        let mut cfg = ping_config("fd00::1")?;
        let (send, receive) = mpsc::channel(1);
        let mut session = Session {
            send,
            addresses: vec!["fd00::2/128".into()],
            generation: 1,
            lease_ipv4: None,
            quic_connection: None,
            _events: None,
            _discovery: None,
        };
        let mut echo = [0; 48];
        echo[0] = 0x60;
        echo[5..8].copy_from_slice(&[8, 58, 64]);
        echo[8] = 0xfd;
        echo[23] = 1;
        echo[24] = 0xfd;
        echo[39] = 2;
        echo[40] = 128;
        let parsed = parse_ip(&echo)?;
        let allowed = |cfg: &crate::config::Config, session: &Session| {
            allow_peer_ping(cfg, "edge", session, &parsed, &echo)
        };
        assert!(allowed(&cfg, &session));
        assert!(!allow_peer_ping(&cfg, "other", &session, &parsed, &echo));
        assert!(!allow_peer_ping(
            &cfg,
            "edge",
            &session,
            &parsed,
            &echo[..47]
        ));
        let mut extended = echo.to_vec();
        extended[5..7].copy_from_slice(&[16, 60]);
        extended.splice(40..40, [58, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!allow_peer_ping(
            &cfg,
            "edge",
            &session,
            &parse_ip(&extended)?,
            &extended
        ));
        for assignment in ["fd00::3/128", "fd00::2/64", "fd00::/64"] {
            session.addresses[0] = assignment.into();
            assert!(!allowed(&cfg, &session));
        }
        session.addresses[0] = "fd00::2/128".into();
        cfg.tun.as_mut().unwrap().addresses = vec!["fd00::3/64".into()];
        assert!(!allowed(&cfg, &session));
        cfg.tun = None;
        assert!(!allowed(&cfg, &session));
        cfg = ping_config("fd00::1")?;
        cfg.outbounds.get_mut("edge").unwrap().allow_ping_from = None;
        assert!(!allowed(&cfg, &session));
        drop(receive);
        assert!(!allowed(&ping_config("fd00::1")?, &session));
        Ok(())
    }

    #[test]
    fn dns_cache_requires_matching_id_question_original_flow_and_lifetime() {
        use hickory_proto::{
            op::{Message, MessageType, Query},
            rr::{Name, RecordType},
        };
        let flow = Flow {
            src: "10.77.0.2".parse().unwrap(),
            dst: "1.1.1.1".parse().unwrap(),
            src_port: 50000,
            dst_port: 53,
            protocol: 17,
        };
        let now = Instant::now();
        let mut pending = PendingDns::default();
        let mut query = Message::new();
        query.set_id(42).add_query(Query::query(
            Name::from_ascii("app.example.").unwrap(),
            RecordType::A,
        ));
        pending.record(flow.clone(), &query, now);
        let mut response = query.clone();
        response.set_message_type(MessageType::Response).set_id(43);
        assert!(!pending.accept(&flow, &response, now));
        response.set_id(42);
        let mut wrong_flow = flow.clone();
        wrong_flow.src_port += 1;
        assert!(!pending.accept(&wrong_flow, &response, now));
        let mut wrong_question = response.clone();
        wrong_question.take_queries();
        wrong_question.add_query(Query::query(
            Name::from_ascii("other.example.").unwrap(),
            RecordType::A,
        ));
        assert!(!pending.accept(&flow, &wrong_question, now));
        assert!(pending.accept(&flow, &response, now));
        assert!(!pending.accept(&flow, &response, now));
        pending.record(flow.clone(), &query, now);
        assert!(!pending.accept(&flow, &response, now + Duration::from_secs(31)));
    }
    struct Echo {
        addresses: Vec<String>,
        seen: Arc<std::sync::Mutex<Vec<Bytes>>>,
    }
    #[async_trait::async_trait]
    impl Remote for Echo {
        fn protocol(&self) -> &'static str {
            "memory-datagram"
        }
        fn closed(&self) -> bool {
            false
        }
        async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
            let (tx, mut rx) = mpsc::channel::<Bytes>(8);
            let (output, input) = mpsc::channel(8);
            let seen = self.seen.clone();
            let task = tokio::spawn(async move {
                while let Some(packet) = rx.recv().await {
                    seen.lock().unwrap().push(packet.clone());
                    let parsed = parse_ip(&packet).unwrap();
                    let mut reply =
                        rewrite_addresses(&packet, Some(parsed.flow.dst), Some(parsed.flow.src))
                            .unwrap();
                    reply[parsed.header_len..parsed.header_len + 4].rotate_left(2);
                    if output.send(Bytes::from(reply)).await.is_err() {
                        break;
                    }
                }
            });
            Ok(PacketTunnel::new(
                tx,
                input,
                Reply {
                    version: 1,
                    status: "ok".into(),
                    mtu: 1280,
                    addresses: self.addresses.clone(),
                    ..Default::default()
                },
                "memory-datagram",
                vec![task],
            ))
        }
        async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
            panic!("L3 packets must not be converted to UDP flows")
        }
        async fn tcp(&self, _target: &str) -> Result<Stream> {
            panic!("L3 TCP packets must remain IP datagrams")
        }
    }
    #[tokio::test]
    async fn ending_a_native_ip_connection_cannot_close_proxy_streams() -> Result<()> {
        let config = serde_json::from_value(serde_json::json!({
            "outbounds": {"edge": {"address":"127.0.0.1:443", "server_name":"vpn.test", "token":"test", "ca_file":"."}},
            "default_outbound":"edge"
        }))?;
        let engine = Engine::new(config)?;
        engine
            .inject_remote(
                "edge",
                Arc::new(Echo {
                    addresses: vec!["10.77.0.2/32".into()],
                    seen: Arc::default(),
                }),
            )
            .await;
        let ip = engine.ip("edge", 1280).await?;
        // Selecting a proxy must open an independent connection. The invalid CA
        // causes that attempt to fail before any network I/O.
        assert!(engine.select("edge").await.is_err());
        drop(ip);
        Ok(())
    }

    #[tokio::test]
    async fn l3_policy_uses_multiple_outbounds_with_checksum_safe_source_mapping() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(5),async{
            let config=serde_json::from_value(serde_json::json!({"outbounds":{"edge":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"},"other":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"}},"rules":[{"type":"IP-CIDR","value":"198.51.100.0/24","outbound":"other"}],"default_outbound":"edge"}))?;
            let engine=Engine::new(config)?;let first=Arc::new(std::sync::Mutex::new(vec![]));let second=Arc::new(std::sync::Mutex::new(vec![]));
            let edge=Arc::new(Echo{addresses:vec!["10.77.0.2/32".into(),"fd00::2/128".into()],seen:first.clone()});let other=Arc::new(Echo{addresses:vec!["10.88.0.2/32".into(),"fd88::2/128".into()],seen:second.clone()});
            engine.inject_remote("edge",edge.clone()).await;engine.inject_remote("other",other).await;let primary=edge.ip(1280).await?;
            let(device,os)=memory_pair(8);let task=tokio::spawn(async move{let _=route(engine,device,"edge".into(),primary,None).await;});let _guard=TaskGuard(vec![task]);
            let fixture:serde_json::Value=serde_json::from_slice(&std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vpn/testdata/wire.json"))?)?;
            for case in fixture["ip_packets"].as_array().unwrap(){let value=case["hex"].as_str().unwrap();let packet:Vec<u8>=(0..value.len()).step_by(2).map(|i|u8::from_str_radix(&value[i..i+2],16).unwrap()).collect();let parsed=parse_ip(&packet)?;os.write_packet(&packet).await?;let response=os.read_packet().await?;let returned=parse_ip(&response)?;assert_eq!(returned.flow.src,parsed.flow.dst);assert_eq!(returned.flow.dst,parsed.flow.src);assert_eq!(returned.flow.src_port,parsed.flow.dst_port);assert_eq!(returned.flow.dst_port,parsed.flow.src_port);}
            assert_eq!(parse_ip(&second.lock().unwrap()[0])?.flow.src,"10.88.0.2".parse::<IpAddr>()?);assert_eq!(parse_ip(&first.lock().unwrap()[0])?.flow.src,"fd00::2".parse::<IpAddr>()?);Ok::<_,anyhow::Error>(())
        }).await.context("packet device routing test timed out")?
    }
    #[test]
    fn delegated_prefix_preserves_source_and_direct_requires_backend() {
        let source = "fd00::99".parse().unwrap();
        assert_eq!(
            assigned_source(&["fd00::/64".into()], source).unwrap(),
            source
        );
        assert!(assigned_source(&["fd88::/64".into()], source).is_err());
        let config: crate::config::Config = serde_json::from_value(
            serde_json::json!({"default_outbound":"direct","tun":{"name":"vpn0"}}),
        )
        .unwrap();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("direct_device")
        );
    }
}
