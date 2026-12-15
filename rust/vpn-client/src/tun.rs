use crate::{
    engine::Engine,
    transport::{PacketTunnel, Remote},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use gsmlg_vpn_protocol::{Flow, Reply, parse_ip, rewrite_addresses};
use gsmlg_vpn_rules::Metadata;
use std::{
    collections::{HashMap, VecDeque},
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
    let primary = tokio::time::timeout(Duration::from_secs(15), remote.ip(config.mtu))
        .await
        .context("primary IP association timeout")??;
    if primary.info.mtu != 1280 {
        bail!("peer did not assign the v1 MTU 1280 profile");
    }
    if config.addresses.is_empty() {
        config.addresses = primary.info.addresses.clone();
    }
    if config.routes.is_empty() {
        config.routes = primary.info.routes.clone();
    }
    if config.dns.is_empty() {
        config.dns = primary.info.dns.clone();
    }
    if config.addresses.is_empty() {
        bail!("VPN peer assigned no IP addresses");
    }
    let direct = if let Some(cfg) = &engine.config.direct_device {
        Some(crate::platform::Device::open(cfg).await? as Arc<dyn PacketDevice>)
    } else {
        None
    };
    let device = crate::platform::Device::open(&config).await?;
    tracing::info!(device=%config.name,protocol=primary.protocol,outbound=%name,"TUN ready");
    route(engine, device, name, primary, direct).await
}
#[cfg(not(target_os = "linux"))]
pub async fn run(_engine: Arc<Engine>) -> Result<()> {
    bail!(
        "built-in TUN setup is Linux-only; embed tun::route with a platform PacketDevice for this OS"
    )
}

struct Session {
    send: mpsc::Sender<Bytes>,
    addresses: Vec<String>,
    generation: u64,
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

const MAX_PENDING_CONNECTIONS: usize = 16;
const MAX_PENDING_PER_OUTBOUND: usize = 64;
const MAX_PENDING_PACKETS: usize = 512;
const PENDING_PACKET_LIFETIME: Duration = Duration::from_secs(30);
const MAX_SELECTION_WAIT: Duration = Duration::from_secs(30);
const ASSOCIATION_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
enum WaitingFor {
    Selection(String, u64),
    Association(String, u64),
}
struct QueuedPacket {
    flow: Flow,
    packet: Bytes,
    expires: Instant,
}
struct PendingConnection {
    id: u64,
    packets: VecDeque<QueuedPacket>,
    task: tokio::task::AbortHandle,
}
enum ConnectionResult {
    Selected {
        action: String,
        id: u64,
        result: Result<(String, Option<Arc<dyn Remote>>)>,
    },
    Opened {
        name: String,
        id: u64,
        result: Result<PacketTunnel>,
    },
}
struct PendingConnections {
    selections: HashMap<String, PendingConnection>,
    associations: HashMap<String, PendingConnection>,
    waiting: HashMap<Flow, WaitingFor>,
    retry_after: HashMap<String, Instant>,
    queued: usize,
    next_id: u64,
    tasks: JoinSet<ConnectionResult>,
    association_timeout: Duration,
}
impl Default for PendingConnections {
    fn default() -> Self {
        Self {
            selections: HashMap::new(),
            associations: HashMap::new(),
            waiting: HashMap::new(),
            retry_after: HashMap::new(),
            queued: 0,
            next_id: 0,
            tasks: JoinSet::new(),
            association_timeout: ASSOCIATION_TIMEOUT,
        }
    }
}
impl PendingConnections {
    fn push(&mut self, stage: WaitingFor, packet: QueuedPacket) {
        let pending = match &stage {
            WaitingFor::Selection(name, id) => {
                self.selections.get_mut(name).filter(|p| p.id == *id)
            }
            WaitingFor::Association(name, id) => {
                self.associations.get_mut(name).filter(|p| p.id == *id)
            }
        };
        let Some(pending) = pending else { return };
        // Drop the newest packet when either budget is exhausted. Retransmissions
        // retain the same pending selection instead of creating more tasks.
        if self.queued >= MAX_PENDING_PACKETS || pending.packets.len() >= MAX_PENDING_PER_OUTBOUND {
            return;
        }
        self.waiting.insert(packet.flow.clone(), stage);
        pending.packets.push_back(packet);
        self.queued += 1;
    }
    fn select(&mut self, engine: &Arc<Engine>, action: String, packet: QueuedPacket) {
        if let Some(stage) = self.waiting.get(&packet.flow).cloned() {
            self.push(stage, packet);
            return;
        }
        if let Some(pending) = self.selections.get(&action) {
            self.push(WaitingFor::Selection(action, pending.id), packet);
            return;
        }
        if self.tasks.len() >= MAX_PENDING_CONNECTIONS
            || self.queued >= MAX_PENDING_PACKETS
            || self
                .retry_after
                .get(&action)
                .is_some_and(|retry| *retry > Instant::now())
        {
            return;
        }
        self.next_id += 1;
        let id = self.next_id;
        let engine = engine.clone();
        let selected = action.clone();
        let budget = engine
            .candidates(&action)
            .iter()
            .filter_map(|name| engine.config.outbounds.get(name))
            .fold(Duration::ZERO, |budget, config| {
                budget.saturating_add(
                    config
                        .timeout()
                        .saturating_mul(config.protocols.len() as u32),
                )
            })
            .min(MAX_SELECTION_WAIT)
            .max(Duration::from_millis(1));
        let task = self.tasks.spawn(async move {
            let result = tokio::time::timeout(budget, engine.select_ip(&selected))
                .await
                .context("TUN outbound selection timeout")
                .and_then(|result| result);
            ConnectionResult::Selected {
                action: selected,
                id,
                result,
            }
        });
        self.selections.insert(
            action.clone(),
            PendingConnection {
                id,
                packets: VecDeque::new(),
                task,
            },
        );
        self.push(WaitingFor::Selection(action, id), packet);
    }
    fn associate(&mut self, name: String, remote: Arc<dyn Remote>, packet: QueuedPacket) {
        if let Some(pending) = self.associations.get(&name) {
            self.push(WaitingFor::Association(name, pending.id), packet);
            return;
        }
        if self.tasks.len() >= MAX_PENDING_CONNECTIONS
            || self.queued >= MAX_PENDING_PACKETS
            || self
                .retry_after
                .get(&name)
                .is_some_and(|retry| *retry > Instant::now())
        {
            return;
        }
        self.next_id += 1;
        let id = self.next_id;
        let selected = name.clone();
        let timeout = self.association_timeout;
        let task = self.tasks.spawn(async move {
            // Once IP Open has started, its queued packets are never replayed
            // through another transport or a fallback/DIRECT candidate.
            let result = tokio::time::timeout(timeout, remote.ip(1280))
                .await
                .context("TUN IP association timeout")
                .and_then(|result| result);
            ConnectionResult::Opened {
                name: selected,
                id,
                result,
            }
        });
        self.associations.insert(
            name.clone(),
            PendingConnection {
                id,
                packets: VecDeque::new(),
                task,
            },
        );
        self.push(WaitingFor::Association(name, id), packet);
    }
    fn take(&mut self, stage: &WaitingFor) -> Option<VecDeque<QueuedPacket>> {
        let (name, id, pending) = match stage {
            WaitingFor::Selection(name, id) => (name, id, &mut self.selections),
            WaitingFor::Association(name, id) => (name, id, &mut self.associations),
        };
        if pending.get(name).is_none_or(|pending| pending.id != *id) {
            return None;
        }
        let pending = pending.remove(name).unwrap();
        self.queued -= pending.packets.len();
        for packet in &pending.packets {
            if self.waiting.get(&packet.flow) == Some(stage) {
                self.waiting.remove(&packet.flow);
            }
        }
        Some(pending.packets)
    }
    fn expire(&mut self, now: Instant) {
        self.retry_after.retain(|_, retry| *retry > now);
        for (association, pending) in [
            (false, &mut self.selections),
            (true, &mut self.associations),
        ] {
            pending.retain(|name, pending| {
                let stage = if association {
                    WaitingFor::Association(name.clone(), pending.id)
                } else {
                    WaitingFor::Selection(name.clone(), pending.id)
                };
                let mut expired = Vec::new();
                pending.packets.retain(|packet| {
                    if packet.expires > now {
                        return true;
                    }
                    self.queued -= 1;
                    expired.push(packet.flow.clone());
                    false
                });
                for flow in expired {
                    if self.waiting.get(&flow) == Some(&stage)
                        && !pending.packets.iter().any(|packet| packet.flow == flow)
                    {
                        self.waiting.remove(&flow);
                    }
                }
                if pending.packets.is_empty() {
                    pending.task.abort();
                    return false;
                }
                true
            });
        }
    }
}

#[derive(Default)]
struct FlowState {
    flows: HashMap<Flow, Binding>,
    reverse: HashMap<(String, Flow), Flow>,
    pending_dns: PendingDns,
}
impl FlowState {
    fn send(
        &mut self,
        sessions: &HashMap<String, Session>,
        name: &str,
        packet: &[u8],
        now: Instant,
    ) {
        let Ok(parsed) = parse_ip(packet) else { return };
        let key = parsed.flow.clone();
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= 8192 {
                expire_flows(&mut self.flows, &mut self.reverse, now);
                if self.flows.len() >= 8192 {
                    return;
                }
            }
            let Some(session) = sessions.get(name) else {
                return;
            };
            let source = if name == "direct" {
                key.src
            } else {
                let Ok(source) = assigned_source(&session.addresses, key.src) else {
                    return;
                };
                source
            };
            let reverse = Flow {
                src: key.dst,
                dst: source,
                src_port: key.dst_port,
                dst_port: key.src_port,
                protocol: key.protocol,
            };
            if self
                .reverse
                .contains_key(&(name.to_owned(), reverse.clone()))
            {
                return;
            }
            self.reverse
                .insert((name.to_owned(), reverse.clone()), key.clone());
            self.flows.insert(
                key.clone(),
                Binding {
                    outbound: name.to_owned(),
                    source,
                    reverse,
                    last: now,
                },
            );
        }
        let binding = self.flows.get_mut(&key).unwrap();
        // A completion from a pending job cannot move a flow that was bound
        // while that job was running.
        if binding.outbound != name {
            return;
        }
        binding.last = now;
        let Ok(packet) = rewrite_addresses(packet, Some(binding.source), None) else {
            return;
        };
        let query = if key.protocol == 17 && key.dst_port == 53 {
            dns_message(&packet, &parsed)
        } else {
            None
        };
        if let Some(session) = sessions.get(name)
            && session.send.try_send(Bytes::from(packet)).is_ok()
            && let Some(query) = query
        {
            self.pending_dns.record(key, &query, now);
        }
    }
    fn receive(
        &mut self,
        engine: &Engine,
        sessions: &HashMap<String, Session>,
        name: &str,
        generation: u64,
        packet: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        if sessions
            .get(name)
            .is_none_or(|session| session.generation != generation)
            || packet.len() > 1280
        {
            return None;
        }
        let parsed = parse_ip(packet).ok()?;
        if parsed.fragmented {
            return None;
        }
        let key = match gsmlg_vpn_protocol::icmp_quoted_packet(packet) {
            Ok(Some(quoted)) => Flow {
                src: quoted.flow.dst,
                dst: quoted.flow.src,
                src_port: quoted.flow.dst_port,
                dst_port: quoted.flow.src_port,
                protocol: quoted.flow.protocol,
            },
            Ok(None) => parsed.flow.clone(),
            Err(_) => return None,
        };
        let original = self.reverse.get(&(name.to_owned(), key))?;
        let binding = self.flows.get_mut(original)?;
        binding.last = now;
        let packet = rewrite_addresses(packet, None, Some(original.src)).ok()?;
        let restored = parse_ip(&packet).ok()?;
        if restored.flow.protocol == 17
            && restored.flow.src_port == 53
            && restored.flow.src == original.dst
            && restored.flow.dst == original.src
            && restored.flow.dst_port == original.src_port
            && let Some(message) = dns_message(&packet, &restored)
            && self.pending_dns.accept(original, &message, now)
        {
            crate::dns::remember_answers(engine, &message);
        }
        Some(packet)
    }
    fn close(
        &mut self,
        engine: &Engine,
        sessions: &mut HashMap<String, Session>,
        name: &str,
        generation: u64,
    ) -> bool {
        if sessions
            .get(name)
            .is_none_or(|session| session.generation != generation)
        {
            return false;
        }
        sessions.remove(name);
        engine.mark_unhealthy(name);
        self.flows.retain(|_, binding| binding.outbound != name);
        self.reverse.retain(|(outbound, _), _| outbound != name);
        self.pending_dns
            .requests
            .retain(|(flow, _), _| self.flows.contains_key(flow));
        true
    }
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
        );
    }
    let mut state = FlowState::default();
    let mut pending = PendingConnections::default();
    let mut expire = tokio::time::interval(Duration::from_millis(250));
    expire.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            packet = device.read_packet() => {
                let packet = packet?;
                if packet.len() > 1280 { tracing::debug!(size=packet.len(), "dropping packet above negotiated TUN MTU"); continue; }
                let Ok(parsed) = parse_ip(&packet) else { continue };
                if parsed.fragmented { continue; }
                let key = parsed.flow.clone();
                let now = Instant::now();
                if let Some(binding) = state.flows.get(&key) {
                    let name = binding.outbound.clone();
                    state.send(&sessions, &name, &packet, now);
                    continue;
                }
                // Pending flows keep their original decision through selection
                // and IP Open, including health changes in fallback groups.
                if let Some(stage) = pending.waiting.get(&key).cloned() {
                    pending.push(stage, QueuedPacket { flow: key, packet, expires: now + PENDING_PACKET_LIFETIME });
                    continue;
                }
                let mut meta = Metadata { src_ip: key.src.to_string(), dst_ip: key.dst.to_string(), src_port: key.src_port,
                    dst_port: key.dst_port, network: parsed.network.into(), inbound: "tun".into(), ..Default::default() };
                meta.domain = engine.domain_for(key.dst, now);
                if key.protocol == 17 && key.dst_port == 53
                    && let Some(message) = dns_message(&packet, &parsed)
                    && let Some(question) = message.queries().first()
                { meta.domain = question.name().to_utf8().trim_end_matches('.').to_ascii_lowercase(); }
                let decision = engine.policy.decide(&meta);
                if let Some(name) = engine.candidates(&decision.outbound).first()
                    && sessions.contains_key(name)
                { state.send(&sessions, name, &packet, now); continue; }
                pending.select(&engine, decision.outbound, QueuedPacket { flow: key, packet, expires: now + PENDING_PACKET_LIFETIME });
            },
            completion = pending.tasks.join_next(), if !pending.tasks.is_empty() => {
                let Some(completion) = completion else { continue };
                let completion = match completion {
                    Ok(completion) => completion,
                    Err(error) if error.is_cancelled() => continue,
                    Err(error) => return Err(error).context("TUN connection task failed"),
                };
                match completion {
                    ConnectionResult::Selected { action, id, result } => {
                        let Some(packets) = pending.take(&WaitingFor::Selection(action.clone(), id)) else { continue };
                        match result {
                            Ok((name, remote)) => {
                                let now = Instant::now();
                                for packet in packets.into_iter().filter(|packet| packet.expires > now) {
                                    if sessions.contains_key(&name) { state.send(&sessions, &name, &packet.packet, now); }
                                    else if let Some(remote) = &remote { pending.associate(name.clone(), remote.clone(), packet); }
                                }
                            },
                            Err(error) => {
                                pending.retry_after.insert(action.clone(), Instant::now() + CONNECT_RETRY_DELAY);
                                tracing::debug!(outbound=%action, %error, "TUN outbound selection failed; queued packets dropped");
                            },
                        }
                    },
                    ConnectionResult::Opened { name, id, result } => {
                        let Some(packets) = pending.take(&WaitingFor::Association(name.clone(), id)) else { continue };
                        match result {
                            Ok(tunnel) => {
                                generation += 1;
                                attach(&mut sessions, &mut tasks, &incoming, name.clone(), tunnel, generation);
                                let now = Instant::now();
                                for packet in packets.into_iter().filter(|packet| packet.expires > now) {
                                    state.send(&sessions, &name, &packet.packet, now);
                                }
                            },
                            Err(error) => {
                                pending.retry_after.insert(name.clone(), Instant::now() + CONNECT_RETRY_DELAY);
                                tracing::debug!(outbound=%name, %error, "TUN IP Open failed; queued packets dropped");
                            },
                        }
                    },
                }
            },
            packet = receive.recv() => match packet {
                Some(Incoming::Packet(name, id, packet)) => {
                    if let Some(packet) = state.receive(&engine, &sessions, &name, id, &packet, Instant::now()) {
                        device.write_packet(&packet).await?;
                    }
                },
                Some(Incoming::Closed(name, id)) => {
                    if state.close(&engine, &mut sessions, &name, id) {
                        tracing::warn!(outbound=%name, "IP association closed; subsequent flows may reconnect");
                    }
                },
                None => bail!("all packet associations closed"),
            },
            _ = expire.tick() => {
                let now = Instant::now();
                expire_flows(&mut state.flows, &mut state.reverse, now);
                state.pending_dns.requests.retain(|_, request| request.expires > now);
                pending.expire(now);
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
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
fn attach(
    sessions: &mut HashMap<String, Session>,
    tasks: &mut JoinSet<()>,
    incoming: &mpsc::Sender<Incoming>,
    name: String,
    mut tunnel: PacketTunnel,
    generation: u64,
) {
    sessions.insert(
        name.clone(),
        Session {
            send: tunnel.send.clone(),
            addresses: tunnel.info.addresses.clone(),
            generation,
        },
    );
    let incoming = incoming.clone();
    tasks.spawn(async move {
        while let Some(packet) = tunnel.receive.recv().await {
            if incoming
                .send(Incoming::Packet(name.clone(), generation, packet))
                .await
                .is_err()
            {
                return;
            }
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
    #[derive(Default)]
    struct WaitingRemote {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        active: Arc<std::sync::atomic::AtomicUsize>,
        echo: Option<Arc<Echo>>,
    }
    struct ActiveOpen(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ActiveOpen {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    #[async_trait::async_trait]
    impl Remote for WaitingRemote {
        fn protocol(&self) -> &'static str {
            "waiting"
        }
        fn closed(&self) -> bool {
            false
        }
        async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _active = ActiveOpen(self.active.clone());
            self.entered.notify_one();
            self.release.notified().await;
            if let Some(echo) = &self.echo {
                return echo.ip(1280).await;
            }
            bail!("controlled association failure")
        }
        async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
            panic!("unexpected UDP association")
        }
        async fn tcp(&self, _target: &str) -> Result<Stream> {
            panic!("unexpected TCP stream")
        }
    }

    fn test_packet(destination: &str) -> Bytes {
        let packet = "45000021000140004011063f0a4d0002c633640ac3500035000dc3ef68656c6c6f";
        let data: Vec<u8> = (0..packet.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&packet[i..i + 2], 16).unwrap())
            .collect();
        Bytes::from(rewrite_addresses(&data, None, Some(destination.parse().unwrap())).unwrap())
    }

    #[tokio::test]
    async fn waiting_outbound_does_not_block_established_bidirectional_flows() -> Result<()> {
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds": {
                "edge": {"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"},
                "waiting": {"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"}
            },
            "groups":{"auto":{"type":"fallback", "members":["waiting", "direct"]}},
            "rules":[{"type":"IP-CIDR", "value":"198.51.100.0/24", "outbound":"auto"}],
            "default_outbound":"edge"
        }))?)?;
        let edge = Arc::new(Echo {
            addresses: vec!["10.77.0.2/32".into()],
            seen: Default::default(),
        });
        let waiting = Arc::new(WaitingRemote {
            ..Default::default()
        });
        engine.inject_remote("edge", edge.clone()).await;
        engine.inject_remote("waiting", waiting.clone()).await;
        engine.health.write().unwrap().insert(
            "waiting".into(),
            crate::engine::Health {
                healthy: true,
                latency_ms: 0,
                protocol: "waiting".into(),
            },
        );
        let primary = edge.ip(1280).await?;
        let (device, os) = memory_pair(16);
        let route_engine = engine.clone();
        let task = tokio::spawn(async move {
            let _ = route(route_engine, device, "edge".into(), primary, None).await;
        });
        let mut guard = TaskGuard(vec![task]);
        let healthy = test_packet("203.0.113.10");
        os.write_packet(&healthy).await?;
        let first = tokio::time::timeout(Duration::from_secs(1), os.read_packet()).await??;
        assert_eq!(
            parse_ip(&first)?.flow.src,
            "203.0.113.10".parse::<IpAddr>()?
        );
        os.write_packet(&test_packet("198.51.100.10")).await?;
        tokio::time::timeout(Duration::from_secs(1), waiting.entered.notified()).await?;
        os.write_packet(&healthy).await?;
        let response = tokio::time::timeout(Duration::from_secs(1), os.read_packet())
            .await
            .context("established flow blocked by another outbound's IP Open")??;
        assert_eq!(
            parse_ip(&response)?.flow.src,
            "203.0.113.10".parse::<IpAddr>()?
        );
        assert_eq!(waiting.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        waiting.release.notify_one();
        wait_for_count(&waiting.active, 0).await;
        os.write_packet(&healthy).await?;
        let after_failure =
            tokio::time::timeout(Duration::from_secs(1), os.read_packet()).await??;
        assert_eq!(
            parse_ip(&after_failure)?.flow.src,
            "203.0.113.10".parse::<IpAddr>()?
        );
        assert!(engine.health.read().unwrap()["waiting"].healthy);
        assert_eq!(engine.candidates("auto")[0], "waiting");
        for task in &guard.0 {
            task.abort();
        }
        for task in guard.0.drain(..) {
            let _ = task.await;
        }
        assert_eq!(waiting.active.load(std::sync::atomic::Ordering::SeqCst), 0);
        Ok(())
    }

    fn queued_packet(number: usize, expires: Instant) -> QueuedPacket {
        let packet = test_packet(&format!("198.51.{}.{}", number / 256, number % 256));
        QueuedPacket {
            flow: parse_ip(&packet).unwrap().flow,
            packet,
            expires,
        }
    }
    async fn wait_for_count(counter: &std::sync::atomic::AtomicUsize, expected: usize) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while counter.load(std::sync::atomic::Ordering::SeqCst) != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pending_open_deduplicates_requests_and_drops_newest_at_the_outbound_limit() {
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        for number in 0..MAX_PENDING_PER_OUTBOUND + 5 {
            pending.associate(
                "edge".into(),
                remote.clone(),
                queued_packet(number, expires),
            );
        }
        remote.entered.notified().await;
        assert_eq!(remote.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(pending.tasks.len(), 1);
        assert_eq!(pending.queued, MAX_PENDING_PER_OUTBOUND);
        assert_eq!(pending.waiting.len(), MAX_PENDING_PER_OUTBOUND);
        let packets = &pending.associations["edge"].packets;
        assert_eq!(
            packets.front().unwrap().flow,
            queued_packet(0, expires).flow
        );
        assert_eq!(
            packets.back().unwrap().flow,
            queued_packet(MAX_PENDING_PER_OUTBOUND - 1, expires).flow
        );
        pending.expire(expires);
        assert_eq!(pending.queued, 0);
        assert!(pending.waiting.is_empty());
        assert!(pending.associations.is_empty());
        assert!(
            pending
                .tasks
                .join_next()
                .await
                .unwrap()
                .err()
                .unwrap()
                .is_cancelled()
        );
        assert_eq!(remote.active.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pending_connections_enforce_global_task_and_packet_budgets_and_cancel_on_drop() {
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        for number in 0..MAX_PENDING_CONNECTIONS + 5 {
            pending.associate(
                format!("edge-{number}"),
                remote.clone(),
                queued_packet(number, expires),
            );
        }
        assert_eq!(pending.tasks.len(), MAX_PENDING_CONNECTIONS);
        assert_eq!(pending.associations.len(), MAX_PENDING_CONNECTIONS);
        wait_for_count(&remote.calls, MAX_PENDING_CONNECTIONS).await;
        for number in 0..MAX_PENDING_PACKETS + 100 {
            pending.associate(
                format!("edge-{}", number % MAX_PENDING_CONNECTIONS),
                remote.clone(),
                queued_packet(number, expires),
            );
        }
        assert_eq!(pending.queued, MAX_PENDING_PACKETS);
        assert!(
            pending
                .associations
                .values()
                .all(|pending| pending.packets.len() <= MAX_PENDING_PER_OUTBOUND)
        );
        assert_eq!(
            remote.calls.load(std::sync::atomic::Ordering::SeqCst),
            MAX_PENDING_CONNECTIONS
        );
        drop(pending);
        wait_for_count(&remote.active, 0).await;
    }

    #[tokio::test]
    async fn two_group_selections_share_one_ip_open_and_its_failure_drops_all_waiters() -> Result<()>
    {
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"}},
            "groups":{"one":{"type":"select","members":["edge"]}, "two":{"type":"fallback","members":["edge","direct"]}},
            "default_outbound":"one"
        }))?)?;
        let remote = Arc::new(WaitingRemote::default());
        engine.inject_remote("edge", remote.clone()).await;
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        for number in 0..10 {
            pending.select(&engine, "one".into(), queued_packet(number, expires));
        }
        pending.select(&engine, "two".into(), queued_packet(10, expires));
        assert_eq!(pending.selections.len(), 2);
        assert_eq!(pending.tasks.len(), 2);
        for _ in 0..2 {
            let ConnectionResult::Selected { action, id, result } =
                pending.tasks.join_next().await.unwrap()?
            else {
                bail!("expected selection completion")
            };
            let (name, selected) = result?;
            let packets = pending.take(&WaitingFor::Selection(action, id)).unwrap();
            for packet in packets {
                pending.associate(name.clone(), selected.clone().unwrap(), packet);
            }
        }
        remote.entered.notified().await;
        assert_eq!(remote.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(pending.associations.len(), 1);
        assert_eq!(pending.queued, 11);
        assert_eq!(pending.tasks.len(), 1);
        engine.mark_unhealthy("edge");
        assert_eq!(engine.candidates("two")[0], "direct");
        pending.select(&engine, "two".into(), queued_packet(0, expires));
        assert!(pending.selections.is_empty());
        assert_eq!(pending.associations["edge"].packets.len(), 12);
        assert_eq!(pending.tasks.len(), 1);
        remote.release.notify_one();
        let ConnectionResult::Opened { name, id, result } =
            pending.tasks.join_next().await.unwrap()?
        else {
            bail!("expected association completion")
        };
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("controlled association failure")
        );
        assert_eq!(
            pending
                .take(&WaitingFor::Association(name, id))
                .unwrap()
                .len(),
            12
        );
        assert_eq!(pending.queued, 0);
        assert!(pending.waiting.is_empty());
        // No queued packet is passed to the group's DIRECT fallback after Open.
        assert!(pending.tasks.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn queue_expiry_preserves_a_later_packet_for_the_same_pending_flow() {
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let now = Instant::now();
        pending.associate("edge".into(), remote.clone(), queued_packet(0, now));
        pending.associate(
            "edge".into(),
            remote,
            queued_packet(0, now + PENDING_PACKET_LIFETIME),
        );
        pending.expire(now);
        assert_eq!(pending.queued, 1);
        assert_eq!(pending.waiting.len(), 1);
        assert_eq!(pending.associations.len(), 1);
    }

    #[tokio::test]
    async fn ip_open_timeout_cancels_the_pending_io_and_releases_its_queue() -> Result<()> {
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections {
            association_timeout: Duration::ZERO,
            ..Default::default()
        };
        pending.associate(
            "edge".into(),
            remote.clone(),
            queued_packet(0, Instant::now() + PENDING_PACKET_LIFETIME),
        );
        let ConnectionResult::Opened { name, id, result } =
            pending.tasks.join_next().await.unwrap()?
        else {
            bail!("expected association completion")
        };
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("TUN IP association timeout")
        );
        assert_eq!(remote.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(remote.active.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            pending
                .take(&WaitingFor::Association(name, id))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(pending.queued, 0);
        assert!(pending.waiting.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn late_completed_open_cannot_replace_a_new_pending_generation_and_closes_its_tunnel()
    -> Result<()> {
        let remote = Arc::new(Echo {
            addresses: vec!["10.77.0.2/32".into()],
            seen: Default::default(),
        });
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        pending.associate("edge".into(), remote.clone(), queued_packet(0, expires));
        let ConnectionResult::Opened { name, id, result } =
            pending.tasks.join_next().await.unwrap()?
        else {
            bail!("expected association completion")
        };
        let tunnel = result?;
        let sender = tunnel.send.clone();
        pending.expire(expires);
        pending.associate(
            "edge".into(),
            remote,
            queued_packet(0, Instant::now() + PENDING_PACKET_LIFETIME),
        );
        let next_id = pending.associations["edge"].id;
        assert_ne!(id, next_id);
        assert!(pending.take(&WaitingFor::Association(name, id)).is_none());
        assert_eq!(pending.associations["edge"].id, next_id);
        assert_eq!(pending.queued, 1);
        drop(tunnel);
        tokio::time::timeout(Duration::from_secs(1), sender.closed()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn waiting_transport_handshake_does_not_block_established_flows() -> Result<()> {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds": {
                "edge": {"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"},
                "waiting": {"address":blackhole.local_addr()?.to_string(), "server_name":"localhost", "token":"test", "protocols":["quic"], "dial_timeout_ms":120000}
            },
            "rules":[{"type":"IP-CIDR", "value":"198.51.100.0/24", "outbound":"waiting"}],
            "default_outbound":"edge"
        }))?)?;
        let edge = Arc::new(Echo {
            addresses: vec!["10.77.0.2/32".into()],
            seen: Default::default(),
        });
        engine.inject_remote("edge", edge.clone()).await;
        let primary = edge.ip(1280).await?;
        let (device, os) = memory_pair(16);
        let task = tokio::spawn(async move {
            let _ = route(engine, device, "edge".into(), primary, None).await;
        });
        let mut guard = TaskGuard(vec![task]);
        let healthy = test_packet("203.0.113.10");
        os.write_packet(&healthy).await?;
        tokio::time::timeout(Duration::from_secs(1), os.read_packet()).await??;
        os.write_packet(&test_packet("198.51.100.10")).await?;
        let mut initial = [0; 2048];
        tokio::time::timeout(Duration::from_secs(1), blackhole.recv(&mut initial)).await??;
        os.write_packet(&healthy).await?;
        let response = tokio::time::timeout(Duration::from_secs(1), os.read_packet()).await??;
        assert_eq!(
            parse_ip(&response)?.flow.src,
            "203.0.113.10".parse::<IpAddr>()?
        );
        for task in &guard.0 {
            task.abort();
        }
        for task in guard.0.drain(..) {
            let _ = task.await;
        }
        Ok(())
    }

    fn echo_reply(packet: &[u8]) -> Vec<u8> {
        let parsed = parse_ip(packet).unwrap();
        let mut reply =
            rewrite_addresses(packet, Some(parsed.flow.dst), Some(parsed.flow.src)).unwrap();
        reply[parsed.header_len..parsed.header_len + 4].rotate_left(2);
        reply
    }

    #[tokio::test]
    async fn reconnect_clears_old_flow_mappings_and_ignores_old_packets_and_close_events()
    -> Result<()> {
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"}},
            "default_outbound":"edge"
        }))?)?;
        let mut state = FlowState::default();
        let (first, mut receive_first) = mpsc::channel(2);
        let mut sessions = HashMap::from([(
            "edge".into(),
            Session {
                send: first,
                addresses: vec!["10.77.0.2/32".into()],
                generation: 1,
            },
        )]);
        let original = test_packet("203.0.113.10");
        state.send(&sessions, "edge", &original, Instant::now());
        let old_packet = receive_first.recv().await.unwrap();
        assert_eq!(state.flows.len(), 1);
        assert!(state.close(&engine, &mut sessions, "edge", 1));
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
        let (second, mut receive_second) = mpsc::channel(2);
        sessions.insert(
            "edge".into(),
            Session {
                send: second,
                addresses: vec!["10.88.0.2/32".into()],
                generation: 2,
            },
        );
        state.send(&sessions, "edge", &original, Instant::now());
        let new_packet = receive_second.recv().await.unwrap();
        assert_eq!(
            parse_ip(&new_packet)?.flow.src,
            "10.88.0.2".parse::<IpAddr>()?
        );
        assert!(
            state
                .receive(
                    &engine,
                    &sessions,
                    "edge",
                    1,
                    &echo_reply(&old_packet),
                    Instant::now()
                )
                .is_none()
        );
        assert!(!state.close(&engine, &mut sessions, "edge", 1));
        assert_eq!(sessions["edge"].generation, 2);
        assert_eq!(state.flows.len(), 1);
        let restored = state
            .receive(
                &engine,
                &sessions,
                "edge",
                2,
                &echo_reply(&new_packet),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(parse_ip(&restored)?.flow.dst, parse_ip(&original)?.flow.src);
        assert!(state.close(&engine, &mut sessions, "edge", 2));
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn expired_packets_cancel_a_custom_long_transport_handshake() -> Result<()> {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds":{"waiting":{"address":blackhole.local_addr()?.to_string(), "server_name":"localhost", "token":"test", "protocols":["quic"], "dial_timeout_ms":120000}},
            "default_outbound":"waiting"
        }))?)?;
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        pending.select(&engine, "waiting".into(), queued_packet(0, expires));
        let mut initial = [0; 2048];
        tokio::time::timeout(Duration::from_secs(1), blackhole.recv(&mut initial)).await??;
        pending.expire(expires);
        assert!(pending.selections.is_empty());
        assert!(pending.waiting.is_empty());
        assert_eq!(pending.queued, 0);
        let result = pending.tasks.join_next().await.unwrap();
        assert!(result.err().unwrap().is_cancelled());
        Ok(())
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
                .err()
                .unwrap()
                .to_string()
                .contains("direct_device")
        );
    }
}
