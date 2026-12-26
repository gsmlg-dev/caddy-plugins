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

mod embedded;
#[cfg(test)]
mod session_tests;
pub use embedded::{Assignment, PrimaryClosure, SessionEnd, route_until_closed, run_embedded};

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
    config = effective_config(
        &config,
        &primary.info,
        engine
            .outbound(&name)
            .context("unknown primary VPN outbound")?,
    )?;
    let direct = if let Some(cfg) = &engine.config.direct_device {
        Some(crate::platform::Device::open(cfg).await? as Arc<dyn PacketDevice>)
    } else {
        None
    };
    let device = crate::platform::Device::open(&config).await?;
    tracing::info!(device=%config.name,protocol=primary.protocol,outbound=%name,"TUN ready");
    route_configured(engine, device, name, primary, direct, config).await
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

const MAX_PENDING_CONNECTIONS: usize = 16;
const MAX_PENDING_PER_OUTBOUND: usize = 64;
const MAX_PENDING_PACKETS: usize = 512;
const PENDING_PACKET_LIFETIME: Duration = Duration::from_secs(30);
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
    abort_if_empty: Option<tokio::task::AbortHandle>,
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
    active_primary: Option<String>,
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
            active_primary: None,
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
        // connect_with_dialer bounds each protocol attempt. A second timer
        // around the whole group could cancel before H2 (or the next node).
        // Let a multi-attempt selection finish even if its first packets
        // expire. The result warms only the transport, never replays an Open.
        let candidates = engine.candidates(&action);
        let has_fallback = candidates.len() > 1
            || candidates.iter().any(|name| {
                engine
                    .config
                    .outbounds
                    .get(name)
                    .is_some_and(|c| c.protocols.len() > 1)
            });
        let active_primary = self.active_primary.clone();
        let task = self.tasks.spawn(async move {
            let result = engine
                .select_for(&selected, true, active_primary.as_deref())
                .await;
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
                abort_if_empty: (!has_fallback).then_some(task),
            },
        );
        self.push(WaitingFor::Selection(action, id), packet);
    }
    fn associate(
        &mut self,
        engine: &Arc<Engine>,
        name: String,
        remote: Arc<dyn Remote>,
        packet: QueuedPacket,
    ) {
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
        let engine = engine.clone();
        let timeout = self.association_timeout;
        let task = self.tasks.spawn(async move {
            // Once IP Open has started, its queued packets are never replayed
            // through another transport or a fallback/DIRECT candidate.
            let result = tokio::time::timeout(timeout, open_ip(&engine, &selected, &*remote, 1280))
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
                abort_if_empty: Some(task),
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
                if pending.packets.is_empty()
                    && let Some(task) = &pending.abort_if_empty
                {
                    task.abort();
                    return false;
                }
                true
            });
        }
    }
}

#[derive(Default)]
struct FlowState {
    primary_outbound: String,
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
            let Some(session) = sessions
                .get(name)
                .filter(|session| !session.send.is_closed())
            else {
                return;
            };
            // Retired primary IPv4 packets cannot acquire a new flow mapping
            // after DHCP changes the local device address.
            if name == self.primary_outbound
                && key.src.is_ipv4()
                && session.lease_ipv4.is_some_and(|lease| lease != key.src)
            {
                return;
            }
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
        let original = match self.reverse.get(&(name.to_owned(), key)) {
            Some(original) => original,
            None => {
                return allow_peer_ping(&engine.config, name, &sessions[name], &parsed, packet)
                    .then(|| packet.to_vec());
            }
        };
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
    fn retire_closed(&mut self, sessions: &mut HashMap<String, Session>, name: &str) {
        if let Some(generation) = sessions
            .get(name)
            .filter(|session| session.send.is_closed())
            .map(|session| session.generation)
        {
            self.close(sessions, name, generation);
        }
    }
    fn close(
        &mut self,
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
        self.flows.retain(|_, binding| binding.outbound != name);
        self.reverse.retain(|(outbound, _), _| outbound != name);
        self.pending_dns
            .requests
            .retain(|(flow, _), _| self.flows.contains_key(flow));
        true
    }
}

/// Route full L3 packets. The device boundary is independent of Linux and Caddy.
/// Rules choose an outbound once per flow. On reconnect the device must
/// approve changes via reconfigure. Use route_until_closed to disable redial.
pub async fn route(
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    primary_name: String,
    primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
) -> Result<()> {
    let effective = embedded::configuration(&engine, &primary_name, &primary.info)?;
    route_configured(engine, device, primary_name, primary, direct, effective).await
}

struct Router {
    sessions: HashMap<String, Session>,
    tasks: JoinSet<()>,
    pending: PendingConnections,
    incoming: mpsc::Sender<Incoming>,
    receive: mpsc::Receiver<Incoming>,
}

impl Router {
    fn new() -> Self {
        let (incoming, receive) = mpsc::channel(512);
        Self {
            sessions: HashMap::new(),
            tasks: JoinSet::new(),
            pending: PendingConnections::default(),
            incoming,
            receive,
        }
    }
}

async fn route_configured(
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    primary_name: String,
    mut primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
    effective: crate::config::Tun,
) -> Result<()> {
    let discovery = start_discovery(&engine, &primary_name, &mut primary).await?;
    let event = session_events(&engine, &primary_name, &primary).await?;
    let mut router = Router::new();
    attach(
        &mut router.sessions,
        &mut router.tasks,
        &router.incoming,
        primary_name.clone(),
        primary,
        1,
        event,
        discovery,
    );
    route_loop(
        &mut router,
        engine,
        device,
        primary_name,
        direct,
        Some(effective),
    )
    .await
}

async fn route_loop(
    router: &mut Router,
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    primary_outbound: String,
    direct: Option<Arc<dyn PacketDevice>>,
    mut effective: Option<crate::config::Tun>,
) -> Result<()> {
    let Router {
        sessions,
        tasks,
        pending,
        incoming,
        receive,
    } = router;
    let mut generation = 1;
    if let Some(direct) = direct {
        generation += 1;
        let config = engine
            .config
            .direct_device
            .as_ref()
            .context("DIRECT packet backend requires direct_device configuration")?;
        attach(
            sessions,
            tasks,
            incoming,
            "direct".into(),
            device_tunnel(direct, config.mtu, config.addresses.clone()),
            generation,
            None,
            None,
        );
    }
    let mut state = FlowState {
        primary_outbound: primary_outbound.clone(),
        ..Default::default()
    };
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
                if let Some(name) = state.flows.get(&key).map(|binding| binding.outbound.clone()) {
                    state.retire_closed(sessions, &name);
                    if sessions.contains_key(&name) {
                        state.send(sessions, &name, &packet, now);
                        continue;
                    }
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
                if let Some(name) = engine.candidates(&decision.outbound).first() {
                    state.retire_closed(sessions, name);
                    if sessions.contains_key(name) { state.send(sessions, name, &packet, now); continue; }
                }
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
                                state.retire_closed(sessions, &name);
                                let now = Instant::now();
                                for packet in packets.into_iter().filter(|packet| packet.expires > now) {
                                    if sessions.contains_key(&name) { state.send(sessions, &name, &packet.packet, now); }
                                    else if let Some(remote) = &remote { pending.associate(&engine, name.clone(), remote.clone(), packet); }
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
                            Ok(mut tunnel) => {
                                if name == primary_outbound && let Some(previous) = effective.as_ref() {
                                    let next = embedded::configuration(&engine, &name, &tunnel.info)?;
                                    if previous.addresses != next.addresses || previous.routes != next.routes || previous.dns != next.dns {
                                        device.reconfigure(previous, &next).await.context("replace negotiated TUN configuration")?;
                                        effective = Some(next);
                                    }
                                }
                                let preparation = async {
                                    let discovery = start_discovery(&engine, &name, &mut tunnel).await?;
                                    let event = session_events(&engine, &name, &tunnel).await?;
                                    Ok::<_, anyhow::Error>((event, discovery))
                                }.await;
                                let (event, discovery) = match preparation {
                                    Ok(prepared) => prepared,
                                    Err(error) if name == primary_outbound => return Err(error).context("prepare primary IP session extensions"),
                                    Err(error) => {
                                        pending.retry_after.insert(name.clone(), Instant::now() + CONNECT_RETRY_DELAY);
                                        tracing::warn!(outbound=%name, %error, "IP session extensions failed; queued packets dropped");
                                        continue;
                                    },
                                };
                                generation += 1;
                                attach(sessions, tasks, incoming, name.clone(), tunnel, generation, event, discovery);
                                let now = Instant::now();
                                for packet in packets.into_iter().filter(|packet| packet.expires > now) {
                                    state.send(sessions, &name, &packet.packet, now);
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
                    if let Some(packet) = state.receive(&engine, sessions, &name, id, &packet, Instant::now()) {
                        device.write_packet(&packet).await?;
                    }
                },
                Some(Incoming::Closed(name, id)) => {
                    if state.close(sessions, &name, id) {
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

fn session(
    tunnel: &PacketTunnel,
    generation: u64,
    events: Option<crate::events::Session>,
    discovery: Option<crate::transport::TaskGuard>,
) -> Session {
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
    }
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
        session(&tunnel, generation, events, discovery),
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
            effective,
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
        struct Denied(Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<Instant>>>);
        #[async_trait::async_trait]
        impl Remote for Denied {
            fn protocol(&self) -> &'static str {
                "memory"
            }
            fn closed(&self) -> bool {
                false
            }
            async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
                self.1.lock().unwrap().push(Instant::now());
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
        let attempt_times = Arc::new(std::sync::Mutex::new(Vec::new()));
        engine
            .inject_remote(
                "edge",
                Arc::new(Denied(attempts.clone(), attempt_times.clone())),
            )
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
        host.write_packet(&packet).await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while attempts.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut retry = tokio::time::interval(Duration::from_millis(25));
            while attempts.load(Ordering::SeqCst) < 2 {
                retry.tick().await;
                host.write_packet(&packet).await?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        {
            let times = attempt_times.lock().unwrap();
            assert!(times[1].duration_since(times[0]) >= CONNECT_RETRY_DELAY);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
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

    pub(super) fn test_packet(destination: &str) -> Bytes {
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
    async fn asynchronous_association_preserves_the_mdns_offer() -> Result<()> {
        struct DiscoveryRemote(Arc<std::sync::Mutex<Vec<String>>>);
        #[async_trait::async_trait]
        impl Remote for DiscoveryRemote {
            fn protocol(&self) -> &'static str {
                "memory-discovery"
            }
            fn closed(&self) -> bool {
                false
            }
            async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
                panic!("configured discovery offer was omitted from IP Open")
            }
            async fn ip_with_discovery(&self, mtu: u32, offer: &str) -> Result<PacketTunnel> {
                assert_eq!(mtu, 1280);
                self.0.lock().unwrap().push(offer.into());
                Echo {
                    addresses: vec!["10.77.0.2/32".into()],
                    seen: Default::default(),
                }
                .ip(mtu)
                .await
            }
            async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
                unreachable!()
            }
            async fn tcp(&self, _target: &str) -> Result<Stream> {
                unreachable!()
            }
        }
        let mut cfg = ping_config("10.77.0.1")?;
        cfg.outbounds.get_mut("edge").unwrap().mdns =
            Some(serde_json::from_value(serde_json::json!({
                "interfaces":["vpn0", "lan0"], "ipv4":true, "services":["_ssh._tcp"]
            }))?);
        let expected = cfg.outbounds["edge"].mdns.as_ref().unwrap().offer()?;
        let engine = Engine::new(cfg)?;
        let offers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let remote = Arc::new(DiscoveryRemote(offers.clone()));
        let mut pending = PendingConnections::default();
        pending.associate(
            &engine,
            "edge".into(),
            remote,
            queued_packet(0, Instant::now() + PENDING_PACKET_LIFETIME),
        );
        let completion = tokio::time::timeout(Duration::from_secs(1), pending.tasks.join_next())
            .await?
            .unwrap()?;
        let ConnectionResult::Opened { name, id, result } = completion else {
            bail!("expected IP Open completion")
        };
        let tunnel = result?;
        assert_eq!(*offers.lock().unwrap(), [expected]);
        assert_eq!(
            pending
                .take(&WaitingFor::Association(name, id))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(pending.queued, 0);
        drop(tunnel);
        Ok(())
    }

    #[tokio::test]
    async fn secondary_extension_failures_drop_their_tunnel_and_preserve_healthy_flows()
    -> Result<()> {
        struct BrokenExtensions {
            opened: mpsc::UnboundedSender<mpsc::Sender<Bytes>>,
        }
        #[async_trait::async_trait]
        impl Remote for BrokenExtensions {
            fn protocol(&self) -> &'static str {
                "memory-extensions"
            }
            fn closed(&self) -> bool {
                false
            }
            async fn ip(&self, mtu: u32) -> Result<PacketTunnel> {
                let tunnel = Echo {
                    addresses: vec!["10.88.0.2/32".into()],
                    seen: Default::default(),
                }
                .ip(mtu)
                .await?;
                self.opened.send(tunnel.send.clone())?;
                Ok(tunnel)
            }
            async fn ip_with_discovery(&self, mtu: u32, offer: &str) -> Result<PacketTunnel> {
                let mut tunnel = self.ip(mtu).await?;
                tunnel.info.capabilities = vec![offer.into()];
                // A selected capability with no discovery channel must fail setup.
                assert!(tunnel.discovery.is_none());
                Ok(tunnel)
            }
            async fn udp(&self, _target: &str) -> Result<PacketTunnel> {
                unreachable!()
            }
            async fn tcp(&self, _target: &str) -> Result<Stream> {
                unreachable!()
            }
        }
        for failure in ["discovery", "events"] {
            let mut cfg = ping_config("10.77.0.1")?;
            let mut broken = cfg.outbounds["edge"].clone();
            if failure == "discovery" {
                broken.mdns = Some(serde_json::from_value(serde_json::json!({
                    "interfaces":["vpn0", "lan0"], "ipv4":true, "services":["_ssh._tcp"]
                }))?);
            } else {
                broken.on_connect = "/bin/true".into();
            }
            cfg.outbounds.insert("broken".into(), broken);
            cfg.groups.insert(
                "auto".into(),
                serde_json::from_value(serde_json::json!({
                    "type":"fallback", "members":["broken", "direct"]
                }))?,
            );
            cfg.rules = serde_json::from_value(serde_json::json!([
                {"type":"IP-CIDR", "value":"198.51.100.0/24", "outbound":"auto"}
            ]))?;
            let mut direct = cfg.tun.clone().unwrap();
            direct.name = "physical0".into();
            cfg.direct_device = Some(direct);
            let engine = Engine::new(cfg)?;
            if failure == "events" {
                engine.events.begin_shutdown();
            }
            let edge = Arc::new(Echo {
                addresses: vec!["10.77.0.2/32".into()],
                seen: Default::default(),
            });
            engine.inject_remote("edge", edge.clone()).await;
            let (opened, mut opens) = mpsc::unbounded_channel();
            engine
                .inject_remote("broken", Arc::new(BrokenExtensions { opened }))
                .await;
            let primary = edge.ip(1280).await?;
            let (device, host) = memory_pair(8);
            let (direct, physical) = memory_pair(8);
            let route_engine = engine.clone();
            let guard = TaskGuard(vec![tokio::spawn(async move {
                route(route_engine, device, "edge".into(), primary, Some(direct))
                    .await
                    .unwrap();
            })]);
            let healthy = test_packet("203.0.113.10");
            host.write_packet(&healthy).await?;
            tokio::time::timeout(Duration::from_secs(1), host.read_packet()).await??;
            host.write_packet(&test_packet("198.51.100.10")).await?;
            let rejected = tokio::time::timeout(Duration::from_secs(1), opens.recv())
                .await?
                .context("secondary IP Open did not run")?;
            tokio::time::timeout(Duration::from_secs(1), rejected.closed())
                .await
                .context("failed extension retained the packet tunnel")?;
            host.write_packet(&healthy).await?;
            let reply = tokio::time::timeout(Duration::from_secs(1), host.read_packet()).await??;
            assert_eq!(
                parse_ip(&reply)?.flow.src,
                "203.0.113.10".parse::<IpAddr>()?,
                "{failure}"
            );
            assert_eq!(edge.seen.lock().unwrap().len(), 2, "{failure}");
            assert_eq!(engine.candidates("auto")[0], "broken", "{failure}");
            assert!(!guard.0[0].is_finished(), "{failure}");
            assert!(
                tokio::time::timeout(Duration::from_millis(20), physical.read_packet())
                    .await
                    .is_err(),
                "{failure}"
            );
            drop(guard);
        }
        Ok(())
    }

    #[test]
    fn queued_packets_cannot_bind_a_retired_primary_dhcp_address() -> Result<()> {
        let mut state = FlowState {
            primary_outbound: "edge".into(),
            ..Default::default()
        };
        let (send, mut outgoing) = mpsc::channel(4);
        let sessions = HashMap::from([(
            "edge".into(),
            Session {
                send,
                addresses: vec!["10.77.0.3/32".into()],
                generation: 2,
                lease_ipv4: Some("10.77.0.3".parse()?),
                quic_connection: None,
                _events: None,
                _discovery: None,
            },
        )]);
        let previous = test_packet("203.0.113.10");
        state.send(&sessions, "edge", &previous, Instant::now());
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
        assert!(matches!(
            outgoing.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let current = rewrite_addresses(&previous, Some("10.77.0.3".parse()?), None)?;
        state.send(&sessions, "edge", &current, Instant::now());
        assert_eq!(state.flows.len(), 1);
        assert_eq!(
            parse_ip(&outgoing.try_recv()?)?.flow.src,
            "10.77.0.3".parse::<IpAddr>()?
        );
        Ok(())
    }

    #[tokio::test]
    async fn pending_open_deduplicates_requests_and_drops_newest_at_the_outbound_limit() {
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        for number in 0..MAX_PENDING_PER_OUTBOUND + 5 {
            pending.associate(
                &engine,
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
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        for number in 0..MAX_PENDING_CONNECTIONS + 5 {
            pending.associate(
                &engine,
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
                &engine,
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
                pending.associate(&engine, name.clone(), selected.clone().unwrap(), packet);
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
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections::default();
        let now = Instant::now();
        pending.associate(
            &engine,
            "edge".into(),
            remote.clone(),
            queued_packet(0, now),
        );
        pending.associate(
            &engine,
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
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let remote = Arc::new(WaitingRemote::default());
        let mut pending = PendingConnections {
            association_timeout: Duration::ZERO,
            ..Default::default()
        };
        pending.associate(
            &engine,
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
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let remote = Arc::new(Echo {
            addresses: vec!["10.77.0.2/32".into()],
            seen: Default::default(),
        });
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        pending.associate(
            &engine,
            "edge".into(),
            remote.clone(),
            queued_packet(0, expires),
        );
        let ConnectionResult::Opened { name, id, result } =
            pending.tasks.join_next().await.unwrap()?
        else {
            bail!("expected association completion")
        };
        let tunnel = result?;
        let sender = tunnel.send.clone();
        pending.expire(expires);
        pending.associate(
            &engine,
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

    pub(super) fn echo_reply(packet: &[u8]) -> Vec<u8> {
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
                lease_ipv4: None,
                quic_connection: None,
                _events: None,
                _discovery: None,
            },
        )]);
        let original = test_packet("203.0.113.10");
        state.send(&sessions, "edge", &original, Instant::now());
        let old_packet = receive_first.recv().await.unwrap();
        assert_eq!(state.flows.len(), 1);
        assert!(state.close(&mut sessions, "edge", 1));
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
        let (second, mut receive_second) = mpsc::channel(2);
        sessions.insert(
            "edge".into(),
            Session {
                send: second,
                addresses: vec!["10.88.0.2/32".into()],
                generation: 2,
                lease_ipv4: None,
                quic_connection: None,
                _events: None,
                _discovery: None,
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
        assert!(!state.close(&mut sessions, "edge", 1));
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
        assert!(state.close(&mut sessions, "edge", 2));
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn selection_outlives_expired_packets_and_reaches_a_later_candidate() -> Result<()> {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds": {
                "slow": {"address":listener.local_addr()?.to_string(), "server_name":"localhost", "token":"test", "protocols":["h2"], "dial_timeout_ms":60000},
                "next": {"address":"127.0.0.1:443", "server_name":"localhost", "token":"test"}
            },
            "groups":{"auto":{"type":"fallback","members":["slow","next"]}},
            "default_outbound":"auto"
        }))?)?;
        engine
            .inject_remote("next", Arc::new(WaitingRemote::default()))
            .await;
        let mut pending = PendingConnections::default();
        let expires = Instant::now() + PENDING_PACKET_LIFETIME;
        pending.select(&engine, "auto".into(), queued_packet(0, expires));
        let (mut peer, _) =
            tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
        assert_eq!(peer.read_u8().await?, 22); // ClientHello, no Open yet.
        tokio::time::pause();
        tokio::time::advance(PENDING_PACKET_LIFETIME + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        pending.expire(expires);
        assert_eq!(pending.queued, 0);
        assert!(pending.waiting.is_empty());
        assert!(pending.selections.contains_key("auto"));
        pending.select(
            &engine,
            "auto".into(),
            queued_packet(1, expires + PENDING_PACKET_LIFETIME),
        );
        assert_eq!(pending.tasks.len(), 1);
        tokio::time::resume();
        drop(peer);
        let ConnectionResult::Selected { action, id, result } =
            tokio::time::timeout(Duration::from_secs(2), pending.tasks.join_next())
                .await?
                .unwrap()?
        else {
            bail!("expected selection")
        };
        assert_eq!(result?.0, "next");
        let packets = pending.take(&WaitingFor::Selection(action, id)).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].flow, queued_packet(1, expires).flow);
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
