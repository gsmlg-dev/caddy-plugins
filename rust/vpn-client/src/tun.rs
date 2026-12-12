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
    let (name, remote) = engine.select(&engine.config.default_outbound).await?;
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
                    if let Some(entry)=engine.dns_cache.read().unwrap().get(&key.dst)&& entry.expires>now{meta.domain=entry.domain.clone();}
                    if key.protocol==17&&key.dst_port==53&& let Some(message)=dns_message(&packet,&parsed)&& let Some(question)=message.queries().first(){meta.domain=question.name().to_utf8().trim_end_matches('.').to_ascii_lowercase();}
                    let decision=engine.policy.decide(&meta);let selection=engine.select(&decision.outbound).await;let Ok((name,remote))=selection else{continue};
                    if !sessions.contains_key(&name){
                        let Some(remote)=remote else{continue};
                        let association=tokio::time::timeout(Duration::from_secs(15),remote.ip(1280)).await;
                        let Ok(Ok(tunnel))=association else{engine.mark_unhealthy(&name);continue};generation+=1;attach(&mut sessions,&mut tasks,&incoming,name.clone(),tunnel,generation);
                    }
                    let session=&sessions[&name];let source=if name=="direct"{key.src}else{let Ok(source)=assigned_source(&session.addresses,key.src)else{continue};source};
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
                    if sessions.get(&name).is_none_or(|s|s.generation!=id)||packet.len()>1280{continue;}
                    let Ok(parsed)=parse_ip(&packet)else{continue};if parsed.fragmented{continue;}
                    let key=match gsmlg_vpn_protocol::icmp_quoted_packet(&packet){Ok(Some(quoted))=>Flow{src:quoted.flow.dst,dst:quoted.flow.src,src_port:quoted.flow.dst_port,dst_port:quoted.flow.src_port,protocol:quoted.flow.protocol},Ok(None)=>parsed.flow.clone(),Err(_)=>continue};
                    let Some(original)=reverse.get(&(name,key))else{continue};
                    let Some(binding)=flows.get_mut(original)else{continue};binding.last=Instant::now();
                    let Ok(packet)=rewrite_addresses(&packet,None,Some(original.src))else{continue};
                    let Ok(restored)=parse_ip(&packet)else{continue};
                    if restored.flow.protocol==17&&restored.flow.src_port==53&&restored.flow.src==original.dst&&restored.flow.dst==original.src&&restored.flow.dst_port==original.src_port&& let Some(message)=dns_message(&packet,&restored)&& pending_dns.accept(original,&message,Instant::now()){crate::dns::remember_answers(&engine,&message);}
                    device.write_packet(&packet).await?;
                },
                Some(Incoming::Closed(name,id))=>{
                    if sessions.get(&name).is_some_and(|s|s.generation==id){sessions.remove(&name);engine.mark_unhealthy(&name);flows.retain(|_,b|b.outbound!=name);reverse.retain(|(outbound,_),_|outbound!=&name);pending_dns.requests.retain(|(flow,_),_|flows.contains_key(flow));tracing::warn!(outbound=%name,"IP association closed; subsequent flows may reconnect");}
                },None=>bail!("all packet associations closed"),
            },
            _=expire.tick()=>{let now=Instant::now();expire_flows(&mut flows,&mut reverse,now);pending_dns.requests.retain(|_,request|request.expires>now);},
            _=tasks.join_next(),if !tasks.is_empty()=>{},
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
