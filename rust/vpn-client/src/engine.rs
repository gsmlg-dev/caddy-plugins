use crate::{
    config::{Config, Outbound, split_host_port},
    dialer::Dialer,
    transport::{self, PacketTunnel, Remote, Stream, TcpTransport},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use gsmlg_vpn_rules::{Metadata, Policy, normalize_outbound};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OnceCell, mpsc},
};

#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub healthy: bool,
    pub latency_ms: u64,
    pub protocol: String,
}

#[derive(Debug, thiserror::Error)]
#[error("traffic rejected by routing policy")]
pub(crate) struct PolicyRejected;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tun_recovers_a_deferred_name_with_the_pinned_physical_resolver() -> Result<()> {
        use hickory_proto::{
            op::{Message, MessageType},
            rr::{RData, Record, RecordType, rdata::A},
        };
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "outbounds":{
                "first":{"address":"first.test:443","server_name":"gateway.test","token":"test"},
                "backup":{"address":"192.0.2.10:443","server_name":"backup.test","token":"test"}
            },
            "groups":{"auto":{"type":"fallback","members":["first","backup"]}},
            "default_outbound":"auto", "tun":{"name":"vpn0"},
            "egress_interface":"lo", "dns_upstream":dns.local_addr()?.to_string()
        }))?;
        assert_eq!(
            Engine::for_probe(cfg.clone())?.candidates("auto")[0],
            "first"
        );
        let mut blocked = cfg.clone();
        blocked.dns_listen.clone_from(&cfg.dns_upstream);
        assert!(
            Engine::new(blocked)?
                .pin_deferred("first")
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("own endpoints")
        );
        let engine = Engine::new(cfg)?;
        assert_eq!(engine.candidates("auto")[0], "backup");
        let mut jobs = engine.start_health_checks();
        let recover = async {
            let mut data = [0u8; 512];
            for kind in [RecordType::A, RecordType::AAAA] {
                let (n, peer) = dns.recv_from(&mut data).await?;
                let mut answer = Message::from_vec(&data[..n])?;
                let q = answer.queries()[0].clone();
                assert_eq!(q.query_type(), kind);
                assert_eq!(q.name().to_utf8(), "first.test.");
                answer.set_message_type(MessageType::Response);
                if kind == RecordType::A {
                    answer.add_answer(Record::from_rdata(
                        q.name().clone(),
                        30,
                        RData::A(A("192.0.2.7".parse()?)),
                    ));
                }
                dns.send_to(&answer.to_vec()?, peer).await?;
            }
            jobs.pop().unwrap().await?;
            let recovered = engine.pin_deferred("first").await?;
            assert_eq!(recovered.address, "192.0.2.7:443");
            assert_eq!(recovered.server_name, "gateway.test");
            assert_eq!(engine.candidates("auto")[0], "first");
            assert_eq!(engine.outbound("first").unwrap().address, recovered.address);
            Ok::<_, anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(4), recover).await??;
        Ok(())
    }

    #[tokio::test]
    async fn terminal_errors_do_not_promote_direct_on_the_next_attempt() {
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":"127.0.0.1:443","server_name":"vpn.test","token":"test","ca_file":"."}},
            "groups":{"auto":{"type":"fallback","members":["edge","direct"]}},
            "default_outbound":"auto"
        })).unwrap()).unwrap();
        for _ in 0..2 {
            let error = engine
                .select("auto")
                .await
                .err()
                .expect("fell back to DIRECT");
            assert!(transport::terminal(&error));
        }
    }
    #[tokio::test]
    async fn shared_ip_handshake_failure_isolated_from_proxy_and_retried_next_time() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let engine = Engine::new(serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":listener.local_addr()?.to_string(),
                "server_name":"vpn.test","token":"test","protocols":["h2"],"dial_timeout_ms":1000}},
            "default_outbound":"edge"
        }))?)?;
        // Two IP selectors share one attempt. The proxy and the subsequent
        // reconnect each start another. Close after receiving the ClientHello.
        let server = async {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await?;
                assert_eq!(stream.read_u8().await?, 22);
            }
            Ok::<_, anyhow::Error>(())
        };
        let clients = async {
            let (first, second, proxy) = tokio::join!(
                engine.named_for("edge", true),
                engine.named_for("edge", true),
                engine.named("edge")
            );
            let retry = engine.named_for("edge", true).await;
            let [first, second, proxy, retry] = [first, second, proxy, retry].map(|result| {
                result
                    .err()
                    .expect("handshake succeeded unexpectedly")
                    .downcast::<ConnectError>()
                    .unwrap()
                    .0
            });
            assert!(Arc::ptr_eq(&first, &second));
            assert!(!Arc::ptr_eq(&first, &proxy));
            assert!(!Arc::ptr_eq(&first, &retry));
            Ok::<_, anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::try_join!(server, clients)
        })
        .await??;
        Ok(())
    }
    #[test]
    fn shared_ip_does_not_select_direct_by_the_last_dns_answer() {
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({
                "rules":[{"type":"DOMAIN","value":"direct.test","outbound":"DIRECT"}],
                "default_outbound":"REJECT"
            }))
            .unwrap(),
        )
        .unwrap();
        let ip = "192.0.2.7".parse().unwrap();
        let lookup = || engine.metadata("192.0.2.7:443", "tcp", "tun").unwrap();
        engine.remember_dns(ip, "Private.TEST.".into(), 30);
        engine.remember_dns(ip, "private.test".into(), 30);
        assert_eq!(lookup().domain, "private.test");
        engine.remember_dns(ip, "direct.test".into(), 60);
        assert!(lookup().domain.is_empty());
        assert_eq!(engine.policy.decide(&lookup()).outbound, "reject");
        let now = Instant::now();
        assert_eq!(
            engine.domain_for(ip, now + Duration::from_secs(31)),
            "direct.test"
        );
        assert!(
            engine
                .domain_for(ip, now + Duration::from_secs(61))
                .is_empty()
        );
        engine.remember_dns(ip, "direct.test".into(), 0);
        assert_eq!(lookup().domain, "private.test");
    }

    #[test]
    fn overflow_keeps_shared_ips_ambiguous_until_untracked_answers_expire() {
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"reject"})).unwrap(),
        )
        .unwrap();
        let ip = "2001:db8::7".parse().unwrap();
        engine.remember_dns(ip, "first.test".into(), 60);
        for n in 1..MAX_NAMES_PER_ADDRESS {
            engine.remember_dns(ip, format!("{n}.test"), 1);
        }
        engine.remember_dns(ip, "overflow.test".into(), 30);
        assert_eq!(
            engine.dns_cache.read().unwrap()[&ip].names.len(),
            MAX_NAMES_PER_ADDRESS
        );
        let now = Instant::now();
        assert!(
            engine
                .domain_for(ip, now + Duration::from_secs(2))
                .is_empty()
        );
        assert_eq!(
            engine.domain_for(ip, now + Duration::from_secs(31)),
            "first.test"
        );
    }

    #[test]
    fn url_test_never_prefers_stale_failure_latency_over_confirmed_health() {
        let config:Config=serde_json::from_value(serde_json::json!({"outbounds":{"old":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"},"healthy":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"},"unknown":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"}},"groups":{"auto":{"type":"url-test","members":["old","healthy","unknown"],"url":"https://example.test/"}},"default_outbound":"auto"})).unwrap();
        let engine = Engine::new(config).unwrap();
        engine.health.write().unwrap().insert(
            "old".into(),
            Health {
                healthy: false,
                latency_ms: 1,
                protocol: "quic".into(),
            },
        );
        engine.health.write().unwrap().insert(
            "healthy".into(),
            Health {
                healthy: true,
                latency_ms: 100,
                protocol: "h2".into(),
            },
        );
        assert_eq!(engine.candidates("auto"), ["healthy", "unknown", "old"]);
    }
}
const MAX_DNS_ADDRESSES: usize = 65536;
const MAX_NAMES_PER_ADDRESS: usize = 16;

#[derive(Clone, Default)]
pub struct DnsEntry {
    pub names: BTreeMap<String, Instant>,
    // Untracked names still prevent an IP from identifying a unique domain.
    overflow_until: Option<Instant>,
}
impl DnsEntry {
    fn has_live_names(&self, now: Instant) -> bool {
        self.overflow_until.is_some_and(|expiry| expiry > now)
            || self.names.values().any(|expiry| *expiry > now)
    }
}

// Share the outcome of one handshake across simultaneous selectors, including
// the original error chain used to distinguish terminal TLS failures.
#[derive(Clone, Debug)]
struct ConnectError(Arc<anyhow::Error>);

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref().as_ref())
    }
}

type Attempt = Arc<OnceCell<Result<Arc<dyn Remote>, ConnectError>>>;

#[derive(Default)]
struct Connections {
    // Native IP context zero is connection-scoped. Ending an IP session
    // must not disconnect proxy streams that happen to use the same node.
    ip: Mutex<Attempt>,
    proxy: Mutex<Attempt>,
}

impl Connections {
    fn attempt(&self, ip: bool) -> Attempt {
        let slot = if ip { &self.ip } else { &self.proxy };
        let mut current = slot.lock().unwrap();
        if let Some(outcome) = current.get()
            && !matches!(outcome, Ok(remote) if !remote.closed())
        {
            *current = Attempt::default();
        }
        current.clone()
    }
}

pub struct Engine {
    pub config: Config,
    pub events: crate::events::Dispatcher,
    pub policy: Policy,
    dialer: Dialer,
    remotes: BTreeMap<String, Connections>,
    // Only Linux TUN endpoints which could not be pinned at startup.
    // Both proxy and IP transports share the recovered numeric address.
    deferred: BTreeMap<String, OnceCell<Outbound>>,
    proxy_dns: OnceCell<String>,
    pub health: RwLock<BTreeMap<String, Health>>,
    pub dns_cache: RwLock<BTreeMap<IpAddr, DnsEntry>>,
}

impl Engine {
    #[cfg(test)]
    pub(crate) async fn inject_remote(&self, name: &str, remote: Arc<dyn Remote>) {
        *self.remotes[name].ip.lock().unwrap() = Arc::new(OnceCell::new_with(Some(Ok(remote))));
    }
    pub fn new(config: Config) -> Result<Arc<Self>> {
        Self::with_dialer(config, Dialer::default())
    }
    pub fn with_dialer(config: Config, dialer: Dialer) -> Result<Arc<Self>> {
        Self::build(config, dialer, true)
    }
    /// CLI probes never install TUN routes and use the system resolver.
    pub fn for_probe(config: Config) -> Result<Arc<Self>> {
        Self::build(config, Dialer::default(), false)
    }
    fn build(config: Config, dialer: Dialer, pin_tun: bool) -> Result<Arc<Self>> {
        config.validate()?;
        let policy = config.policy()?;
        let remotes = config
            .outbounds
            .keys()
            .map(|n| (n.clone(), Connections::default()))
            .collect();
        let mut deferred = BTreeMap::new();
        let mut health = BTreeMap::new();
        if cfg!(target_os = "linux") && pin_tun && config.tun.is_some() {
            for (name, cfg) in &config.outbounds {
                if cfg.address.parse::<SocketAddr>().is_err() {
                    deferred.insert(name.clone(), OnceCell::new());
                    health.insert(
                        name.clone(),
                        Health {
                            healthy: false,
                            latency_ms: 0,
                            protocol: String::new(),
                        },
                    );
                }
            }
        }
        Ok(Arc::new(Self {
            config,
            dialer,
            events: crate::events::Dispatcher::default(),
            policy,
            remotes,
            deferred,
            proxy_dns: OnceCell::new(),
            health: RwLock::new(health),
            dns_cache: RwLock::new(BTreeMap::new()),
        }))
    }
    pub fn metadata(&self, target: &str, network: &str, inbound: &str) -> Result<Metadata> {
        let (host, port) = split_host_port(target)?;
        let mut meta = Metadata {
            dst_port: port,
            network: network.into(),
            inbound: inbound.into(),
            ..Default::default()
        };
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                meta.dst_ip = ip.to_string();
                meta.domain = self.domain_for(ip, Instant::now());
            }
            Err(_) => meta.domain = host,
        };
        Ok(meta)
    }
    pub async fn named(&self, name: &str) -> Result<Arc<dyn Remote>> {
        self.named_for(name, false).await
    }
    async fn named_for(&self, name: &str, ip: bool) -> Result<Arc<dyn Remote>> {
        let slots = self
            .remotes
            .get(name)
            .context("target is not a VPN outbound")?;
        // Only cell replacement takes the mutex. No lock spans transport I/O.
        // If the initializer is canceled, another waiter can take over.
        let attempt = slots.attempt(ip);
        let result = attempt
            .get_or_init(|| async {
                self.connect_remote(name)
                    .await
                    .map_err(|err| ConnectError(Arc::new(err)))
            })
            .await;
        Ok(result.clone()?)
    }
    pub(crate) fn outbound(&self, name: &str) -> Option<&Outbound> {
        self.deferred
            .get(name)
            .and_then(OnceCell::get)
            .or_else(|| self.config.outbounds.get(name))
    }

    #[cfg(target_os = "linux")]
    async fn pin_deferred(&self, name: &str) -> Result<&Outbound> {
        let cfg = &self.config.outbounds[name];
        self.deferred[name]
            .get_or_try_init(|| async {
                // The OS resolver may now be on the tunnel. Even in operator-
                // managed mode, never retry through an unbound resolver.
                let interface = &self.config.egress_interface;
                if interface.is_empty()
                    || self
                        .config
                        .tun
                        .iter()
                        .chain(&self.config.direct_device)
                        .any(|t| t.name == *interface)
                {
                    bail!("unresolved VPN node requires a physical egress_interface");
                }
                let upstream: SocketAddr = self
                    .config
                    .dns_upstream
                    .parse()
                    .context("unresolved VPN node requires a numeric physical resolver")?;
                if self.config.dns_listen.parse::<SocketAddr>().ok() == Some(upstream) {
                    bail!("VPN DNS listener cannot resolve its own endpoints");
                }
                let address = crate::platform::resolve_with_dialer(
                    &cfg.address,
                    &self.config.dns_upstream,
                    interface,
                    &self.dialer,
                )
                .await?
                .into_iter()
                .next()
                .context("no VPN endpoint address")?;
                let mut pinned = cfg.clone();
                pinned.address = address.to_string();
                // Unknown until a handshake succeeds. Restore configured fallback order.
                self.health.write().unwrap().remove(name);
                Ok(pinned)
            })
            .await
    }

    async fn connect_remote(&self, name: &str) -> Result<Arc<dyn Remote>> {
        let started = Instant::now();
        let connect = async {
            #[cfg(target_os = "linux")]
            if self.deferred.contains_key(name) {
                let pinned = self.pin_deferred(name).await?;
                let bound = self
                    .dialer
                    .on_interface(self.config.egress_interface.clone());
                return transport::connect_with_dialer(pinned, &bound).await;
            }
            transport::connect_with_dialer(&self.config.outbounds[name], &self.dialer).await
        };
        match connect.await {
            Ok(connection) => {
                self.health.write().unwrap().insert(
                    name.into(),
                    Health {
                        healthy: true,
                        latency_ms: started.elapsed().as_millis() as u64,
                        protocol: connection.protocol().into(),
                    },
                );
                Ok(connection)
            }
            // A terminal failure must not make DIRECT the first candidate
            // on the next request to the same fallback group.
            Err(error) if transport::terminal(&error) => Err(error),
            Err(error) => {
                self.health.write().unwrap().insert(
                    name.into(),
                    Health {
                        healthy: false,
                        latency_ms: 0,
                        protocol: String::new(),
                    },
                );
                Err(error)
            }
        }
    }
    pub fn candidates(&self, name: &str) -> Vec<String> {
        self.expand_candidates(name, &mut false)
    }
    fn expand_candidates(&self, name: &str, unresolved: &mut bool) -> Vec<String> {
        let name = normalize_outbound(name);
        let Some(group) = self.config.groups.get(&name) else {
            // Traverse in configured order before sorting by health. A failed
            // lookup may select another VPN, never a subsequent DIRECT exit,
            // even when either member is itself a nested group.
            if *unresolved && name == "direct" {
                return Vec::new();
            }
            *unresolved |= self
                .deferred
                .get(&name)
                .is_some_and(|pin| !pin.initialized());
            return vec![name];
        };
        if group.kind == "select" {
            let selected = if group.selected.is_empty() {
                &group.members[0]
            } else {
                &group.selected
            };
            return self.expand_candidates(selected, unresolved);
        }
        let mut members: Vec<_> = group
            .members
            .iter()
            .map(|member| (member, self.expand_candidates(member, unresolved)))
            .collect();
        let health = self.health.read().unwrap();
        match group.kind.as_str() {
            "url-test" => {
                members.sort_by_key(|(name, _)| {
                    health
                        .get(*name)
                        .map(|h| if h.healthy { h.latency_ms } else { u64::MAX })
                        .unwrap_or(u64::MAX - 1)
                });
            }
            "fallback" => {
                members.sort_by_key(|(name, _)| health.get(*name).is_some_and(|h| !h.healthy));
            }
            _ => {}
        }
        members.into_iter().flat_map(|(_, nodes)| nodes).collect()
    }
    pub async fn select(&self, name: &str) -> Result<(String, Option<Arc<dyn Remote>>)> {
        self.select_for(name, false, None).await
    }
    pub(crate) async fn select_ip(&self, name: &str) -> Result<(String, Option<Arc<dyn Remote>>)> {
        self.select_for(name, true, None).await
    }
    // Hand the primary connection to one embedded session. Dropping a
    // cancelled IP Open must also release its transport, independent of proxy
    // streams and of any newer IP connection installed in the same slot.
    pub(crate) async fn take_primary(&self) -> Result<(String, Arc<dyn Remote>)> {
        let (name, remote) = self.select_ip(&self.config.default_outbound).await?;
        let remote = remote.context("the primary must be a VPN outbound")?;
        let mut slot = self.remotes[&name].ip.lock().unwrap();
        if matches!(slot.get(), Some(Ok(current)) if Arc::ptr_eq(current, &remote)) {
            *slot = Attempt::default();
        }
        Ok((name, remote))
    }

    pub(crate) async fn select_for(
        &self,
        name: &str,
        ip: bool,
        active_primary: Option<&str>,
    ) -> Result<(String, Option<Arc<dyn Remote>>)> {
        let mut errors = vec![];
        for candidate in self.candidates(name) {
            if candidate == "reject" {
                return Err(PolicyRejected.into());
            }
            // A manually managed primary already has an association. Even a
            // fallback group must never establish a replacement for it.
            if candidate == "direct" || active_primary == Some(candidate.as_str()) {
                return Ok((candidate, None));
            }
            match self.named_for(&candidate, ip).await {
                Ok(remote) => return Ok((candidate, Some(remote))),
                Err(error) => {
                    if transport::terminal(&error) {
                        return Err(error);
                    }
                    errors.push(format!("{candidate}: {error:#}"));
                }
            }
        }
        bail!("no available outbound: {}", errors.join("; "))
    }
    // With physical egress binding, platform::resolve needs a numeric resolver.
    // A proxy can bootstrap it lazily. TUN endpoints must already be pinned
    // before route installation and must never re-enter the system resolver.
    async fn direct_target<'a>(&'a self, target: &'a str) -> Result<(&'a str, &'a str)> {
        let dns = self.config.dns_upstream.as_str();
        if self.config.tun.is_some()
            || self.config.egress_interface.is_empty()
            || target.parse::<SocketAddr>().is_ok()
            || dns.parse::<SocketAddr>().is_ok()
        {
            return Ok((target, dns));
        }
        let address = self
            .proxy_dns
            .get_or_try_init(|| async {
                tokio::net::lookup_host(dns)
                    .await?
                    .next()
                    .map(|address| address.to_string())
                    .context("DNS upstream resolved to no addresses")
            })
            .await?;
        // A local DNS request targets the resolver itself.
        Ok((if target == dns { address } else { target }, address))
    }

    pub async fn tcp(&self, meta: &Metadata, target: &str) -> Result<Stream> {
        self.tcp_with_transport(meta, target, &mut None).await
    }
    pub(crate) async fn tcp_with_transport(
        &self,
        meta: &Metadata,
        target: &str,
        selected: &mut Option<TcpTransport>,
    ) -> Result<Stream> {
        let decision = self.policy.decide(meta);
        self.tcp_via_with_transport(&decision.outbound, target, selected)
            .await
    }
    pub async fn tcp_via(&self, outbound: &str, target: &str) -> Result<Stream> {
        self.tcp_via_with_transport(outbound, target, &mut None)
            .await
    }
    async fn tcp_via_with_transport(
        &self,
        outbound: &str,
        target: &str,
        selected: &mut Option<TcpTransport>,
    ) -> Result<Stream> {
        let (_, remote) = self.select(outbound).await?;
        if let Some(remote) = remote {
            // Keep the selection even if this exact stream open fails.
            *selected = match remote.protocol() {
                "h3" => Some(TcpTransport::H3),
                "quic" => Some(TcpTransport::Quic),
                "h2" => Some(TcpTransport::H2),
                _ => None,
            };
            tokio::time::timeout(Duration::from_secs(15), remote.tcp(target))
                .await
                .context("VPN TCP open timeout")?
        } else {
            *selected = Some(TcpTransport::Direct);
            let socket = tokio::time::timeout(Duration::from_secs(15), async {
                let (target, dns) = self.direct_target(target).await?;
                crate::platform::tcp_with_dialer(
                    target,
                    dns,
                    &self.config.egress_interface,
                    &self.dialer,
                )
                .await
            })
            .await??;
            socket.set_nodelay(true)?;
            Ok(Box::new(socket))
        }
    }
    pub async fn udp(&self, meta: &Metadata, target: &str) -> Result<PacketTunnel> {
        let decision = self.policy.decide(meta);
        self.udp_via(&decision.outbound, target).await
    }
    pub async fn udp_via(&self, outbound: &str, target: &str) -> Result<PacketTunnel> {
        let (_, remote) = self.select(outbound).await?;
        if let Some(remote) = remote {
            return tokio::time::timeout(Duration::from_secs(15), remote.udp(target))
                .await
                .context("VPN UDP open timeout")?;
        }
        let (target, dns) = self.direct_target(target).await?;
        let dest = crate::platform::resolve_with_dialer(
            target,
            dns,
            &self.config.egress_interface,
            &self.dialer,
        )
        .await?
        .into_iter()
        .next()
        .context("target DNS returned no addresses")?;
        let socket =
            crate::platform::udp_with_dialer(dest, &self.config.egress_interface, &self.dialer)
                .await?;
        let (tx, mut outgoing) = mpsc::channel::<Bytes>(256);
        let (incoming, rx) = mpsc::channel(256);
        let task = tokio::spawn(async move {
            let mut data = vec![0; 65535];
            loop {
                tokio::select! {
                    packet=outgoing.recv()=>match packet{Some(packet)=>{if socket.send(&packet).await.is_err(){break;}},None=>break},
                    n=socket.recv(&mut data)=>match n{Ok(n)=>{let _=incoming.try_send(Bytes::copy_from_slice(&data[..n]));},Err(_)=>break}
                }
            }
        });
        Ok(PacketTunnel::new(
            tx,
            rx,
            gsmlg_vpn_protocol::Reply {
                version: 1,
                status: "ok".into(),
                mtu: 65507,
                ..Default::default()
            },
            "direct",
            vec![task],
        ))
    }
    pub async fn ip(&self, outbound: &str, mtu: u32) -> Result<PacketTunnel> {
        let (_, remote) = self.select_ip(outbound).await?;
        let remote = remote.context(
            "TUN packet mode requires a VPN outbound; direct/reject are handled by system routes",
        )?;
        tokio::time::timeout(Duration::from_secs(15), remote.ip(mtu))
            .await
            .context("VPN IP open timeout")?
    }
    #[cfg(test)]
    pub(crate) fn mark_unhealthy(&self, name: &str) {
        let mut health = self.health.write().unwrap();
        let entry = health.entry(name.to_owned()).or_insert(Health {
            healthy: false,
            latency_ms: 0,
            protocol: String::new(),
        });
        entry.healthy = false;
    }
    pub fn remember_dns(&self, address: IpAddr, domain: String, ttl: u32) {
        let now = Instant::now();
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut cache = self.dns_cache.write().unwrap();
        if ttl == 0 {
            if let Some(entry) = cache.get_mut(&address) {
                entry.names.remove(&domain);
                if !entry.has_live_names(now) {
                    cache.remove(&address);
                }
            }
            return;
        }
        if cache.len() >= MAX_DNS_ADDRESSES && !cache.contains_key(&address) {
            cache.retain(|_, entry| entry.has_live_names(now));
            if cache.len() >= MAX_DNS_ADDRESSES {
                return;
            }
        }
        let entry = cache.entry(address).or_default();
        entry.names.retain(|_, expiry| *expiry > now);
        let expiry = now + Duration::from_secs(ttl.min(86400) as u64);
        if entry.names.len() == MAX_NAMES_PER_ADDRESS && !entry.names.contains_key(&domain) {
            entry.overflow_until = entry.overflow_until.max(Some(expiry));
            return;
        }
        entry.names.insert(domain, expiry);
    }
    pub(crate) fn domain_for(&self, address: IpAddr, now: Instant) -> String {
        let cache = self.dns_cache.read().unwrap();
        let Some(entry) = cache.get(&address) else {
            return String::new();
        };
        if entry.overflow_until.is_some_and(|expiry| expiry > now) {
            return String::new();
        }
        let mut live = entry.names.iter().filter(|(_, expiry)| **expiry > now);
        match (live.next(), live.next()) {
            (Some((name, _)), None) => name.clone(),
            _ => String::new(),
        }
    }
    pub async fn probe_url(&self, name: &str, url: &str) -> Result<Health> {
        let started = Instant::now();
        let uri: http::Uri = url.parse()?;
        let target = crate::config::HttpTarget::from_uri(&uri)?;
        let mut stream = self.tcp_via(name, &target.address).await?;
        if uri.scheme_str() == Some("https") {
            let cfg = crate::config::Outbound {
                address: target.address,
                server_name: target.host,
                token: String::new(),
                token_env: String::new(),
                ca_file: String::new(),
                allow_ping_from: None,
                protocols: vec![],
                dial_timeout_ms: 15000,
                on_connect: String::new(),
                on_disconnect: String::new(),
                mdns: None,
            };
            let tls =
                tokio_rustls::TlsConnector::from(Arc::new(transport::tls(&cfg, b"http/1.1")?));
            stream = Box::new(
                tls.connect(
                    rustls::pki_types::ServerName::try_from(cfg.server_name)?,
                    stream,
                )
                .await?,
            );
        }
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        stream
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    target.authority
                )
                .as_bytes(),
            )
            .await?;
        let mut head = Vec::with_capacity(128);
        loop {
            let byte = stream.read_u8().await?;
            head.push(byte);
            if head.ends_with(b"\r\n") {
                break;
            }
            if head.len() > 1024 {
                bail!("invalid probe response");
            }
        }
        let head = std::str::from_utf8(&head)?;
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .context("invalid HTTP probe response")?
            .parse()?;
        if !(200..400).contains(&status) {
            bail!("probe HTTP status {status}");
        }
        let protocol = self
            .health
            .read()
            .unwrap()
            .get(name)
            .map(|h| h.protocol.clone())
            .unwrap_or_else(|| "direct".into());
        Ok(Health {
            healthy: true,
            latency_ms: started.elapsed().as_millis() as u64,
            protocol,
        })
    }
    pub fn start_health_checks(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let checks = self
            .config
            .groups
            .values()
            .filter(|g| g.kind == "url-test")
            .map(|g| {
                let engine = self.clone();
                let group = g.clone();
                tokio::spawn(async move {
                    let mut interval =
                        tokio::time::interval(Duration::from_secs(group.interval_seconds));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        interval.tick().await;
                        for name in &group.members {
                            let result = tokio::time::timeout(
                                Duration::from_secs(15),
                                engine.probe_url(name, &group.url),
                            )
                            .await;
                            let health = match result {
                                Ok(Ok(h)) => h,
                                Ok(Err(error)) if transport::terminal(&error) => continue,
                                _ => Health {
                                    healthy: false,
                                    latency_ms: 0,
                                    protocol: String::new(),
                                },
                            };
                            engine.health.write().unwrap().insert(name.clone(), health);
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        #[cfg(target_os = "linux")]
        if !self.deferred.is_empty() && !self.config.egress_interface.is_empty() {
            let mut checks = checks;
            let engine = self.clone();
            checks.push(tokio::spawn(async move {
                let mut delay = Duration::from_secs(1);
                while engine.deferred.values().any(|pin| !pin.initialized()) {
                    tokio::time::sleep(delay).await;
                    for (name, pin) in &engine.deferred {
                        if !pin.initialized() {
                            let _ = engine.pin_deferred(name).await;
                        }
                    }
                    delay = (2 * delay).min(Duration::from_secs(30));
                }
            }));
            return checks;
        }
        checks
    }
}
