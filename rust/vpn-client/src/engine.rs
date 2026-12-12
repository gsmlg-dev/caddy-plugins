use crate::{
    config::{Config, split_host_port},
    transport::{self, PacketTunnel, Remote, Stream},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use gsmlg_vpn_rules::{Metadata, Policy, normalize_outbound};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
};

#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub healthy: bool,
    pub latency_ms: u64,
    pub protocol: String,
}

#[cfg(test)]
mod tests {
    use super::*;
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
#[derive(Clone)]
pub struct DnsEntry {
    pub domain: String,
    pub expires: Instant,
}

pub struct Engine {
    pub config: Config,
    pub policy: Policy,
    remotes: BTreeMap<String, Mutex<Option<Arc<dyn Remote>>>>,
    pub health: RwLock<BTreeMap<String, Health>>,
    pub dns_cache: RwLock<BTreeMap<IpAddr, DnsEntry>>,
}

impl Engine {
    #[cfg(test)]
    pub(crate) async fn inject_remote(&self, name: &str, remote: Arc<dyn Remote>) {
        *self.remotes.get(name).unwrap().lock().await = Some(remote);
    }
    pub fn new(config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        let policy = config.policy()?;
        let remotes = config
            .outbounds
            .keys()
            .map(|n| (n.clone(), Mutex::new(None)))
            .collect();
        Ok(Arc::new(Self {
            config,
            policy,
            remotes,
            health: RwLock::new(BTreeMap::new()),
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
                if let Some(entry) = self.dns_cache.read().unwrap().get(&ip)
                    && entry.expires > Instant::now()
                {
                    meta.domain = entry.domain.clone();
                }
            }
            Err(_) => meta.domain = host,
        };
        Ok(meta)
    }
    pub async fn named(&self, name: &str) -> Result<Arc<dyn Remote>> {
        let cfg = self
            .config
            .outbounds
            .get(name)
            .context("target is not a VPN outbound")?;
        let mut remote = self.remotes.get(name).unwrap().lock().await;
        if let Some(remote) = remote.as_ref()
            && !remote.closed()
        {
            return Ok(remote.clone());
        }
        let started = Instant::now();
        match transport::connect(cfg).await {
            Ok(connection) => {
                self.health.write().unwrap().insert(
                    name.into(),
                    Health {
                        healthy: true,
                        latency_ms: started.elapsed().as_millis() as u64,
                        protocol: connection.protocol().into(),
                    },
                );
                *remote = Some(connection.clone());
                Ok(connection)
            }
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
        let name = normalize_outbound(name);
        if let Some(group) = self.config.groups.get(&name) {
            let mut members = group.members.clone();
            match group.kind.as_str() {
                "select" => {
                    members = vec![if group.selected.is_empty() {
                        members[0].clone()
                    } else {
                        group.selected.clone()
                    }]
                }
                "url-test" => {
                    let health = self.health.read().unwrap();
                    members.sort_by_key(|name| {
                        health
                            .get(name)
                            .map(|h| if h.healthy { h.latency_ms } else { u64::MAX })
                            .unwrap_or(u64::MAX - 1)
                    });
                }
                "fallback" => {
                    let health = self.health.read().unwrap();
                    members
                        .sort_by_key(|name| health.get(name).map(|h| !h.healthy).unwrap_or(false));
                }
                _ => {}
            }
            members.iter().flat_map(|m| self.candidates(m)).collect()
        } else {
            vec![name]
        }
    }
    pub async fn select(&self, name: &str) -> Result<(String, Option<Arc<dyn Remote>>)> {
        let mut errors = vec![];
        for candidate in self.candidates(name) {
            if candidate == "reject" {
                bail!("traffic rejected by routing policy");
            }
            if candidate == "direct" {
                return Ok((candidate, None));
            }
            match self.named(&candidate).await {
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
    pub async fn tcp(&self, meta: &Metadata, target: &str) -> Result<Stream> {
        let decision = self.policy.decide(meta);
        self.tcp_via(&decision.outbound, target).await
    }
    pub async fn tcp_via(&self, outbound: &str, target: &str) -> Result<Stream> {
        let (_, remote) = self.select(outbound).await?;
        if let Some(remote) = remote {
            tokio::time::timeout(Duration::from_secs(15), remote.tcp(target))
                .await
                .context("VPN TCP open timeout")?
        } else {
            let socket = tokio::time::timeout(
                Duration::from_secs(15),
                crate::platform::tcp_connect(
                    target,
                    &self.config.dns_upstream,
                    &self.config.egress_interface,
                ),
            )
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
        let dest = crate::platform::resolve(
            target,
            &self.config.dns_upstream,
            &self.config.egress_interface,
        )
        .await?
        .into_iter()
        .next()
        .context("target DNS returned no addresses")?;
        let socket = crate::platform::udp_socket(dest, &self.config.egress_interface).await?;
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
        let (_, remote) = self.select(outbound).await?;
        let remote = remote.context(
            "TUN packet mode requires a VPN outbound; direct/reject are handled by system routes",
        )?;
        tokio::time::timeout(Duration::from_secs(15), remote.ip(mtu))
            .await
            .context("VPN IP open timeout")?
    }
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
        let mut cache = self.dns_cache.write().unwrap();
        if ttl == 0 {
            cache.remove(&address);
            return;
        }
        if cache.len() >= 65536 {
            cache.retain(|_, v| v.expires > now);
            if cache.len() >= 65536
                && let Some(key) = cache.keys().next().copied()
            {
                cache.remove(&key);
            }
        }
        cache.insert(
            address,
            DnsEntry {
                domain: domain.trim_end_matches('.').to_ascii_lowercase(),
                expires: now + Duration::from_secs(ttl.min(86400) as u64),
            },
        );
    }
    pub async fn probe_url(&self, name: &str, url: &str) -> Result<Health> {
        let started = Instant::now();
        let uri: http::Uri = url.parse()?;
        let host = uri.host().context("probe URL has no host")?;
        let secure = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut stream = self.tcp_via(name, &target).await?;
        if secure {
            let cfg = crate::config::Outbound {
                address: target.clone(),
                server_name: host.into(),
                token: String::new(),
                token_env: String::new(),
                ca_file: String::new(),
                protocols: vec![],
                dial_timeout_ms: 15000,
            };
            let tls =
                tokio_rustls::TlsConnector::from(Arc::new(transport::tls(&cfg, b"http/1.1")?));
            stream = Box::new(
                tls.connect(
                    rustls::pki_types::ServerName::try_from(host.to_string())?,
                    stream,
                )
                .await?,
            );
        }
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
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
        self.config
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
            .collect()
    }
}
