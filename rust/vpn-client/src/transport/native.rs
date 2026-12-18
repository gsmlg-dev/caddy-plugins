use super::*;
use std::{collections::HashMap, net::SocketAddr, sync::Mutex, time::Duration};

// Context zero cannot be reused after IP Open, even on cancellation or
// ambiguous failure. A new IP association must get a fresh QUIC connection.
struct IpConnection(quinn::Connection);
impl Drop for IpConnection {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"IP association ended");
    }
}

pub struct Native {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    token: String,
    associations: Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>,
    dispatcher: tokio::task::JoinHandle<()>,
}

pub async fn quic_connection(
    config: &Outbound,
    alpn: &[u8],
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    quic_with_dialer(config, alpn, &Dialer::default()).await
}

pub(super) async fn quic_with_dialer(
    config: &Outbound,
    alpn: &[u8],
    dialer: &Dialer,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let address: SocketAddr = tokio::net::lookup_host(&config.address)
        .await?
        .next()
        .context("server name returned no addresses")?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        dialer.udp(address)?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls(config, alpn)?)?;
    let mut quic = quinn::ClientConfig::new(Arc::new(crypto));
    let mut settings = quinn::TransportConfig::default();
    settings.initial_mtu(1400);
    settings.keep_alive_interval(Some(Duration::from_secs(15)));
    settings.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    settings.datagram_send_buffer_size(2 * 1024 * 1024);
    quic.transport_config(Arc::new(settings));
    endpoint.set_default_client_config(quic);
    let connection = endpoint.connect(address, &config.server_name)?.await?;
    if connection.max_datagram_size().is_none() {
        bail!("peer did not negotiate QUIC DATAGRAM");
    }
    Ok((endpoint, connection))
}

impl Native {
    pub async fn connect(config: &Outbound) -> Result<Self> {
        Self::connect_with_dialer(config, &Dialer::default()).await
    }
    pub(super) async fn connect_with_dialer(config: &Outbound, dialer: &Dialer) -> Result<Self> {
        let token = config.credential()?;
        let (endpoint, connection) =
            quic_with_dialer(config, gsmlg_vpn_protocol::ALPN, dialer).await?;
        let associations = Arc::new(Mutex::new(HashMap::<u64, mpsc::Sender<Bytes>>::new()));
        let read_connection = connection.clone();
        let routes = associations.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(data) = read_connection.read_datagram().await {
                let Ok((id, payload)) = gsmlg_vpn_protocol::parse_datagram(&data) else {
                    continue;
                };
                let target = routes.lock().unwrap().get(&id).cloned();
                if let Some(target) = target {
                    let _ = target.try_send(Bytes::copy_from_slice(payload));
                }
            }
            routes.lock().unwrap().clear();
        });
        Ok(Self {
            endpoint,
            connection,
            token,
            associations,
            dispatcher,
        })
    }
    async fn open(
        &self,
        mode: &str,
        target: &str,
        mtu: u32,
        offer: Option<&str>,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, Reply)> {
        let (mut send, mut receive) = self.connection.open_bi().await?;
        let mut open = Open::new(mode, self.token.clone());
        open.target = target.into();
        open.mtu = mtu;
        if mode == "ip" {
            open.capabilities.push("dhcp-options-v1".into());
        }
        if let Some(offer) = offer {
            open.capabilities.push(offer.into());
        }
        write_open(&mut send, &open).await?;
        let info = read_reply(&mut receive).await?;
        Ok((send, receive, info))
    }
    async fn packet(
        &self,
        mode: &str,
        target: &str,
        mtu: u32,
        offer: Option<&str>,
    ) -> Result<PacketTunnel> {
        if mode == "ip" && self.connection.max_datagram_size().unwrap_or(0) < 1281 {
            bail!("QUIC DATAGRAM payload cannot carry the 1280 byte IP profile");
        }
        let is_ip = mode == "ip";
        let ip_connection = is_ip.then(|| IpConnection(self.connection.clone()));
        let (send, mut receive, info) = self.open(mode, target, mtu, offer).await?;
        let discovery = discovery_selection(offer, &info)?;
        let context = info.context_id;
        if (mode == "ip" && context != 0) || (mode == "udp" && context == 0) {
            bail!("server returned invalid association context");
        }
        if is_ip && info.mtu != 1280 {
            bail!("server did not assign the MTU 1280 IP profile");
        }
        let (incoming, rx) = mpsc::channel(256);
        let (tx, mut outgoing) = mpsc::channel::<Bytes>(256);
        {
            let mut associations = self.associations.lock().unwrap();
            if associations.contains_key(&context) {
                bail!("duplicate active datagram context");
            }
            associations.insert(context, incoming);
        }
        let guard = super::http::AssociationGuard {
            map: self.associations.clone(),
            id: context,
        };
        let (control_send, mut control_out) = mpsc::channel::<Bytes>(64);
        let (control_in, control_receive) = mpsc::channel(64);
        let (closed, mut close) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            let _ip_connection = ip_connection;
            let _guard = guard;
            let _closed = closed;
            while let Ok((kind, payload)) = read_capsule(&mut receive).await {
                if discovery
                    && kind == crate::mdns::CAPSULE
                    && crate::mdns::Frame::decode(&payload).is_ok()
                {
                    let _ = control_in.try_send(Bytes::from(payload));
                }
            }
        });
        let conn = self.connection.clone();
        let reader_abort = reader.abort_handle();
        let task = tokio::spawn(async move {
            let mut send = send;
            loop {
                tokio::select! {
                    data=outgoing.recv()=>match data {
                        Some(data)=>{
                            if is_ip&&data.len()>1280{break;}
                            let encoded=match gsmlg_vpn_protocol::datagram(context,&data){Ok(v)=>v,Err(_)=>break};
                            if let Err(err)=conn.send_datagram(Bytes::from(encoded)){tracing::debug!(%err,"native DATAGRAM send failed");if is_ip||matches!(err,quinn::SendDatagramError::ConnectionLost(_)){break;}}
                        },
                        None=>break,
                    },
                    Some(payload)=control_out.recv(),if discovery=>{
                        let Ok(frame)=gsmlg_vpn_protocol::capsule(crate::mdns::CAPSULE,&payload) else{continue};
                        if send.write_all(&frame).await.is_err(){break;}
                    },
                    _=&mut close=>break,
                }
            }
            reader_abort.abort();
            let _ = send.finish();
        });
        let mut tunnel = PacketTunnel::new(tx, rx, info, "quic", vec![task, reader]);
        tunnel.remote_addr = self.connection.remote_address().to_string();
        tunnel.quic_connection = Some(self.connection.clone());
        if discovery {
            tunnel.discovery = Some(DiscoveryChannel {
                send: control_send,
                receive: control_receive,
            });
        }
        Ok(tunnel)
    }
}

#[async_trait::async_trait]
impl Remote for Native {
    fn protocol(&self) -> &'static str {
        "quic"
    }
    fn closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }
    async fn ip(&self, mtu: u32) -> Result<PacketTunnel> {
        self.packet("ip", "", mtu, None).await
    }
    async fn ip_with_discovery(&self, mtu: u32, offer: &str) -> Result<PacketTunnel> {
        self.packet("ip", "", mtu, Some(offer)).await
    }
    async fn udp(&self, target: &str) -> Result<PacketTunnel> {
        self.packet("udp", target, 0, None).await
    }
    async fn tcp(&self, target: &str) -> Result<Stream> {
        let (send, receive, _) = self.open("tcp", target, 0, None).await?;
        Ok(Box::new(QuicStream { send, receive }))
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        self.dispatcher.abort();
        self.endpoint.close(0u32.into(), b"client stopped");
    }
}
