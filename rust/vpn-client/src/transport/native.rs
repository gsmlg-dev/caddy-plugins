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
    let address: SocketAddr = tokio::net::lookup_host(&config.address)
        .await?
        .next()
        .context("server name returned no addresses")?;
    let bind: SocketAddr = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()?;
    let mut endpoint = quinn::Endpoint::client(bind)?;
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
        let token = config.credential()?;
        let (endpoint, connection) = quic_connection(config, gsmlg_vpn_protocol::ALPN).await?;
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
    ) -> Result<(quinn::SendStream, quinn::RecvStream, Reply)> {
        let (mut send, mut receive) = self.connection.open_bi().await?;
        let mut open = Open::new(mode, self.token.clone());
        open.target = target.into();
        open.mtu = mtu;
        write_open(&mut send, &open).await?;
        let info = read_reply(&mut receive).await?;
        Ok((send, receive, info))
    }
    async fn packet(&self, mode: &str, target: &str, mtu: u32) -> Result<PacketTunnel> {
        if mode == "ip" && self.connection.max_datagram_size().unwrap_or(0) < 1281 {
            bail!("QUIC DATAGRAM payload cannot carry the 1280 byte IP profile");
        }
        let is_ip = mode == "ip";
        let ip_connection = is_ip.then(|| IpConnection(self.connection.clone()));
        let (send, mut receive, info) = self.open(mode, target, mtu).await?;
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
        let conn = self.connection.clone();
        let task = tokio::spawn(async move {
            let _guard = guard;
            let _ip_connection = ip_connection;
            let mut send = send;
            let mut buf = [0; 1];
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
                    _=receive.read(&mut buf)=>break,
                }
            }
            let _ = send.finish();
        });
        Ok(PacketTunnel::new(tx, rx, info, "quic", vec![task]))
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
        self.packet("ip", "", mtu).await
    }
    async fn udp(&self, target: &str) -> Result<PacketTunnel> {
        self.packet("udp", target, 0).await
    }
    async fn tcp(&self, target: &str) -> Result<Stream> {
        let (send, receive, _) = self.open("tcp", target, 0).await?;
        Ok(Box::new(QuicStream { send, receive }))
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        self.dispatcher.abort();
        self.endpoint.close(0u32.into(), b"client stopped");
    }
}
