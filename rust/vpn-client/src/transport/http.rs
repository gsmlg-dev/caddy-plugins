use super::*;
use base64::Engine;
use bytes::{Buf, BytesMut};
use h3::ConnectionState;
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub(super) type H3Request = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
pub(super) type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Associations = Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>;

pub struct H3 {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    requests: H3Request,
    config: Outbound,
    associations: Associations,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub struct AssociationGuard {
    pub map: Associations,
    pub id: u64,
}
impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(&self.id);
    }
}

impl H3 {
    pub async fn connect(config: &Outbound) -> Result<Self> {
        Self::connect_with_dialer(config, &Dialer::default()).await
    }
    pub(super) async fn connect_with_dialer(config: &Outbound, dialer: &Dialer) -> Result<Self> {
        let (endpoint, connection) = native::quic_with_dialer(config, b"h3", dialer).await?;
        let (observed, mut settings) = super::settings::Observed::new(connection.clone());
        let (mut driver, requests) = h3::client::builder()
            .enable_datagram(true)
            .enable_extended_connect(true)
            .max_field_section_size(65536)
            .build(observed)
            .await?;
        let driver_task = tokio::spawn(async move {
            let error = driver.wait_idle().await;
            tracing::debug!(%error,"H3 connection closed");
        });
        let mut pending = TaskGuard(vec![driver_task]);
        let flags = loop {
            if let Some(flags) = *settings.borrow() {
                break flags;
            }
            if settings.changed().await.is_err() {
                bail!("H3 closed before SETTINGS");
            }
        };
        if !flags.0 || !flags.1 {
            endpoint.close(0u32.into(), b"missing extensions");
            bail!("H3 peer requires DATAGRAM and Extended CONNECT support");
        }
        let associations: Associations = Arc::new(Mutex::new(HashMap::new()));
        let conn = connection.clone();
        let routes = associations.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(data) = conn.read_datagram().await {
                let Ok(datagram) = h3_datagram::datagram::Datagram::decode(data) else {
                    continue;
                };
                let id = datagram.stream_id().into_inner();
                let data = datagram.into_payload();
                let Ok((context, payload)) = gsmlg_vpn_protocol::parse_datagram(&data) else {
                    continue;
                };
                if context != 0 {
                    continue;
                }
                let target = routes.lock().unwrap().get(&id).cloned();
                if let Some(target) = target {
                    let _ = target.try_send(Bytes::copy_from_slice(payload));
                }
            }
            routes.lock().unwrap().clear();
        });
        pending.0.push(dispatcher);
        Ok(Self {
            endpoint,
            connection,
            requests,
            config: config.clone(),
            associations,
            tasks: std::mem::take(&mut pending.0),
        })
    }
    async fn request(
        &self,
        mode: &str,
        target: &str,
        offer: Option<&str>,
    ) -> Result<(H3Stream, ::http::Response<()>)> {
        let mut request = request(&self.config, mode, target)?;
        if let Some(offer) = offer {
            request.headers_mut().insert("x-vpn-mdns", offer.parse()?);
        }
        if mode != "tcp" {
            request.extensions_mut().insert(if mode == "ip" {
                h3::ext::Protocol::CONNECT_IP
            } else {
                h3::ext::Protocol::CONNECT_UDP
            });
        }
        let mut sender = self.requests.clone();
        let mut stream = sender.send_request(request).await?;
        let response = stream.recv_response().await?;
        Ok((stream, response))
    }
    async fn packet(&self, mode: &str, target: &str, offer: Option<&str>) -> Result<PacketTunnel> {
        if mode == "ip" && self.connection.max_datagram_size().unwrap_or(0) < 1289 {
            bail!("QUIC DATAGRAM payload cannot carry the 1280 byte IP profile");
        }
        let (stream, response) = self.request(mode, target, offer).await?;
        let info = packet_reply(&response)?;
        let discovery = discovery_selection(offer, &info)?;
        let (control_send, mut control_out) = mpsc::channel::<Bytes>(64);
        let (control_in, control_receive) = mpsc::channel::<Bytes>(64);
        let control_in = if discovery { Some(control_in) } else { None };
        let id = stream.id().into_inner();
        let (incoming, rx) = mpsc::channel(256);
        let (tx, mut outgoing) = mpsc::channel::<Bytes>(256);
        self.associations
            .lock()
            .unwrap()
            .insert(id, incoming.clone());
        let guard = AssociationGuard {
            map: self.associations.clone(),
            id,
        };
        let conn = self.connection.clone();
        let (mut send, mut receive) = stream.split();
        let is_ip = mode == "ip";
        let mut state = if is_ip {
            Some(IPConfiguration::new(&info)?)
        } else {
            None
        };
        let mut control = BytesMut::new();
        while state.as_ref().is_some_and(|s| !s.ready()) {
            let mut data = receive
                .recv_data()
                .await?
                .context("CONNECT-IP closed before address/route capsules")?;
            control.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            drain_capsules_discovery(
                &mut control,
                &incoming,
                false,
                &mut state,
                control_in.as_ref(),
            )?;
        }
        if is_ip {
            send.send_data(Bytes::from(address_request()?)).await?;
        }
        let task = tokio::spawn(async move {
            let _guard = guard;
            loop {
                tokio::select! {
                    data=outgoing.recv()=>match data{Some(data)=>{
                        if is_ip&&data.len()>1280{break;}
                        let mut packet=Vec::with_capacity(data.len()+9);if gsmlg_vpn_protocol::encode_varint(id/4,&mut packet).is_err(){break;}packet.push(0);packet.extend_from_slice(&data);
                        if let Err(error)=conn.send_datagram(Bytes::from(packet)){tracing::debug!(%error,"H3 DATAGRAM send failed");if is_ip||matches!(error,quinn::SendDatagramError::ConnectionLost(_)){break;}}
                    },None=>break},
                    Some(payload)=control_out.recv(),if discovery=>{
                        let Ok(frame)=gsmlg_vpn_protocol::capsule(crate::mdns::CAPSULE,&payload) else{continue};
                        if send.send_data(Bytes::from(frame)).await.is_err(){break;}
                    },
                    chunk=receive.recv_data()=>match chunk{
                        Ok(Some(mut bytes))=>{control.extend_from_slice(&bytes.copy_to_bytes(bytes.remaining()));if drain_capsules_discovery(&mut control,&incoming,false,&mut state,control_in.as_ref()).is_err(){break;}},
                        _=>break,
                    }
                }
            }
            let _ = send.finish().await;
        });
        let mut tunnel = PacketTunnel::new(tx, rx, info, "h3", vec![task]);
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
impl Remote for H3 {
    fn protocol(&self) -> &'static str {
        "h3"
    }
    fn closed(&self) -> bool {
        self.connection.close_reason().is_some() || self.requests.is_closing()
    }
    async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
        self.packet("ip", "", None).await
    }
    async fn ip_with_discovery(&self, _mtu: u32, offer: &str) -> Result<PacketTunnel> {
        self.packet("ip", "", Some(offer)).await
    }
    async fn udp(&self, target: &str) -> Result<PacketTunnel> {
        self.packet("udp", target, None).await
    }
    async fn tcp(&self, target: &str) -> Result<Stream> {
        let (stream, response) = self.request("tcp", target, None).await?;
        let body = TcpResponse::new(&response)?;
        Ok(bridge_h3(stream, body, ()))
    }
}

pub(super) fn bridge_h3(
    stream: H3Stream,
    mut body: TcpResponse,
    guard: impl Send + 'static,
) -> Stream {
    let (mut send, mut receive) = stream.split();
    let (local, bridge) = tokio::io::duplex(65536);
    let (mut read, mut write) = tokio::io::split(bridge);
    let task = tokio::spawn(async move {
        let _guard = guard;
        let up = async {
            let mut b = vec![0; 16384];
            loop {
                let n = read.read(&mut b).await?;
                if n == 0 {
                    send.finish().await?;
                    break;
                }
                send.send_data(Bytes::copy_from_slice(&b[..n])).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let down = async {
            while let Some(mut chunk) = receive.recv_data().await? {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                body.push(&mut write, &bytes).await?;
            }
            body.finish(&mut write).await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    });
    Box::new(ManagedStream::new(local, task))
}

impl Drop for H3 {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.endpoint.close(0u32.into(), b"client stopped");
    }
}

pub struct H2 {
    requests: h2::client::SendRequest<Bytes>,
    config: Outbound,
    closed: Arc<AtomicBool>,
    driver: tokio::task::JoinHandle<()>,
    peer_addr: String,
}
impl H2 {
    pub async fn connect(config: &Outbound) -> Result<Self> {
        Self::connect_with_dialer(config, &Dialer::default()).await
    }
    pub(super) async fn connect_with_dialer(config: &Outbound, dialer: &Dialer) -> Result<Self> {
        let socket = crate::platform::tcp_with_dialer(&config.address, "", "", dialer).await?;
        socket.set_nodelay(true)?;
        let peer_addr = socket.peer_addr()?.to_string();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls(config, b"h2")?));
        let name = rustls::pki_types::ServerName::try_from(config.server_name.clone())?;
        let socket = tls.connect(name, socket).await?;
        if socket.get_ref().1.alpn_protocol() != Some(b"h2") {
            bail!("server did not negotiate h2");
        }
        let mut connection = Self::handshake(config, socket).await?;
        connection.peer_addr = peer_addr;
        Ok(connection)
    }
    async fn handshake(
        config: &Outbound,
        socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> Result<Self> {
        let (requests, connection) = h2::client::Builder::new()
            // The peer's initial SETTINGS replaces this limit, even if it
            // omits MAX_CONCURRENT_STREAMS. A TCP POST needs no extensions.
            .initial_max_send_streams(0)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024)
            .max_header_list_size(65536)
            .handshake(socket)
            .await?;
        let closed = Arc::new(AtomicBool::new(false));
        let state = closed.clone();
        let driver = tokio::spawn(async move {
            let result = connection.await;
            state.store(true, Ordering::Relaxed);
            if let Err(error) = result {
                tracing::debug!(%error,"H2 connection closed");
            }
        });
        let mut pending = TaskGuard(vec![driver]);
        // The transport is ready before any authenticated request is sent.
        let requests = requests.ready().await?;
        while requests.current_max_send_streams() == 0 {
            if closed.load(Ordering::Relaxed) {
                bail!("H2 closed before accepting streams");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok(Self {
            requests,
            config: config.clone(),
            closed,
            driver: pending.0.pop().unwrap(),
            peer_addr: String::new(),
        })
    }
    async fn request(
        &self,
        mode: &str,
        target: &str,
        offer: Option<&str>,
    ) -> Result<(h2::SendStream<Bytes>, ::http::Response<h2::RecvStream>)> {
        let mut request = request(&self.config, mode, target)?;
        if let Some(offer) = offer {
            request.headers_mut().insert("x-vpn-mdns", offer.parse()?);
        }
        if mode != "tcp" {
            if !self.requests.is_extended_connect_protocol_enabled() {
                bail!("H2 peer does not support Extended CONNECT for {mode}");
            }
            request
                .extensions_mut()
                .insert(h2::ext::Protocol::from(if mode == "ip" {
                    "connect-ip"
                } else {
                    "connect-udp"
                }));
        }
        let mut sender = self.requests.clone().ready().await?;
        let (response, send) = sender.send_request(request, false)?;
        Ok((send, response.await?))
    }
    async fn packet(&self, mode: &str, target: &str, offer: Option<&str>) -> Result<PacketTunnel> {
        let (mut send, response) = self.request(mode, target, offer).await?;
        let info = packet_reply(&response)?;
        let discovery = discovery_selection(offer, &info)?;
        let (control_send, mut control_out) = mpsc::channel::<Bytes>(64);
        let (control_in, control_receive) = mpsc::channel::<Bytes>(64);
        let control_in = if discovery { Some(control_in) } else { None };
        let mut receive = response.into_body();
        let is_ip = mode == "ip";
        let (incoming, rx) = mpsc::channel(256);
        let (tx, mut outgoing) = mpsc::channel::<Bytes>(256);
        let mut state = if is_ip {
            Some(IPConfiguration::new(&info)?)
        } else {
            None
        };
        let mut control = BytesMut::new();
        while state.as_ref().is_some_and(|s| !s.ready()) {
            let data = receive
                .data()
                .await
                .context("CONNECT-IP closed before address/route capsules")??;
            let len = data.len();
            control.extend_from_slice(&data);
            drain_capsules_discovery(
                &mut control,
                &incoming,
                true,
                &mut state,
                control_in.as_ref(),
            )?;
            receive.flow_control().release_capacity(len)?;
        }
        if is_ip {
            send_h2(&mut send, Bytes::from(address_request()?)).await?;
        }
        let writer = tokio::spawn(async move {
            loop {
                let encoded = tokio::select! {
                    data=outgoing.recv()=>match data {
                        Some(data)=>{
                            if is_ip && data.len()>1280 {break;}
                            let Ok(payload)=gsmlg_vpn_protocol::datagram(0,&data) else{break};
                            let Ok(encoded)=gsmlg_vpn_protocol::capsule(0,&payload) else{break};encoded
                        },None=>break,
                    },
                    Some(payload)=control_out.recv(),if discovery=>{
                        let Ok(encoded)=gsmlg_vpn_protocol::capsule(crate::mdns::CAPSULE,&payload) else{continue};encoded
                    }
                };
                if send_h2(&mut send, Bytes::from(encoded)).await.is_err() {
                    break;
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        });
        let reader = tokio::spawn(async move {
            while let Some(Ok(data)) = receive.data().await {
                let len = data.len();
                control.extend_from_slice(&data);
                if drain_capsules_discovery(
                    &mut control,
                    &incoming,
                    true,
                    &mut state,
                    control_in.as_ref(),
                )
                .is_err()
                {
                    break;
                }
                if receive.flow_control().release_capacity(len).is_err() {
                    break;
                }
            }
        });
        let mut tunnel = PacketTunnel::new(tx, rx, info, "h2", vec![writer, reader]);
        tunnel.remote_addr = self.peer_addr.clone();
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
impl Remote for H2 {
    fn protocol(&self) -> &'static str {
        "h2"
    }
    fn closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    async fn ip(&self, _mtu: u32) -> Result<PacketTunnel> {
        self.packet("ip", "", None).await
    }
    async fn ip_with_discovery(&self, _mtu: u32, offer: &str) -> Result<PacketTunnel> {
        self.packet("ip", "", Some(offer)).await
    }
    async fn udp(&self, target: &str) -> Result<PacketTunnel> {
        self.packet("udp", target, None).await
    }
    async fn tcp(&self, target: &str) -> Result<Stream> {
        let (send, response) = self.request("tcp", target, None).await?;
        let body = TcpResponse::new(&response)?;
        Ok(bridge_h2(send, response.into_body(), body, ()))
    }
}

pub(super) fn bridge_h2(
    mut send: h2::SendStream<Bytes>,
    mut receive: h2::RecvStream,
    mut body: TcpResponse,
    guard: impl Send + 'static,
) -> Stream {
    let (local, bridge) = tokio::io::duplex(65536);
    let (mut read, mut write) = tokio::io::split(bridge);
    let task = tokio::spawn(async move {
        let _guard = guard;
        let up = async {
            let mut b = vec![0; 16384];
            loop {
                let n = read.read(&mut b).await?;
                if n == 0 {
                    send.send_data(Bytes::new(), true)?;
                    break;
                }
                send_h2(&mut send, Bytes::copy_from_slice(&b[..n])).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let down = async {
            while let Some(data) = receive.data().await {
                let data = data?;
                let n = data.len();
                body.push(&mut write, &data).await?;
                receive.flow_control().release_capacity(n)?;
            }
            body.finish(&mut write).await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    });
    Box::new(ManagedStream::new(local, task))
}

impl Drop for H2 {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

async fn send_h2(stream: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let capacity = futures_util::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .context("H2 stream closed")??;
        if capacity == 0 {
            continue;
        }
        let n = data.len().min(capacity);
        stream.send_data(data.split_to(n), false)?;
    }
    Ok(())
}

fn request(config: &Outbound, mode: &str, target: &str) -> Result<::http::Request<()>> {
    let token = config.credential()?;
    let path = if mode == "ip" {
        "/.well-known/masque/ip/*/*/".to_owned()
    } else {
        let (host, port) = crate::config::split_host_port(target)?;
        let prefix = if mode == "tcp" {
            "/.well-known/gsmlg/tcp"
        } else {
            "/.well-known/masque/udp"
        };
        format!(
            "{prefix}/{}/{port}/",
            gsmlg_vpn_protocol::path_variable(&host)
        )
    };
    let (_, port) = crate::config::split_host_port(&config.address)?;
    let host = if config.server_name.contains(':') {
        format!("[{}]", config.server_name)
    } else {
        config.server_name.clone()
    };
    let uri = format!("https://{host}:{port}{path}");
    let mut builder = ::http::Request::builder()
        .method(if mode == "tcp" { "POST" } else { "CONNECT" })
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    if mode == "tcp" {
        builder = builder
            .header("content-type", "application/octet-stream")
            .header("x-vpn-tcp-framing", "length16");
    } else {
        builder = builder.header("capsule-protocol", "?1");
        if mode == "ip" {
            builder = builder.header("x-vpn-dhcp-options", "1");
        }
    }
    Ok(builder.body(())?)
}

// A logical FIN closes only the downstream side of the bridge. Keep the
// HTTP request open until the user has finished uploading.
#[derive(PartialEq, Eq)]
enum Framing {
    Raw,
    Length16,
    Chunked,
}

pub(super) struct TcpResponse {
    framing: Framing,
    buffer: BytesMut,
    fin: bool,
}
impl TcpResponse {
    fn new<B>(response: &::http::Response<B>) -> Result<Self> {
        if response.status() != ::http::StatusCode::OK {
            bail!("VPN rejected TCP POST: HTTP {}", response.status());
        }
        let framing = match response.headers().get("x-vpn-tcp-framing") {
            Some(value) if value == "length16" => Framing::Length16,
            None => Framing::Raw,
            _ => bail!("unsupported TCP response framing"),
        };
        Ok(Self::with_framing(framing))
    }

    pub(super) fn proxy(chunked: bool) -> Self {
        Self::with_framing(if chunked {
            Framing::Chunked
        } else {
            Framing::Raw
        })
    }

    fn with_framing(framing: Framing) -> Self {
        Self {
            framing,
            buffer: BytesMut::new(),
            fin: false,
        }
    }

    async fn push(&mut self, dst: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
        if self.framing == Framing::Raw {
            dst.write_all(data).await?;
            return Ok(());
        }
        self.buffer.extend_from_slice(data);
        while !self.buffer.is_empty() {
            if self.fin {
                bail!("TCP response data after FIN");
            }
            let (header, n, trailer) = if self.framing == Framing::Chunked {
                // Caddy's H2 CONNECT framing uses Go's chunked writer. Its
                // zero chunk is a logical FIN with no final trailer section.
                let Some(end) = self.buffer.windows(2).position(|w| w == b"\r\n") else {
                    if self.buffer.len() > 16
                        && !(self.buffer.len() == 17 && self.buffer[16] == b'\r')
                    {
                        bail!("oversized proxy chunk header");
                    }
                    break;
                };
                if end == 0 || end > 16 || !self.buffer[..end].iter().all(u8::is_ascii_hexdigit) {
                    bail!("invalid proxy chunk header");
                }
                let n = usize::from_str_radix(std::str::from_utf8(&self.buffer[..end])?, 16)?;
                if n > 1024 * 1024 {
                    bail!("oversized proxy response chunk");
                }
                (end + 2, n, if n == 0 { 0 } else { 2 })
            } else {
                if self.buffer.len() < 2 {
                    break;
                }
                (
                    2,
                    u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize,
                    0,
                )
            };
            if self.buffer.len() < header + n + trailer {
                break;
            }
            self.buffer.advance(header);
            if n == 0 {
                self.fin = true;
                dst.shutdown().await?;
            } else {
                if trailer != 0 && &self.buffer[n..n + 2] != b"\r\n" {
                    bail!("invalid proxy chunk terminator");
                }
                dst.write_all(&self.buffer.split_to(n)).await?;
                self.buffer.advance(trailer);
            }
        }
        Ok(())
    }

    async fn finish(&self, dst: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        if self.framing != Framing::Raw && !self.fin {
            bail!("truncated TCP response");
        }
        if !self.fin {
            dst.shutdown().await?;
        }
        Ok(())
    }
}

fn packet_reply<B>(response: &::http::Response<B>) -> Result<Reply> {
    if !response.status().is_success() {
        if response
            .headers()
            .get("x-vpn-error")
            .is_some_and(|code| code == "lease_unavailable")
        {
            bail!("VPN rejected CONNECT (lease_unavailable)");
        }
        bail!("VPN rejected CONNECT: HTTP {}", response.status());
    }
    if response
        .headers()
        .get("capsule-protocol")
        .and_then(|v| v.to_str().ok())
        != Some("?1")
    {
        bail!("peer did not negotiate Capsule-Protocol");
    }
    let encoded = response
        .headers()
        .get("x-vpn-config")
        .context("missing X-VPN-Config response")?
        .to_str()?;
    if encoded.len() > gsmlg_vpn_protocol::MAX_CONTROL * 2 {
        bail!("VPN response metadata too large");
    }
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded)?;
    let reply: Reply = gsmlg_vpn_protocol::decode_json(&data)?;
    reply.validate()?;
    if reply.status != "ok" {
        bail!("VPN rejected CONNECT ({})", reply.code);
    }
    Ok(reply)
}

#[cfg(test)]
fn drain_capsules(
    buffer: &mut BytesMut,
    incoming: &mpsc::Sender<Bytes>,
    allow_datagrams: bool,
    state: &mut Option<IPConfiguration>,
) -> Result<()> {
    drain_capsules_discovery(buffer, incoming, allow_datagrams, state, None)
}
fn drain_capsules_discovery(
    buffer: &mut BytesMut,
    incoming: &mpsc::Sender<Bytes>,
    allow_datagrams: bool,
    state: &mut Option<IPConfiguration>,
    discovery: Option<&mpsc::Sender<Bytes>>,
) -> Result<()> {
    if buffer.len() > gsmlg_vpn_protocol::MAX_CAPSULE + 16 {
        bail!("capsule receive buffer exceeded");
    }
    loop {
        match gsmlg_vpn_protocol::parse_capsule(buffer) {
            Ok((kind, payload, length)) => {
                if kind == 0 {
                    if !allow_datagrams {
                        bail!("H3 DATAGRAM profile rejects reliable data capsules");
                    }
                    let (context, packet) = gsmlg_vpn_protocol::parse_datagram(payload)?;
                    if context == 0 {
                        let _ = incoming.try_send(Bytes::copy_from_slice(packet));
                    }
                }
                if kind == crate::mdns::CAPSULE
                    && let Some(discovery) = discovery
                    && crate::mdns::Frame::decode(payload).is_ok()
                {
                    let _ = discovery.try_send(Bytes::copy_from_slice(payload));
                }
                if let Some(state) = state {
                    state.capsule(kind, payload)?;
                }
                buffer.advance(length);
            }
            Err(gsmlg_vpn_protocol::Error::Truncated) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

struct IPConfiguration {
    addresses: std::collections::BTreeSet<ipnet::IpNet>,
    routes: Vec<gsmlg_vpn_protocol::Route>,
    addresses_seen: bool,
    routes_seen: bool,
}
impl IPConfiguration {
    fn new(info: &Reply) -> Result<Self> {
        if info.mtu != 1280 || info.context_id != 0 {
            bail!("CONNECT-IP requires context 0 and MTU 1280");
        }
        let addresses = info
            .addresses
            .iter()
            .map(|p| p.parse())
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self {
            addresses,
            routes: gsmlg_vpn_protocol::routes_from_prefixes(&info.routes)?,
            addresses_seen: false,
            routes_seen: false,
        })
    }
    fn ready(&self) -> bool {
        self.addresses_seen && self.routes_seen
    }
    fn capsule(&mut self, kind: u64, payload: &[u8]) -> Result<()> {
        match kind {
            1 => {
                let addresses = gsmlg_vpn_protocol::decode_addresses(payload)?
                    .into_iter()
                    .filter(|a| {
                        !(a.request_id != 0
                            && a.prefix.addr().is_unspecified()
                            && a.prefix.prefix_len()
                                == if a.prefix.addr().is_ipv4() { 32 } else { 128 })
                    })
                    .map(|a| a.prefix)
                    .collect();
                if self.addresses != addresses {
                    bail!(
                        "CONNECT-IP address assignment differs from session metadata; reconnect required"
                    );
                }
                self.addresses_seen = true;
            }
            3 => {
                if self.routes != gsmlg_vpn_protocol::decode_routes(payload)? {
                    bail!("CONNECT-IP route advertisement changed; reconnect required");
                }
                self.routes_seen = true;
            }
            _ => {}
        }
        Ok(())
    }
}
fn address_request() -> Result<Vec<u8>> {
    let addresses = [
        gsmlg_vpn_protocol::Address {
            request_id: 1,
            prefix: "0.0.0.0/32".parse()?,
        },
        gsmlg_vpn_protocol::Address {
            request_id: 2,
            prefix: "::/128".parse()?,
        },
    ];
    Ok(gsmlg_vpn_protocol::capsule(
        2,
        &gsmlg_vpn_protocol::encode_addresses(&addresses)?,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_failure_preserves_the_protocol_error() {
        let response = ::http::Response::builder()
            .status(403)
            .header("x-vpn-error", "lease_unavailable")
            .body(())
            .unwrap();
        let err = packet_reply(&response).unwrap_err();
        assert!(err.to_string().contains("lease_unavailable"));
    }

    #[tokio::test]
    async fn tcp_response_decodes_split_frames_and_rejects_invalid_fin() {
        let response = ::http::Response::builder()
            .header("x-vpn-tcp-framing", "length16")
            .body(())
            .unwrap();
        let mut body = TcpResponse::new(&response).unwrap();
        let (mut input, mut output) = tokio::io::duplex(32);
        for byte in b"\x00\x03abc\x00\x02de\x00\x00" {
            body.push(&mut input, &[*byte]).await.unwrap();
        }
        let mut received = Vec::new();
        output.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"abcde");
        body.finish(&mut input).await.unwrap();
        assert!(body.push(&mut input, b"x").await.is_err());

        let mut truncated = TcpResponse::new(&response).unwrap();
        truncated.push(&mut input, b"\x00\x02a").await.unwrap();
        assert!(truncated.finish(&mut input).await.is_err());
    }

    #[tokio::test]
    async fn proxy_chunks_handle_fragmentation_and_require_a_clean_fin() {
        let mut body = TcpResponse::proxy(true);
        let mut dst = Vec::new();
        for byte in b"0000000000000003\r\nabc\r\n2\r\nde\r\n0\r\n" {
            body.push(&mut dst, &[*byte]).await.unwrap();
        }
        body.finish(&mut dst).await.unwrap();
        assert_eq!(dst, b"abcde");
        assert!(body.push(&mut dst, b"x").await.is_err());

        for bad in [
            "g\r\n",
            "\r\n",
            "1\r\na--",
            "100001\r\n",
            "00000000000000000",
            "0\r\nx",
        ] {
            assert!(
                TcpResponse::proxy(true)
                    .push(&mut dst, bad.as_bytes())
                    .await
                    .is_err(),
                "{bad:?}"
            );
        }
        for short in ["2\r\na", "1\r\na\r\n", "0\r"] {
            let mut body = TcpResponse::proxy(true);
            body.push(&mut dst, short.as_bytes()).await.unwrap();
            assert!(body.finish(&mut dst).await.is_err(), "{short:?}");
        }
    }

    #[tokio::test]
    async fn tcp_response_without_framing_preserves_raw_bytes() {
        let mut body = TcpResponse::new(&::http::Response::new(())).unwrap();
        let mut dst = Vec::new();
        body.push(&mut dst, b"\x00\x00raw").await.unwrap();
        body.finish(&mut dst).await.unwrap();
        assert_eq!(dst, b"\x00\x00raw");
    }

    #[tokio::test]
    async fn h2_without_extended_connect_accepts_only_tcp_post() {
        let config: Outbound = serde_json::from_value(serde_json::json!({
            "address":"127.0.0.1:443", "server_name":"vpn.test", "token":"test"
        }))
        .unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), "POST");
            respond
                .send_response(::http::Response::new(()), true)
                .unwrap();
            assert!(connection.accept().await.is_none());
        });
        tokio::time::timeout(config.timeout(), async {
            let remote = H2::handshake(&config, client).await.unwrap();
            let _tcp = remote.tcp("example.test:443").await.unwrap();
            for mode in ["ip", "udp"] {
                let error = remote
                    .request(mode, "example.test:53", None)
                    .await
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("Extended CONNECT"));
            }
        })
        .await
        .unwrap();
        peer.await.unwrap();
    }

    #[test]
    fn connect_ip_capsules_require_same_effective_configuration() {
        let info = Reply {
            version: 1,
            status: "ok".into(),
            mtu: 1280,
            addresses: vec!["10.77.0.2/32".into()],
            routes: vec!["0.0.0.0/0".into()],
            ..Default::default()
        };
        let mut state = IPConfiguration::new(&info).unwrap();
        let assignments = [
            gsmlg_vpn_protocol::Address {
                request_id: 0,
                prefix: "10.77.0.2/32".parse().unwrap(),
            },
            gsmlg_vpn_protocol::Address {
                request_id: 1,
                prefix: "10.77.0.2/32".parse().unwrap(),
            },
            gsmlg_vpn_protocol::Address {
                request_id: 2,
                prefix: "::/128".parse().unwrap(),
            },
        ];
        state
            .capsule(
                1,
                &gsmlg_vpn_protocol::encode_addresses(&assignments).unwrap(),
            )
            .unwrap();
        state
            .capsule(
                3,
                &gsmlg_vpn_protocol::encode_routes(
                    &gsmlg_vpn_protocol::routes_from_prefixes(&info.routes).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        assert!(state.ready());
        let changed = [gsmlg_vpn_protocol::Address {
            request_id: 0,
            prefix: "10.77.0.3/32".parse().unwrap(),
        }];
        assert!(
            state
                .capsule(1, &gsmlg_vpn_protocol::encode_addresses(&changed).unwrap())
                .is_err()
        );
        let (tx, _rx) = mpsc::channel(1);
        let mut buffer = BytesMut::from(
            gsmlg_vpn_protocol::capsule(0, &[0, 1, 2, 3])
                .unwrap()
                .as_slice(),
        );
        assert!(drain_capsules(&mut buffer, &tx, false, &mut None).is_err());
    }
}
