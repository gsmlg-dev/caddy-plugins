use crate::{
    config::Outbound,
    dialer::{Dialer, ProtectionFailed},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use gsmlg_vpn_protocol::{MAX_CONTROL, Open, Reply};
use std::{pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};
pub mod forward_proxy;
pub mod http;
pub mod native;
mod settings;

pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}
pub type Stream = Box<dyn ByteStream>;

/// The transport selected for an individual TCP open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpTransport {
    H3,
    Quic,
    H2,
    Direct,
}

pub struct TaskGuard(pub Vec<tokio::task::JoinHandle<()>>);
impl Drop for TaskGuard {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

pub struct ManagedStream {
    io: tokio::io::DuplexStream,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
    read_eof: bool,
    sent_fin: bool,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl ManagedStream {
    fn new(io: tokio::io::DuplexStream, task: tokio::task::JoinHandle<Result<()>>) -> Self {
        Self {
            io,
            task: Some(task),
            read_eof: false,
            sent_fin: false,
            deadline: None,
        }
    }

    // An application can drop the proxy immediately after both half-closes.
    // First drain queued DATA and wait for the gateway's actual HTTP EOF.
    fn poll_finish(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let Some(task) = &mut self.task else {
            return Poll::Ready(Ok(()));
        };
        if !(task.is_finished() || self.read_eof && self.sent_fin) {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(result) = Pin::new(task).poll(cx) {
            self.task = None;
            return Poll::Ready(
                result
                    .map_err(std::io::Error::other)?
                    .map_err(std::io::Error::other),
            );
        }
        let deadline = self.deadline.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep(std::time::Duration::from_secs(10)))
        });
        std::task::ready!(deadline.as_mut().poll(cx));
        Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
    }
}
impl Drop for ManagedStream {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
impl AsyncRead for ManagedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let space = buf.remaining();
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if space != 0 && buf.remaining() == space {
            self.read_eof = true;
            return self.poll_finish(cx);
        }
        std::task::Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ManagedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.io).poll_shutdown(cx))?;
        self.sent_fin = true;
        self.poll_finish(cx)
    }
}

pub struct DiscoveryChannel {
    pub send: mpsc::Sender<Bytes>,
    pub receive: mpsc::Receiver<Bytes>,
}
pub struct PacketTunnel {
    pub send: mpsc::Sender<Bytes>,
    pub receive: mpsc::Receiver<Bytes>,
    pub info: Reply,
    pub protocol: &'static str,
    pub remote_addr: String,
    pub discovery: Option<DiscoveryChannel>,
    pub(crate) quic_connection: Option<quinn::Connection>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl PacketTunnel {
    /// Stop and join the association's packet pumps without stopping the engine.
    pub async fn shutdown(&mut self) -> Result<()> {
        for task in &self.tasks {
            task.abort();
        }
        let mut result = Ok(());
        for task in self.tasks.drain(..) {
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                result = Err(error.into());
            }
        }
        result
    }

    pub fn new(
        send: mpsc::Sender<Bytes>,
        receive: mpsc::Receiver<Bytes>,
        info: Reply,
        protocol: &'static str,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    ) -> Self {
        Self {
            send,
            receive,
            info,
            protocol,
            remote_addr: String::new(),
            discovery: None,
            quic_connection: None,
            tasks,
        }
    }
}
impl Drop for PacketTunnel {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(crate) fn quic_disconnect_reason(reason: Option<&quinn::ConnectionError>) -> &'static str {
    match reason {
        Some(quinn::ConnectionError::TimedOut) => "timeout",
        _ => "unknown",
    }
}

pub(crate) fn quic_timeout_elapsed(
    reason: Option<&quinn::ConnectionError>,
    last_data: std::time::Instant,
    observed: std::time::Instant,
) -> Option<std::time::Duration> {
    (quic_disconnect_reason(reason) == "timeout")
        .then(|| observed.saturating_duration_since(last_data))
}

#[async_trait::async_trait]
pub trait Remote: Send + Sync {
    fn protocol(&self) -> &'static str;
    fn closed(&self) -> bool;
    async fn ip(&self, mtu: u32) -> Result<PacketTunnel>;
    async fn ip_with_discovery(&self, mtu: u32, _offer: &str) -> Result<PacketTunnel> {
        self.ip(mtu).await
    }
    async fn udp(&self, target: &str) -> Result<PacketTunnel>;
    async fn tcp(&self, target: &str) -> Result<Stream>;
}

pub async fn connect(config: &Outbound) -> Result<Arc<dyn Remote>> {
    connect_with_dialer(config, &Dialer::default()).await
}

pub async fn connect_with_dialer(config: &Outbound, dialer: &Dialer) -> Result<Arc<dyn Remote>> {
    // Local trust and credential errors are configuration failures, never fallback signals.
    config
        .credential()
        .map_err(|e| FatalConnect(format!("{e:#}")))?;
    tls(config, b"h2").map_err(|e| FatalConnect(format!("{e:#}")))?;
    let mut failures = vec![];
    for protocol in &config.protocols {
        let connection = tokio::time::timeout(config.timeout(), async {
            match protocol.as_str() {
                "quic" => Ok(
                    Arc::new(native::Native::connect_with_dialer(config, dialer).await?)
                        as Arc<dyn Remote>,
                ),
                "h3" => Ok(
                    Arc::new(http::H3::connect_with_dialer(config, dialer).await?)
                        as Arc<dyn Remote>,
                ),
                "h2" => Ok(
                    Arc::new(http::H2::connect_with_dialer(config, dialer).await?)
                        as Arc<dyn Remote>,
                ),
                _ => bail!("unsupported transport"),
            }
        })
        .await;
        match connection {
            Ok(Ok(remote)) => {
                tracing::info!(protocol=remote.protocol(),server=%config.server_name,"VPN transport established");
                return Ok(remote);
            }
            Ok(Err(err)) if terminal(&err) => return Err(err),
            Ok(Err(err)) => {
                if security_failure(&err) {
                    return Err(FatalConnect(format!("{protocol}: {err:#}")).into());
                }
                failures.push(format!("{protocol}: {err:#}"));
            }
            Err(_) => failures.push(format!("{protocol}: handshake timeout")),
        }
    }
    bail!("all transports failed: {}", failures.join("; "))
}

#[derive(Debug)]
pub struct FatalConnect(String);
impl std::fmt::Display for FatalConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "terminal VPN handshake failure: {}", self.0)
    }
}
impl std::error::Error for FatalConnect {}
pub fn terminal(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<FatalConnect>() || cause.is::<ProtectionFailed>())
}
fn security_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        // tokio-rustls wraps TLS failures in io::Error. Its source() may
        // skip the inner error itself, so inspect the payload explicitly.
        if cause.is::<rustls::Error>()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<rustls::Error>())
        {
            return true;
        }
        if let Some(error) = cause.downcast_ref::<quinn::ConnectionError>() {
            let code = match error {
                quinn::ConnectionError::TransportError(error) => Some(u64::from(error.code)),
                quinn::ConnectionError::ConnectionClosed(error) => {
                    Some(u64::from(error.error_code))
                }
                _ => None,
            };
            // no_application_protocol may select the next configured transport;
            // certificate alerts and other TLS authentication failures are terminal.
            return code.is_some_and(|code| (0x100..0x200).contains(&code) && code != 0x178);
        }
        false
    })
}

pub fn tls(config: &Outbound, alpn: &[u8]) -> Result<rustls::ClientConfig> {
    tls_with_ca(&config.ca_file, alpn)
}

fn tls_with_ca(ca_file: &str, alpn: &[u8]) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !ca_file.is_empty() {
        let bytes = std::fs::read(ca_file).context("read custom CA file")?;
        let mut input = &bytes[..];
        let mut certs = rustls_pemfile::certs(&mut input);
        let mut count = 0;
        for cert in &mut certs {
            roots
                .add(cert.context("parse custom CA")?)
                .context("add custom CA")?;
            count += 1;
        }
        if count == 0 {
            bail!("custom CA file contains no certificates");
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

pub async fn write_open<W: AsyncWrite + Unpin>(writer: &mut W, open: &Open) -> Result<()> {
    open.validate()?;
    writer
        .write_all(&gsmlg_vpn_protocol::encode_control(open)?)
        .await?;
    writer.flush().await?;
    Ok(())
}
pub async fn read_reply<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Reply> {
    let n = reader.read_u32().await? as usize;
    if n == 0 || n > MAX_CONTROL {
        bail!("invalid control frame size");
    }
    let mut body = vec![0; n];
    reader.read_exact(&mut body).await?;
    let reply: Reply = gsmlg_vpn_protocol::decode_json(&body)?;
    reply.validate()?;
    if reply.status != "ok" {
        bail!("VPN rejected request ({}): {}", reply.code, reply.message);
    }
    Ok(reply)
}

pub struct QuicStream {
    pub send: quinn::SendStream,
    pub receive: quinn::RecvStream,
}
impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.receive).poll_read(cx, buf)
    }
}
impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timeout_disconnect_reason_requires_an_explicit_quic_timeout() {
        assert_eq!(
            quic_disconnect_reason(Some(&quinn::ConnectionError::TimedOut)),
            "timeout"
        );
        assert_eq!(
            quic_disconnect_reason(Some(&quinn::ConnectionError::LocallyClosed)),
            "unknown"
        );
        assert_eq!(
            quic_disconnect_reason(Some(&quinn::ConnectionError::Reset)),
            "unknown"
        );
        assert_eq!(quic_disconnect_reason(None), "unknown");
        let last_data = std::time::Instant::now();
        let observed = last_data + std::time::Duration::from_secs(7);
        assert_eq!(
            quic_timeout_elapsed(Some(&quinn::ConnectionError::TimedOut), last_data, observed),
            Some(std::time::Duration::from_secs(7))
        );
        assert_eq!(quic_timeout_elapsed(None, last_data, observed), None);
    }

    #[test]
    fn certificate_failure_is_terminal_but_network_failure_is_not() {
        let certificate = anyhow::Error::new(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert!(security_failure(&certificate));
        let wrapped = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert!(security_failure(
            &anyhow::Error::new(wrapped).context("TLS handshake")
        ));
        let network =
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(!security_failure(&network));
        assert!(terminal(&anyhow::Error::new(FatalConnect(
            "certificate validation failed".into()
        ))));
    }
}

/// Read a capsule without canceling a partially consumed frame.
pub async fn read_capsule<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u64, Vec<u8>)> {
    async fn varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
        let first = reader.read_u8().await?;
        let width = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for _ in 1..width {
            value = (value << 8) | u64::from(reader.read_u8().await?);
        }
        Ok(value)
    }
    let kind = varint(reader).await?;
    let length = varint(reader).await?;
    if length > 65543 {
        bail!("control capsule exceeds size limit");
    }
    let mut payload = vec![0; length as usize];
    reader.read_exact(&mut payload).await?;
    Ok((kind, payload))
}

pub fn discovery_selection(offer: Option<&str>, info: &Reply) -> Result<bool> {
    let selected: Vec<_> = info
        .capabilities
        .iter()
        .filter(|value| value.starts_with("mdns-v1/"))
        .collect();
    if selected.is_empty() {
        return Ok(false);
    }
    let offer = offer.context("peer selected mDNS without an offer")?;
    let offered = crate::mdns::Selection::parse(offer)?;
    if selected.len() != 1 {
        bail!("peer selected duplicate mDNS capabilities");
    }
    offered.validate_selection(selected[0])?;
    Ok(true)
}
