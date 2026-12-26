//! HTTPS forward proxy for embedded TCP clients. The CONNECT authority is
//! independent of the TLS identity. No VPN token or direct route is involved.
use super::{
    Dialer, ProtectionFailed, Stream, TaskGuard, TcpTransport,
    http::{H3Request, TcpResponse, bridge_h2, bridge_h3},
    settings::Observed,
    tls_with_ca,
};
use ::http::{HeaderValue, Request, Response, StatusCode, Version, header::PROXY_AUTHORIZATION};
use base64::Engine as _;
use bytes::Bytes;
use h3::ConnectionState;
use rustls::pki_types::ServerName;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::broadcast, time::timeout};

const FRAMING: &str = "proxy-tunnel-framing";

/// Address is host:port. The certificate and SNI use server_name. Credentials
/// are deliberately separate from the address and have no Debug implementation.
pub struct Config {
    pub address: String,
    pub server_name: String,
    pub username: String,
    pub password: String,
    pub ca_file: String,
    pub h3_timeout: Duration,
    pub timeout: Duration,
}

impl Config {
    pub fn new(address: String, server_name: String, username: String, password: String) -> Self {
        Self {
            address,
            server_name,
            username,
            password,
            ca_file: String::new(),
            h3_timeout: Duration::from_secs(2),
            timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    H3,
    H2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    Timeout,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub transport: Transport,
    pub fallback: Option<FallbackReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    #[error("invalid forward proxy configuration")]
    Configuration,
    #[error("invalid CONNECT authority")]
    InvalidTarget,
    #[error("proxy name resolution failed")]
    Resolution,
    #[error("host refused socket protection")]
    Protection,
    #[error("proxy TLS verification failed")]
    Tls,
    #[error("proxy protocol error")]
    Protocol,
    #[error("proxy transport unavailable")]
    Unavailable,
    #[error("proxy handshake timed out")]
    Timeout,
    #[error("proxy rejected CONNECT with HTTP {0}")]
    Rejected(StatusCode),
    #[error("CONNECT failed after submission")]
    Submitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{selection:?}: {kind}")]
pub struct ConnectError {
    pub selection: Selection,
    pub kind: Failure,
}

pub struct Tunnel {
    pub stream: Stream,
    pub selection: Selection,
}

struct ReadyH3 {
    sender: H3Request,
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    _driver: TaskGuard,
}

pub struct ForwardProxy {
    address: String,
    server_name: String,
    auth: HeaderValue,
    dialer: Dialer,
    h3_config: quinn::ClientConfig,
    h2_config: Arc<rustls::ClientConfig>,
    h3_timeout: Duration,
    timeout: Duration,
    h3: Mutex<Option<Arc<ReadyH3>>>,
    events: broadcast::Sender<Result<Selection, ConnectError>>,
}

impl ForwardProxy {
    pub fn new(config: Config, dialer: Dialer) -> Result<Self, Failure> {
        if !valid_authority(&config.address)
            || ServerName::try_from(config.server_name.as_str()).is_err()
            || config.username.is_empty()
            || config.username.contains(':')
            || config.password.is_empty()
            || config
                .username
                .chars()
                .chain(config.password.chars())
                .any(char::is_control)
            || config.h3_timeout.is_zero()
            || config.timeout.is_zero()
        {
            return Err(Failure::Configuration);
        }
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", config.username, config.password));
        let mut auth =
            HeaderValue::from_str(&format!("Basic {basic}")).map_err(|_| Failure::Configuration)?;
        auth.set_sensitive(true);
        let h2_config = tls_with_ca(&config.ca_file, b"h2").map_err(|_| Failure::Configuration)?;
        let mut tls = h2_config.clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|_| Failure::Configuration)?;
        Ok(Self {
            address: config.address,
            server_name: config.server_name,
            auth,
            dialer,
            h3_config: quinn::ClientConfig::new(Arc::new(crypto)),
            h2_config: Arc::new(h2_config),
            h3_timeout: config.h3_timeout,
            timeout: config.timeout,
            h3: Mutex::new(None),
            events: broadcast::channel(64).0,
        })
    }

    /// Observe completed attempts from both local listeners without exposing
    /// destination names, request headers, credentials or peer response bodies.
    pub fn subscribe(&self) -> broadcast::Receiver<Result<Selection, ConnectError>> {
        self.events.subscribe()
    }

    /// After stopping the listeners and dropping active tunnels, drain the
    /// cached QUIC connection before shutting down the Tokio runtime. Otherwise
    /// a process exit can discard queued resets and leave the peer waiting.
    pub async fn close(&self) {
        let cached = self.h3.lock().unwrap().take();
        if let Some(ready) = cached {
            ready.endpoint.close(0u32.into(), b"client stopped");
            ready.endpoint.wait_idle().await;
        }
    }

    /// Drop this future to cancel setup, or drop the returned stream to cancel
    /// a tunnel. A submitted CONNECT is never retried.
    pub async fn connect(&self, target: &str) -> Result<Tunnel, ConnectError> {
        self.connect_with_transport(target, &mut None).await
    }

    pub(crate) async fn connect_with_transport(
        &self,
        target: &str,
        selected: &mut Option<TcpTransport>,
    ) -> Result<Tunnel, ConnectError> {
        let mut selection = Selection {
            transport: Transport::H3,
            fallback: None,
        };
        let result = self
            .open(target, &mut selection, selected)
            .await
            .map(|stream| Tunnel { stream, selection })
            .map_err(|kind| ConnectError { selection, kind });
        let _ = self
            .events
            .send(result.as_ref().map(|t| t.selection).map_err(|e| *e));
        result
    }

    async fn open(
        &self,
        target: &str,
        selection: &mut Selection,
        selected: &mut Option<TcpTransport>,
    ) -> Result<Stream, Failure> {
        if !valid_authority(target) {
            return Err(Failure::InvalidTarget);
        }
        let request = Request::builder()
            .method("CONNECT")
            .uri(target)
            .header(PROXY_AUTHORIZATION, self.auth.clone())
            .body(())
            .map_err(|_| Failure::InvalidTarget)?;
        let cached = self
            .h3
            .lock()
            .unwrap()
            .clone()
            .filter(|h| h.connection.close_reason().is_none() && !h.sender.is_closing());
        // Resolve the proxy once per handshake, including eventual TCP fallback.
        let mut addresses = Vec::new();
        let ready = if let Some(connection) = cached {
            Ok(connection)
        } else {
            addresses = timeout(self.timeout, tokio::net::lookup_host(&self.address))
                .await
                .map_err(|_| Failure::Resolution)?
                .map_err(|_| Failure::Resolution)?
                .collect();
            let address = *addresses.first().ok_or(Failure::Resolution)?;
            timeout(self.h3_timeout, self.prepare_h3(address))
                .await
                .unwrap_or(Err(Failure::Timeout))
        };
        // Only handshake outcomes participate in protocol selection. There is
        // no path from send_request, a status or a stream error back to here.
        let reason = match ready {
            Ok(connection) => {
                // The subscription tracks attempts. Listener events report
                // only a transport actually selected for submission.
                *selected = Some(TcpTransport::H3);
                return timeout(self.timeout, Self::submit_h3(connection, request))
                    .await
                    .unwrap_or(Err(Failure::Submitted));
            }
            Err(Failure::Timeout) => FallbackReason::Timeout,
            Err(Failure::Unavailable) => FallbackReason::Unavailable,
            Err(other) => return Err(other),
        };
        *selection = Selection {
            transport: Transport::H2,
            fallback: Some(reason),
        };
        let (sender, driver) = timeout(self.timeout, self.prepare_h2(addresses))
            .await
            .map_err(|_| Failure::Timeout)??;
        *selected = Some(TcpTransport::H2);
        timeout(self.timeout, Self::submit_h2(sender, driver, request))
            .await
            .unwrap_or(Err(Failure::Submitted))
    }

    async fn prepare_h3(&self, address: SocketAddr) -> Result<Arc<ReadyH3>, Failure> {
        let socket = self.dialer.udp(address).map_err(socket_failure)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| socket_failure(e.into()))?;
        let connection = endpoint
            .connect_with(self.h3_config.clone(), address, &self.server_name)
            .map_err(|_| Failure::Configuration)?
            .await
            .map_err(quic_failure)?;
        let (observed, mut settings) = Observed::new(connection.clone());
        // Standard CONNECT needs neither Extended CONNECT nor DATAGRAM.
        let (mut driver, sender) = h3::client::builder()
            .max_field_section_size(65536)
            .build(observed)
            .await
            .map_err(|_| Failure::Protocol)?;
        let driver = TaskGuard(vec![tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        })]);
        while settings.borrow().is_none() {
            settings.changed().await.map_err(|_| {
                connection
                    .close_reason()
                    .map(quic_failure)
                    .unwrap_or(Failure::Protocol)
            })?;
        }
        let ready = Arc::new(ReadyH3 {
            sender,
            connection,
            endpoint,
            _driver: driver,
        });
        // If two first requests raced, keep their streams on one connection.
        let mut cache = self.h3.lock().unwrap();
        if let Some(existing) = cache.as_ref()
            && existing.connection.close_reason().is_none()
            && !existing.sender.is_closing()
        {
            return Ok(existing.clone());
        }
        *cache = Some(ready.clone());
        Ok(ready)
    }

    async fn submit_h3(
        connection: Arc<ReadyH3>,
        mut request: Request<()>,
    ) -> Result<Stream, Failure> {
        *request.version_mut() = Version::HTTP_3;
        let mut sender = connection.sender.clone();
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Submitted)?;
        let response = stream
            .recv_response()
            .await
            .map_err(|_| Failure::Submitted)?;
        let body = proxy_response(&response, false)?;
        Ok(bridge_h3(stream, body, connection))
    }

    async fn prepare_h2(
        &self,
        addresses: Vec<SocketAddr>,
    ) -> Result<(h2::client::SendRequest<Bytes>, TaskGuard), Failure> {
        let socket = crate::platform::tcp_addresses(addresses, "", &self.dialer)
            .await
            .map_err(socket_failure)?;
        let name =
            ServerName::try_from(self.server_name.clone()).map_err(|_| Failure::Configuration)?;
        let tls = tokio_rustls::TlsConnector::from(self.h2_config.clone());
        let stream = tls.connect(name, socket).await.map_err(|_| Failure::Tls)?;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(Failure::Protocol);
        }
        let (sender, connection) = h2::client::Builder::new()
            .max_header_list_size(65536)
            .handshake(stream)
            .await
            .map_err(|_| Failure::Protocol)?;
        let driver = TaskGuard(vec![tokio::spawn(async move {
            let _ = connection.await;
        })]);
        Ok((sender.ready().await.map_err(|_| Failure::Protocol)?, driver))
    }

    async fn submit_h2(
        mut sender: h2::client::SendRequest<Bytes>,
        driver: TaskGuard,
        mut request: Request<()>,
    ) -> Result<Stream, Failure> {
        *request.version_mut() = Version::HTTP_2;
        request
            .headers_mut()
            .insert(FRAMING, HeaderValue::from_static("chunked"));
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|_| Failure::Submitted)?;
        let response = response.await.map_err(|_| Failure::Submitted)?;
        let body = proxy_response(&response, true)?;
        Ok(bridge_h2(send, response.into_body(), body, driver))
    }
}

fn valid_authority(address: &str) -> bool {
    let Ok((host, port)) = crate::config::split_host_port(address) else {
        return false;
    };
    port != 0
        && ServerName::try_from(host).is_ok()
        && address
            .parse::<::http::uri::Authority>()
            .is_ok_and(|a| a.port_u16() == Some(port))
}

fn socket_failure(error: anyhow::Error) -> Failure {
    use std::io::ErrorKind;
    if error.is::<ProtectionFailed>() {
        return Failure::Protection;
    }
    match error.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
        Some(
            ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::Unsupported,
        ) => Failure::Unavailable,
        Some(ErrorKind::TimedOut) => Failure::Timeout,
        Some(ErrorKind::PermissionDenied) => Failure::Protection,
        _ => Failure::Protocol,
    }
}

fn quic_failure(error: quinn::ConnectionError) -> Failure {
    use quinn::ConnectionError::*;
    let code = match error {
        VersionMismatch | Reset => return Failure::Unavailable,
        TimedOut => return Failure::Timeout,
        TransportError(e) => u64::from(e.code),
        ConnectionClosed(e) => u64::from(e.error_code),
        _ => return Failure::Protocol,
    };
    match code {
        0x178 => Failure::Unavailable, // TLS no_application_protocol
        0x100..0x200 => Failure::Tls,
        _ => Failure::Protocol,
    }
}

fn proxy_response<B>(response: &Response<B>, offered_chunks: bool) -> Result<TcpResponse, Failure> {
    if !response.status().is_success() {
        return Err(Failure::Rejected(response.status()));
    }
    let mut values = response.headers().get_all(FRAMING).iter();
    match (values.next(), values.next()) {
        (None, None) => Ok(TcpResponse::proxy(false)),
        (Some(value), None) if offered_chunks && value == "chunked" => Ok(TcpResponse::proxy(true)),
        _ => Err(Failure::Protocol),
    }
}
