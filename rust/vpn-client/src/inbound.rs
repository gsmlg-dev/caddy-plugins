pub use crate::transport::TcpTransport;
use crate::{
    dialer::ProtectionFailed,
    engine::{Engine, PolicyRejected},
    forward_proxy::{ConnectError, Failure, ForwardProxy},
    transport::{Stream, TaskGuard},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, broadcast, mpsc},
    task::JoinSet,
};

const MAX_CONNECTIONS: usize = 1024;

/// The VPN engine can route TCP and UDP. A forward proxy is an independent,
/// TCP-only choice with its own TLS endpoint and proxy credentials.
#[derive(Clone)]
pub enum ProxyOutbound {
    Vpn(Arc<Engine>),
    Forward(Arc<ForwardProxy>),
}

impl From<Arc<Engine>> for ProxyOutbound {
    fn from(engine: Arc<Engine>) -> Self {
        Self::Vpn(engine)
    }
}
impl From<Arc<ForwardProxy>> for ProxyOutbound {
    fn from(proxy: Arc<ForwardProxy>) -> Self {
        Self::Forward(proxy)
    }
}

impl ProxyOutbound {
    pub fn supports_udp(&self) -> bool {
        matches!(self, Self::Vpn(_))
    }

    async fn tcp(
        &self,
        target: &str,
        peer: SocketAddr,
        inbound: &str,
        selected: &mut Option<TcpTransport>,
    ) -> Result<Stream> {
        match self {
            Self::Vpn(engine) => {
                let mut meta = engine.metadata(target, "tcp", inbound)?;
                meta.src_ip = peer.ip().to_string();
                meta.src_port = peer.port();
                engine.tcp_with_transport(&meta, target, selected).await
            }
            Self::Forward(proxy) => {
                Ok(proxy.connect_with_transport(target, selected).await?.stream)
            }
        }
    }
}

pub async fn socks(outbound: impl Into<ProxyOutbound>, listener: TcpListener) -> Result<()> {
    listen(outbound.into(), listener, socks_connection).await
}

pub async fn http_proxy(outbound: impl Into<ProxyOutbound>, listener: TcpListener) -> Result<()> {
    listen(outbound.into(), listener, |outbound, stream, peer| {
        http_connection(outbound, stream, peer, None)
    })
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpRequestKind {
    /// An absolute-form HTTP request, regardless of method.
    Http,
    /// A CONNECT tunnel with an explicit port.
    Connect,
}

/// A failed open. No error text or response body is retained.
/// These categories are for observation only, not retry decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpProxyFailure {
    /// A forward proxy failure, including a rejected CONNECT status.
    Forward(Failure),
    /// The VPN engine selected the reject action.
    Policy,
    /// The host refused to protect an engine socket.
    Protection,
    /// The VPN or direct TCP open timed out.
    Timeout,
    /// The engine could not select a transport, including handshake failures.
    Unavailable,
    /// The selected VPN or direct transport could not open the stream.
    Open,
}

impl HttpProxyFailure {
    fn from_open(error: &anyhow::Error, selected: Option<TcpTransport>) -> Self {
        if let Some(error) = error.downcast_ref::<ConnectError>() {
            Self::Forward(error.kind)
        } else if error.is::<PolicyRejected>() {
            Self::Policy
        } else if error.chain().any(|cause| cause.is::<ProtectionFailed>()) {
            Self::Protection
        } else if error.is::<tokio::time::error::Elapsed>() {
            Self::Timeout
        } else if selected.is_none() {
            Self::Unavailable
        } else {
            Self::Open
        }
    }
}

/// One completed upstream open, before relaying the request or tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpProxyEvent {
    /// Destination only, without IPv6 brackets, userinfo, path or query.
    pub host: String,
    /// Effective destination port, including the default port for HTTP.
    pub port: u16,
    pub kind: HttpRequestKind,
    /// None if no transport was selected, e.g. a failed handshake.
    pub transport: Option<TcpTransport>,
    /// Success means a stream opened. No origin response has been read yet.
    pub result: std::result::Result<(), HttpProxyFailure>,
    /// Monotonic time from dispatch through routing, negotiation and open.
    pub elapsed: Duration,
}

/// Like [`http_proxy`], with nonblocking events scoped to this listener.
/// Create a dedicated [`broadcast::channel`] for each listener. Slow receivers
/// get [`broadcast::error::RecvError::Lagged`] with the missed event count.
/// Invalid requests and connections cancelled before open completes produce
/// no event. Dropping all receivers does not stop the listener.
pub async fn http_proxy_with_events(
    outbound: impl Into<ProxyOutbound>,
    listener: TcpListener,
    events: broadcast::Sender<HttpProxyEvent>,
) -> Result<()> {
    listen(outbound.into(), listener, |outbound, stream, peer| {
        http_connection(outbound, stream, peer, Some(events.clone()))
    })
    .await
}

async fn listen<F, Fut>(outbound: ProxyOutbound, listener: TcpListener, handle: F) -> Result<()>
where
    F: Fn(ProxyOutbound, TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let connection = handle(outbound.clone(), stream, peer);
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = connection.await {
                        tracing::debug!(%error, %peer, "local proxy connection ended");
                    }
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
}

async fn socks_connection(
    outbound: ProxyOutbound,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let (command, target) = tokio::time::timeout(Duration::from_secs(10), async {
        let version = stream.read_u8().await?;
        let count = stream.read_u8().await?;
        if version != 5 || count == 0 {
            bail!("invalid SOCKS greeting");
        }
        let mut methods = vec![0; count as usize];
        stream.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            stream.write_all(&[5, 255]).await?;
            bail!("SOCKS authentication method unavailable");
        }
        stream.write_all(&[5, 0]).await?;
        let version = stream.read_u8().await?;
        let command = stream.read_u8().await?;
        let reserved = stream.read_u8().await?;
        if version != 5 || reserved != 0 {
            bail!("invalid SOCKS request");
        }
        let target = read_socks_address(&mut stream).await?;
        Ok::<_, anyhow::Error>((command, target))
    })
    .await??;
    match (command, outbound) {
        (1, outbound) => {
            let mut remote = match outbound.tcp(&target, peer, "socks", &mut None).await {
                Ok(r) => r,
                Err(error) => {
                    stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Err(error);
                }
            };
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        }
        (3, ProxyOutbound::Vpn(engine)) => socks_udp(engine, stream, peer, &target).await?,
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bail!("SOCKS command unsupported");
        }
    }
    Ok(())
}

async fn socks_udp(
    engine: Arc<Engine>,
    mut control: TcpStream,
    peer: SocketAddr,
    requested: &str,
) -> Result<()> {
    let local = control.local_addr()?;
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?);
    let mut reply = vec![5, 0, 0];
    reply.extend_from_slice(&socks_address(&udp.local_addr()?.to_string())?);
    control.write_all(&reply).await?;
    let mut bound: Option<SocketAddr> = None;
    let requested_port = crate::config::split_host_port(requested)?.1;
    let mut pipes = HashMap::<String, mpsc::Sender<Bytes>>::new();
    let mut tasks = TaskGuard(vec![]);
    let mut packet = vec![0; 65535];
    let mut control_byte = [0; 1];
    loop {
        tokio::select! {
            _=control.read(&mut control_byte)=>break,
            received=udp.recv_from(&mut packet)=>{
                let(n,client)=received?;if client.ip()!=peer.ip()||(requested_port!=0&&client.port()!=requested_port)||bound.is_some_and(|bound|bound!=client){continue;}
                if n<4||packet[..3]!=[0,0,0]{continue;}
                let mut input=&packet[3..n];let before=input.len();let target=match read_socks_address(&mut input).await{Ok(v)=>v,Err(_)=>continue};let payload=Bytes::copy_from_slice(&packet[3+before-input.len()..n]);
                bound=Some(client);
                if pipes.get(&target).is_some_and(|tx|tx.is_closed()){pipes.remove(&target);}
                if !pipes.contains_key(&target){
                    if pipes.len()>=256||tasks.0.len()>=1024{continue;}
                    let mut meta=engine.metadata(&target,"udp","socks")?;meta.src_ip=peer.ip().to_string();meta.src_port=client.port();
                    let mut pipe=match engine.udp(&meta,&target).await{Ok(p)=>p,Err(error)=>{tracing::debug!(%error,"SOCKS UDP target rejected");continue;}};
                    pipes.insert(target.clone(),pipe.send.clone());let socket=udp.clone();let mut prefix=vec![0,0,0];prefix.extend_from_slice(&socks_address(&target)?);
                    tasks.0.push(tokio::spawn(async move{while let Some(data)=pipe.receive.recv().await{let mut packet=prefix.clone();packet.extend_from_slice(&data);if socket.send_to(&packet,client).await.is_err(){break;}}}));
                }
                if let Some(tx)=pipes.get(&target){let _=tx.try_send(payload);}
            }
        }
    }
    Ok(())
}

pub async fn read_socks_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let kind = reader.read_u8().await?;
    let host = match kind {
        1 => {
            let mut b = [0; 4];
            reader.read_exact(&mut b).await?;
            IpAddr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            reader.read_exact(&mut b).await?;
            format!("[{}]", IpAddr::from(b))
        }
        3 => {
            let n = reader.read_u8().await? as usize;
            if n == 0 {
                bail!("empty SOCKS hostname");
            }
            let mut b = vec![0; n];
            reader.read_exact(&mut b).await?;
            let host = String::from_utf8(b)?;
            if host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b"/:@#?".contains(&b))
            {
                bail!("invalid SOCKS hostname");
            }
            host
        }
        _ => bail!("unknown SOCKS address type"),
    };
    let port = reader.read_u16().await?;
    Ok(format!("{host}:{port}"))
}
fn socks_address(target: &str) -> Result<Vec<u8>> {
    let (host, port) = crate::config::split_host_port(target)?;
    let mut out = vec![];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                bail!("SOCKS hostname too long");
            }
            out.extend_from_slice(&[3, host.len() as u8]);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

async fn http_connection(
    outbound: ProxyOutbound,
    mut stream: TcpStream,
    peer: SocketAddr,
    events: Option<broadcast::Sender<HttpProxyEvent>>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let mut head = Vec::with_capacity(1024);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= 32768 {
                bail!("HTTP header too large");
            }
            head.push(stream.read_u8().await?);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut request = httparse::Request::new(&mut headers);
    request.parse(&head)?;
    let method = request.method.context("HTTP method missing")?;
    let path = request.path.context("HTTP target missing")?;
    let (target, host, port, forward) = if method == "CONNECT" {
        let (host, port) = crate::config::split_host_port(path)?;
        (path.to_owned(), host, port, None)
    } else {
        let uri: http::Uri = path.parse()?;
        if uri.scheme_str() != Some("http") {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            bail!("HTTP proxy requires absolute http URL or CONNECT");
        }
        let target = crate::config::HttpTarget::from_uri(&uri)?;
        let mut out = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\n",
            uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"),
            target.authority,
        )
        .into_bytes();
        let body = plain::headers(request.headers, &mut out)?;
        (target.address, target.host, target.port, Some((out, body)))
    };
    let observer = events.map(|tx| (tx, Instant::now()));
    let mut transport = None;
    let opened = outbound.tcp(&target, peer, "http", &mut transport).await;
    if let Some((tx, started)) = observer {
        let _ = tx.send(HttpProxyEvent {
            elapsed: started.elapsed(),
            host,
            port,
            kind: if forward.is_some() {
                HttpRequestKind::Http
            } else {
                HttpRequestKind::Connect
            },
            transport,
            result: opened
                .as_ref()
                .map(|_| ())
                .map_err(|e| HttpProxyFailure::from_open(e, transport)),
        });
    }
    let mut remote = match opened {
        Ok(v) => v,
        Err(error) => {
            // Upstream credentials belong to the host. Do not challenge
            // the local application for them or forward peer response bodies.
            let status = match error.downcast_ref::<ConnectError>().map(|e| e.kind) {
                Some(Failure::Rejected(http::StatusCode::FORBIDDEN)) => "403 Forbidden",
                Some(Failure::InvalidTarget) => "400 Bad Request",
                _ => "502 Bad Gateway",
            };
            stream
                .write_all(
                    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            return Err(error);
        }
    };
    if let Some((head, body)) = forward {
        remote.write_all(&head).await?;
        return plain::relay(stream, remote, body).await;
    }
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}

mod plain;

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn socks_address_roundtrip() {
        for target in ["127.0.0.1:443", "[2001:db8::1]:53", "example.com:80"] {
            let b = socks_address(target).unwrap();
            assert_eq!(read_socks_address(&mut &b[..]).await.unwrap(), target);
        }
    }
}
