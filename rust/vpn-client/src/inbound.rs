use crate::{engine::Engine, transport::TaskGuard};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    task::JoinSet,
};

const MAX_CONNECTIONS: usize = 1024;

pub async fn socks(engine: Arc<Engine>, listener: TcpListener) -> Result<()> {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted=listener.accept()=>{let(stream,peer)=accepted?;let Ok(permit)=limit.clone().try_acquire_owned()else{continue};let e=engine.clone();tasks.spawn(async move{let _permit=permit;if let Err(error)=socks_connection(e,stream,peer).await{tracing::debug!(%error,%peer,"SOCKS connection ended");}});},
            _=tasks.join_next(),if !tasks.is_empty()=>{},
        }
    }
}

async fn socks_connection(
    engine: Arc<Engine>,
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
    match command {
        1 => {
            let mut meta = engine.metadata(&target, "tcp", "socks")?;
            meta.src_ip = peer.ip().to_string();
            meta.src_port = peer.port();
            let mut remote = match engine.tcp(&meta, &target).await {
                Ok(r) => r,
                Err(error) => {
                    stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Err(error);
                }
            };
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        }
        3 => socks_udp(engine, stream, peer, &target).await?,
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

pub async fn http_proxy(engine: Arc<Engine>, listener: TcpListener) -> Result<()> {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted=listener.accept()=>{let(stream,peer)=accepted?;let Ok(permit)=limit.clone().try_acquire_owned()else{continue};let e=engine.clone();tasks.spawn(async move{let _permit=permit;if let Err(error)=http_connection(e,stream,peer).await{tracing::debug!(%error,%peer,"HTTP proxy connection ended");}});},
            _=tasks.join_next(),if !tasks.is_empty()=>{},
        }
    }
}

async fn http_connection(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    peer: SocketAddr,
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
    let (target, forward) = if method == "CONNECT" {
        crate::config::split_host_port(path)?;
        (path.to_owned(), None)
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
        let host = uri.host().context("HTTP target host missing")?;
        let port = uri.port_u16().unwrap_or(80);
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut out = format!(
            "{method} {} HTTP/1.1\r\n",
            uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")
        )
        .into_bytes();
        for header in request.headers.iter() {
            if ["proxy-authorization", "proxy-connection", "connection"]
                .iter()
                .any(|n| header.name.eq_ignore_ascii_case(n))
            {
                continue;
            }
            out.extend_from_slice(header.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(header.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        (target, Some(out))
    };
    let mut meta = engine.metadata(&target, "tcp", "http")?;
    meta.src_ip = peer.ip().to_string();
    meta.src_port = peer.port();
    let mut remote = match engine.tcp(&meta, &target).await {
        Ok(v) => v,
        Err(error) => {
            stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            return Err(error);
        }
    };
    if let Some(head) = forward {
        remote.write_all(&head).await?;
    } else {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    }
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}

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
