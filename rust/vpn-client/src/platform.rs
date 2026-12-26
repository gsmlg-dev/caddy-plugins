//! Linux packet devices and explicit physical egress binding.
use crate::dialer::{Dialer, Socket};
use anyhow::{Context, Result, bail};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub async fn tcp_connect(target: &str, dns: &str, interface: &str) -> Result<TcpStream> {
    tcp_with_dialer(target, dns, interface, &Dialer::default()).await
}

pub(crate) async fn tcp_with_dialer(
    target: &str,
    dns: &str,
    interface: &str,
    dialer: &Dialer,
) -> Result<TcpStream> {
    let addresses = resolve_with_dialer(target, dns, interface, dialer).await?;
    tcp_addresses(addresses, interface, dialer).await
}

pub(crate) async fn tcp_addresses(
    addresses: Vec<SocketAddr>,
    interface: &str,
    dialer: &Dialer,
) -> Result<TcpStream> {
    let mut last = None;
    for address in addresses {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if !address.ip().is_loopback() {
            bind_interface(&socket, interface)?;
        }
        dialer.protect(Socket::Tcp(&socket), address)?;
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("DNS returned no addresses")))
}
pub async fn udp_socket(target: SocketAddr, interface: &str) -> Result<UdpSocket> {
    udp_with_dialer(target, interface, &Dialer::default()).await
}

pub(crate) async fn udp_with_dialer(
    target: SocketAddr,
    interface: &str,
    dialer: &Dialer,
) -> Result<UdpSocket> {
    let socket = UdpSocket::from_std(dialer.udp(target)?)?;
    if !target.ip().is_loopback() {
        bind_interface(&socket, interface)?;
    }
    socket.connect(target).await?;
    Ok(socket)
}

/// When a physical interface is selected, DNS must also leave through it.
/// Calling the platform resolver after installing a default TUN route may recurse.
pub async fn resolve(target: &str, dns: &str, interface: &str) -> Result<Vec<SocketAddr>> {
    resolve_with_dialer(target, dns, interface, &Dialer::default()).await
}

pub(crate) async fn resolve_with_dialer(
    target: &str,
    dns: &str,
    interface: &str,
    dialer: &Dialer,
) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = target.parse() {
        return Ok(vec![address]);
    }
    if interface.is_empty() {
        return Ok(tokio::net::lookup_host(target).await?.collect());
    }
    let (host, port) = crate::config::split_host_port(target)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let upstream:SocketAddr=dns.parse().context("bound DNS resolution requires a numeric dns_upstream; resolve it before installing TUN routes")?;
    let mut addresses = vec![];
    for kind in [
        hickory_proto::rr::RecordType::A,
        hickory_proto::rr::RecordType::AAAA,
    ] {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RData},
        };
        // Wire names always include the root label. Keep the in-memory
        // question identical for strict comparison after decoding the reply.
        let mut name = Name::from_ascii(&host)?;
        name.set_fqdn(true);
        let mut query = Message::new();
        query
            .set_id(rand::random())
            .set_recursion_desired(true)
            .add_query(Query::query(name, kind));
        let socket = udp_with_dialer(upstream, interface, dialer).await?;
        socket.send(&query.to_vec()?).await?;
        let mut buffer = vec![0; 65535];
        let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer))
            .await
            .context("bound DNS timeout")??;
        let answer = Message::from_vec(&buffer[..n])?;
        if answer.id() != query.id() || answer.queries() != query.queries() {
            bail!("mismatched bound DNS response");
        }
        if answer.truncated() {
            bail!("bound DNS response was truncated; use an upstream supporting full UDP replies");
        }
        for rr in answer.answers() {
            let address = match rr.data() {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            };
            if let Some(ip) = address {
                addresses.push(SocketAddr::new(ip, port));
            }
        }
    }
    if addresses.is_empty() {
        bail!("DNS returned no addresses for {host}");
    }
    Ok(addresses)
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_interface<T: std::os::fd::AsRawFd>(socket: &T, interface: &str) -> Result<()> {
    if interface.is_empty() {
        return Ok(());
    }
    let name = std::ffi::CString::new(interface)?;
    // SAFETY: the descriptor is live and the NUL-terminated byte buffer remains valid for the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error()).context("bind socket to egress_interface");
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn bind_interface<T>(_socket: &T, interface: &str) -> Result<()> {
    if interface.is_empty() {
        Ok(())
    } else {
        bail!("egress_interface is currently supported on Linux only")
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Device, RouteGuard, prepare};
