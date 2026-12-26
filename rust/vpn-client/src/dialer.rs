//! Per-client control of outer sockets. The hook borrows a live socket and
//! must return synchronously before the first connect or QUIC packet.
use anyhow::Result;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::TcpSocket;

#[derive(Clone, Copy)]
pub enum Socket<'a> {
    Tcp(&'a TcpSocket),
    Udp(&'a std::net::UdpSocket),
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for Socket<'_> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match self {
            Self::Tcp(socket) => socket.as_raw_fd(),
            Self::Udp(socket) => socket.as_raw_fd(),
        }
    }
}

/// A refused socket cannot be retried on another address, transport or group member.
#[derive(Debug, thiserror::Error)]
#[error("host refused socket protection")]
pub struct ProtectionFailed;

type Hook = dyn Fn(Socket<'_>, SocketAddr) -> io::Result<()> + Send + Sync;

#[derive(Clone, Default)]
pub struct Dialer {
    hook: Option<Arc<Hook>>,
}

impl Dialer {
    /// On Android, call VpnService.protect(socket.as_raw_fd()) here. Return
    /// an error on refusal. The socket remains owned by the client.
    pub fn new(
        hook: impl Fn(Socket<'_>, SocketAddr) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            hook: Some(Arc::new(hook)),
        }
    }

    // A recovered endpoint has no pre-installed host route. Bind each new
    // outer socket before first use, preserving the embedding application's
    // existing protection hook. No route through the TUN can be selected.
    #[cfg(target_os = "linux")]
    pub(crate) fn on_interface(&self, interface: String) -> Self {
        let parent = self.clone();
        Self::new(move |socket, target| {
            if !target.ip().is_loopback() {
                crate::platform::bind_interface(&socket, &interface).map_err(io::Error::other)?;
            }
            parent.protect(socket, target).map_err(io::Error::other)
        })
    }

    pub(crate) fn protect(&self, socket: Socket<'_>, target: SocketAddr) -> Result<()> {
        if let Some(hook) = &self.hook {
            hook(socket, target).map_err(|_| ProtectionFailed)?;
        }
        Ok(())
    }

    pub(crate) fn udp(&self, target: SocketAddr) -> Result<std::net::UdpSocket> {
        let socket = std::net::UdpSocket::bind(if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        socket.set_nonblocking(true)?;
        self.protect(Socket::Udp(&socket), target)?;
        Ok(socket)
    }
}
