//! One host-owned primary IP association. The host decides whether and when
//! to create the next session, including approval of its negotiated settings.
use super::*;
use crate::config::Tun;

/// The actual selected node and both the raw and effective device settings.
#[derive(Clone, Debug)]
pub struct Assignment {
    pub outbound: String,
    pub protocol: &'static str,
    pub info: Reply,
    pub effective: Tun,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryClosure {
    Timeout,
    TransportClosed,
    ReceiveClosed,
    SendClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    Cancelled,
    PrimaryClosed(PrimaryClosure),
}

pub(super) fn configuration(engine: &Engine, name: &str, info: &Reply) -> Result<Tun> {
    if info.mtu != 1280 {
        bail!("peer did not assign the v1 MTU 1280 profile");
    }
    let local = engine.config.tun.clone().unwrap_or_else(|| Tun {
        name: String::new(),
        mtu: 1280,
        addresses: vec![],
        routes: vec![],
        dns: vec![],
        configure: false,
    });
    let outbound = engine
        .config
        .outbounds
        .get(name)
        .context("unknown primary VPN outbound")?;
    effective_config(&local, info, outbound)
}

/// Open one association using the default outbound. A successful host callback
/// approves the assignment and transfers ownership of the device to this call.
/// Signal shutdown and await this future before replacing the interface.
pub async fn run_embedded<F, Fut>(
    engine: Arc<Engine>,
    open_device: F,
    direct: Option<Arc<dyn PacketDevice>>,
    shutdown: impl Future<Output = ()>,
) -> Result<SessionEnd>
where
    F: FnOnce(Assignment) -> Fut,
    Fut: Future<Output = Result<Arc<dyn PacketDevice>>>,
{
    tokio::pin!(shutdown);
    let connect = async {
        let (name, remote) = engine.take_primary().await?;
        let primary =
            tokio::time::timeout(ASSOCIATION_TIMEOUT, open_ip(&engine, &name, &*remote, 1280))
                .await
                .context("primary IP association timeout")??;
        Ok::<_, anyhow::Error>((name, primary, remote))
    };
    let (name, primary, _connection) = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(SessionEnd::Cancelled),
        connection = connect => connection?,
    };
    let assignment = configuration(&engine, &name, &primary.info).map(|effective| Assignment {
        outbound: name.clone(),
        protocol: primary.protocol,
        effective,
        info: primary.info.clone(),
    });
    let setup = async move { open_device(assignment?).await };
    run_primary(engine, setup, name, primary, direct, shutdown).await
}

/// Run an already approved association without automatic primary redial.
/// Other routed VPN nodes may still connect on demand. Cancellation and loss
/// interrupt device reads and writes, even if the host is applying backpressure.
pub async fn route_until_closed(
    engine: Arc<Engine>,
    device: Arc<dyn PacketDevice>,
    name: String,
    primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
    shutdown: impl Future<Output = ()>,
) -> Result<SessionEnd> {
    run_primary(
        engine,
        std::future::ready(Ok(device)),
        name,
        primary,
        direct,
        shutdown,
    )
    .await
}

async fn run_primary(
    engine: Arc<Engine>,
    setup: impl Future<Output = Result<Arc<dyn PacketDevice>>>,
    name: String,
    mut primary: PacketTunnel,
    direct: Option<Arc<dyn PacketDevice>>,
    shutdown: impl Future<Output = ()>,
) -> Result<SessionEnd> {
    let mut router = Router::new();
    router.pending.active_primary = Some(name.clone());
    let mut packets = std::mem::replace(&mut primary.receive, mpsc::channel(1).1);
    let send = primary.send.clone();
    let incoming = router.incoming.clone();
    let receiving = async {
        let mut batch = 0;
        while let Some(packet) = packets.recv().await {
            // Keep observing closure even if a device write has stalled. The
            // transport is datagram-based and the router queue is bounded.
            let _ = incoming.try_send(Incoming::Packet(name.clone(), 1, packet));
            batch += 1;
            if batch == 32 {
                batch = 0;
                tokio::task::yield_now().await;
            }
        }
    };
    let connection = primary.quic_connection.clone();
    let closed = |reason| {
        let reason = match connection.as_ref().and_then(|c| c.close_reason()) {
            Some(quinn::ConnectionError::TimedOut) => PrimaryClosure::Timeout,
            Some(_) => PrimaryClosure::TransportClosed,
            None => reason,
        };
        Ok(SessionEnd::PrimaryClosed(reason))
    };
    let result = tokio::select! {
        biased;
        _ = shutdown => Ok(SessionEnd::Cancelled),
        _ = send.closed() => closed(PrimaryClosure::SendClosed),
        _ = receiving => closed(PrimaryClosure::ReceiveClosed),
        result = async {
            let device = setup.await?;
            let discovery = start_discovery(&engine, &name, &mut primary).await?;
            let event = session_events(&engine, &name, &primary).await?;
            router.sessions.insert(name.clone(), session(&primary, 1, event, discovery));
            route_loop(&mut router, engine, device, name.clone(), direct, None).await
        } => result.map(|()| SessionEnd::Cancelled),
    };
    router.pending.tasks.shutdown().await;
    router.tasks.shutdown().await;
    primary.shutdown().await?;
    result
}
