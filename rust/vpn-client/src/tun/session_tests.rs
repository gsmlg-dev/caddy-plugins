use super::*;
use crate::transport::Stream;
use std::{
    future::pending,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::sync::{Notify, oneshot};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Primary {
    attempts: AtomicUsize,
    tunnels: std::sync::Mutex<VecDeque<PacketTunnel>>,
}
impl Primary {
    fn queue(
        &self,
        info: Reply,
    ) -> (
        mpsc::Sender<Bytes>,
        mpsc::Receiver<Bytes>,
        oneshot::Receiver<()>,
    ) {
        let (inbound, rx) = mpsc::channel(8);
        let (tx, outbound) = mpsc::channel(8);
        let (guard, done) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _guard = guard;
            pending::<()>().await;
        });
        let tunnel = PacketTunnel::new(tx, rx, info, "test", vec![task]);
        self.tunnels.lock().unwrap().push_back(tunnel);
        (inbound, outbound, done)
    }
}

#[async_trait::async_trait]
impl Remote for Primary {
    fn protocol(&self) -> &'static str {
        "test"
    }
    fn closed(&self) -> bool {
        false
    }
    async fn ip(&self, _: u32) -> Result<PacketTunnel> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.tunnels
            .lock()
            .unwrap()
            .pop_front()
            .context("unexpected primary redial")
    }
    async fn udp(&self, _: &str) -> Result<PacketTunnel> {
        unreachable!()
    }
    async fn tcp(&self, _: &str) -> Result<Stream> {
        unreachable!()
    }
}

fn info() -> Reply {
    Reply {
        version: 1,
        status: "ok".into(),
        mtu: 1280,
        addresses: vec!["10.77.0.2/32".into()],
        routes: vec!["192.0.2.0/24".into()],
        dns: vec!["192.0.2.53".into()],
        ..Default::default()
    }
}

async fn fixture() -> Result<(Arc<Engine>, Arc<Primary>)> {
    let primary = Arc::new(Primary::default());
    let observer = primary.clone();
    let dialer = crate::dialer::Dialer::new(move |_, target| {
        // Catch fresh transport dials after the manually owned connection
        // leaves the engine cache. The concurrent proxy has its own peer.
        if target.port() == 443 {
            observer.attempts.fetch_add(1, Ordering::SeqCst);
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    });
    let engine = Engine::with_dialer(
        serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":"127.0.0.1:443","server_name":"localhost","token":"test"}},
            "groups":{"vpn":{"type":"select","members":["edge"]}},
            "default_outbound":"vpn"
        }))?,
        dialer,
    )?;
    engine.inject_remote("edge", primary.clone()).await;
    Ok((engine, primary))
}

#[tokio::test]
async fn manual_primary_loss_or_cancellation_drops_device_and_joins_before_replacement()
-> Result<()> {
    let (engine, primary) = fixture().await?;
    for (index, expected) in [
        SessionEnd::PrimaryClosed(PrimaryClosure::ReceiveClosed),
        SessionEnd::PrimaryClosed(PrimaryClosure::SendClosed),
        SessionEnd::Cancelled,
    ]
    .into_iter()
    .enumerate()
    {
        engine.inject_remote("edge", primary.clone()).await;
        let (inbound, mut outbound, mut done) = primary.queue(info());
        let (device, host) = memory_pair(64);
        let weak = Arc::downgrade(&device);
        let (cancel, stop) = oneshot::channel();
        let task = tokio::spawn(run_embedded(
            engine.clone(),
            move |assignment| async move {
                assert_eq!(assignment.outbound, "edge");
                assert_eq!(assignment.protocol, "test");
                assert_eq!(assignment.effective.addresses, info().addresses);
                assert_eq!(assignment.effective.routes, info().routes);
                assert_eq!(assignment.effective.dns, info().dns);
                Ok(device)
            },
            None,
            async { stop.await.unwrap() },
        ));
        let packet = super::tests::test_packet("192.0.2.1");
        host.write_packet(&packet).await?;
        assert_eq!(timeout(LIMIT, outbound.recv()).await?.unwrap(), packet);
        match expected {
            SessionEnd::PrimaryClosed(PrimaryClosure::ReceiveClosed) => drop(inbound),
            SessionEnd::PrimaryClosed(PrimaryClosure::SendClosed) => drop(outbound),
            SessionEnd::Cancelled => cancel.send(()).unwrap(),
            _ => unreachable!(),
        }
        for _ in 0..16 {
            let _ = host.write_packet(&packet).await;
        }
        assert_eq!(timeout(LIMIT, task).await???, expected);
        assert!(weak.upgrade().is_none());
        assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert_eq!(primary.attempts.load(Ordering::SeqCst), index + 1);
    }
    Ok(())
}

struct BlockedWrite {
    device: Arc<dyn PacketDevice>,
    writing: Arc<Notify>,
}

#[async_trait::async_trait]
impl PacketDevice for BlockedWrite {
    async fn read_packet(&self) -> Result<Bytes> {
        self.device.read_packet().await
    }
    async fn write_packet(&self, _: &[u8]) -> Result<()> {
        self.writing.notify_one();
        pending().await
    }
}

#[tokio::test]
async fn primary_loss_interrupts_a_blocked_host_write_and_preserves_proxy_traffic() -> Result<()> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let (engine, primary) = fixture().await?;
    let (inbound, mut outbound, _done) = primary.queue(info());
    let (device, host) = memory_pair(8);
    let writing = Arc::new(Notify::new());
    let device = Arc::new(BlockedWrite {
        device,
        writing: writing.clone(),
    });
    let weak = Arc::downgrade(&device);
    let tunnel = engine.ip("edge", 1280).await?;
    let task = tokio::spawn(route_until_closed(
        engine.clone(),
        device,
        "edge".into(),
        tunnel,
        None,
        pending(),
    ));
    let packet = super::tests::test_packet("192.0.2.1");
    host.write_packet(&packet).await?;
    let sent = timeout(LIMIT, outbound.recv()).await?.unwrap();
    inbound
        .send(Bytes::from(super::tests::echo_reply(&sent)))
        .await?;
    timeout(LIMIT, writing.notified()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut proxy = engine
        .tcp_via("direct", &listener.local_addr()?.to_string())
        .await?;
    let (mut server, _) = listener.accept().await?;
    proxy.write_all(b"one").await?;
    drop(inbound);
    assert_eq!(
        timeout(LIMIT, task).await???,
        SessionEnd::PrimaryClosed(PrimaryClosure::ReceiveClosed)
    );
    assert!(weak.upgrade().is_none());
    proxy.write_all(b"two").await?;
    let mut data = [0; 6];
    timeout(LIMIT, server.read_exact(&mut data)).await??;
    assert_eq!(&data, b"onetwo");
    assert_eq!(primary.attempts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn primary_loss_during_device_approval_stops_setup() -> Result<()> {
    let (engine, primary) = fixture().await?;
    let (inbound, _outbound, mut done) = primary.queue(info());
    let (signal, ready) = oneshot::channel();
    let task = tokio::spawn(run_embedded(
        engine,
        move |_| async move {
            signal.send(()).unwrap();
            pending().await
        },
        None,
        pending(),
    ));
    timeout(LIMIT, ready).await??;
    drop(inbound);
    assert_eq!(
        timeout(LIMIT, task).await???,
        SessionEnd::PrimaryClosed(PrimaryClosure::ReceiveClosed)
    );
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    Ok(())
}

#[tokio::test]
async fn reconnect_requires_host_approval_for_address_route_and_dns_changes() -> Result<()> {
    for field in ["address", "route", "dns"] {
        let (engine, primary) = fixture().await?;
        let (initial, sent, _) = primary.queue(info());
        let mut next = info();
        match field {
            "address" => next.addresses = vec!["10.77.0.3/32".into()],
            "route" => next.routes = vec!["198.51.100.0/24".into()],
            _ => next.dns = vec!["198.51.100.53".into()],
        }
        let (_hold, mut outbound, _) = primary.queue(next);
        let tunnel = engine.ip("edge", 1280).await?;
        let (device, host) = memory_pair(8);
        let task = tokio::spawn(route(engine, device, "edge".into(), tunnel, None));
        drop(initial);
        drop(sent);
        host.write_packet(&super::tests::test_packet("192.0.2.1"))
            .await?;
        let error = timeout(LIMIT, task)
            .await??
            .expect_err("device did not approve changed settings");
        assert!(
            error
                .to_string()
                .contains("replace negotiated TUN configuration")
        );
        assert!(timeout(LIMIT, outbound.recv()).await?.is_none());
        assert_eq!(primary.attempts.load(Ordering::SeqCst), 2);
    }
    Ok(())
}
