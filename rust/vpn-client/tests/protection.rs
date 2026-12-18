use anyhow::Result;
use gsmlg_vpn_client::{
    dialer::{Dialer, ProtectionFailed, Socket},
    engine::Engine,
    transport,
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

fn engine(address: SocketAddr, protocols: &[&str], dialer: Dialer) -> Result<Arc<Engine>> {
    Engine::with_dialer(
        serde_json::from_value(serde_json::json!({
            "outbounds":{"edge":{"address":address.to_string(),"server_name":"vpn.test","token":"test",
                "protocols":protocols,"dial_timeout_ms":120}},
            "groups":{"auto":{"type":"fallback","members":["edge","direct"]}},
            "default_outbound":"auto"
        }))?,
        dialer,
    )
}

#[tokio::test]
async fn refused_sockets_never_send_or_fall_back() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    for protocols in [&["quic", "h3", "h2"][..], &["h3", "h2"], &["h2"]] {
        let calls = Arc::new(Mutex::new(vec![]));
        let seen = calls.clone();
        let dialer = Dialer::new(move |socket, target| {
            assert_eq!(target, address);
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                assert!(socket.as_raw_fd() >= 0);
            }
            seen.lock().unwrap().push(matches!(socket, Socket::Udp(_)));
            Err(io::Error::other("sensitive host message"))
        });
        let engine = engine(address, protocols, dialer)?;
        for ip in [true, false, true] {
            let result = if ip {
                engine.ip("auto", 1280).await.map(drop)
            } else {
                engine.tcp_via("auto", &address.to_string()).await.map(drop)
            };
            let err = result.expect_err("a refused socket must terminate selection");
            assert!(transport::terminal(&err));
            assert!(err.chain().any(|cause| cause.is::<ProtectionFailed>()));
            assert!(!format!("{err:#}").contains("sensitive"));
        }
        assert_eq!(*calls.lock().unwrap(), vec![protocols[0] != "h2"; 3]);
    }
    let mut buffer = [0; 2048];
    assert!(
        timeout(Duration::from_millis(50), async {
            tokio::select! { _ = tcp.accept()=>{}, _ = udp.recv(&mut buffer)=>{} }
        })
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn h3_timeout_opens_a_separately_protected_h2_socket() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let calls = Arc::new(Mutex::new(vec![]));
    let seen = calls.clone();
    let engine = engine(
        address,
        &["h3", "h2"],
        Dialer::new(move |socket, target| {
            assert_eq!(address, target);
            let mut seen = seen.lock().unwrap();
            match socket {
                Socket::Udp(socket) => {
                    assert!(socket.peer_addr().is_err());
                    seen.push(Some(socket.local_addr()?.port()));
                    Ok(())
                }
                Socket::Tcp(socket) => {
                    assert_eq!(socket.local_addr()?.port(), 0);
                    seen.push(None);
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            }
        }),
    )?;
    let mut buf = [0; 2048];
    let (result, packet) = timeout(Duration::from_secs(2), async {
        tokio::join!(engine.named("edge"), udp.recv_from(&mut buf))
    })
    .await?;
    assert!(transport::terminal(&result.err().unwrap()));
    assert_eq!(*calls.lock().unwrap(), [Some(packet?.1.port()), None]);
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn explicit_direct_tcp_and_udp_sockets_are_also_protected() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let engine = engine(
        address,
        &["h2"],
        Dialer::new(|_, _| Err(io::ErrorKind::PermissionDenied.into())),
    )?;
    let target = address.to_string();
    assert!(
        engine
            .tcp_via("direct", &target)
            .await
            .err()
            .unwrap()
            .is::<ProtectionFailed>()
    );
    assert!(
        engine
            .udp_via("direct", &target)
            .await
            .err()
            .unwrap()
            .is::<ProtectionFailed>()
    );
    let mut buffer = [0; 2048];
    assert!(
        timeout(Duration::from_millis(50), async {
            tokio::select! { _ = tcp.accept()=>{}, _ = udp.recv(&mut buffer)=>{} }
        })
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_during_handshake_joins_without_trying_a_fallback() -> Result<()> {
    use gsmlg_vpn_client::tun::{SessionEnd, run_embedded};
    use tokio::io::AsyncReadExt;
    for protocol in ["quic", "h3", "h2"] {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp.local_addr()?;
        let udp = UdpSocket::bind(address).await?;
        let calls = Arc::new(Mutex::new(vec![]));
        let seen = calls.clone();
        let engine = Engine::with_dialer(
            serde_json::from_value(serde_json::json!({
                "outbounds":{"edge":{"address":address.to_string(), "server_name":"vpn.test","token":"test",
                    "protocols":[protocol, "h2"], "dial_timeout_ms":120000}},
                "default_outbound":"edge"
            }))?,
            Dialer::new(move |socket, _| {
                seen.lock().unwrap().push(matches!(socket, Socket::Udp(_)));
                Ok(())
            }),
        )?;
        let (cancel, stop) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_embedded(
            engine.clone(),
            |_| async { panic!("opened a device before negotiation") },
            None,
            async { stop.await.unwrap() },
        ));
        let mut data = [0; 2048];
        let mut peer = if protocol == "h2" {
            let mut socket = timeout(Duration::from_secs(2), tcp.accept()).await??.0;
            assert_eq!(
                timeout(Duration::from_secs(2), socket.read_u8()).await??,
                22
            );
            Some(socket)
        } else {
            timeout(Duration::from_secs(2), udp.recv_from(&mut data)).await??;
            None
        };
        cancel.send(()).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), task).await???,
            SessionEnd::Cancelled
        );
        if let Some(peer) = &mut peer {
            timeout(Duration::from_secs(2), peer.read_to_end(&mut vec![])).await??;
        }
        assert_eq!(*calls.lock().unwrap(), [protocol != "h2"]);
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
    }
    Ok(())
}
