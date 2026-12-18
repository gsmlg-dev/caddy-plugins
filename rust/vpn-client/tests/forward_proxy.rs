use anyhow::Result;
use gsmlg_vpn_client::{
    dialer::{Dialer, Socket},
    forward_proxy::{Config, Failure, FallbackReason, ForwardProxy, Transport},
    inbound::{self, ProxyOutbound},
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

fn config(address: SocketAddr) -> Config {
    let mut config = Config::new(
        address.to_string(),
        "example.test".into(),
        "relay".into(),
        "test-value".into(),
    );
    config.h3_timeout = Duration::from_millis(150);
    config
}

#[tokio::test]
async fn validates_hosts_and_credentials_before_network_io() -> Result<()> {
    let address: SocketAddr = "127.0.0.1:443".parse()?;
    let mut malformed = config(address);
    malformed.server_name = "https://not-a-host".into();
    assert!(matches!(
        ForwardProxy::new(malformed, Dialer::default()),
        Err(Failure::Configuration)
    ));
    let mut malformed = config(address);
    malformed.username = "one:two".into();
    assert!(matches!(
        ForwardProxy::new(malformed, Dialer::default()),
        Err(Failure::Configuration)
    ));
    let proxy = ForwardProxy::new(
        config(address),
        Dialer::new(|_, _| panic!("unexpected dial")),
    )?;
    for bad in [
        "host",
        "127.0.0.1:0",
        "example.test:65536",
        "example.test:443/path",
        "user@target:443",
        "target:443\r\n",
    ] {
        let error = proxy.connect(bad).await.err().unwrap();
        assert_eq!(error.kind, Failure::InvalidTarget);
        assert!(!format!("{error:?}").contains("test-value"));
    }
    Ok(())
}

#[tokio::test]
async fn protection_fails_closed_on_either_socket_and_reports_the_attempt() -> Result<()> {
    for refuse_udp in [true, false] {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp.local_addr()?;
        let udp = UdpSocket::bind(address).await?;
        let calls = Arc::new(Mutex::new(vec![]));
        let seen = calls.clone();
        let dialer = Dialer::new(move |socket, target| {
            assert_eq!(address, target);
            let is_udp = matches!(socket, Socket::Udp(_));
            seen.lock().unwrap().push(is_udp);
            if is_udp == refuse_udp {
                return Err(io::Error::other("private detail"));
            }
            Ok(())
        });
        let proxy = ForwardProxy::new(config(address), dialer)?;
        let mut events = proxy.subscribe();
        let error = proxy.connect("[2001:db8::1]:443").await.err().unwrap();
        assert_eq!(events.try_recv()?, Err(error));
        assert_eq!(error.kind, Failure::Protection);
        assert!(!format!("{error:#?}").contains("private detail"));
        assert!(!format!("{error}").contains("test-value"));
        let mut buf = [0; 2048];
        if refuse_udp {
            assert_eq!(error.selection.transport, Transport::H3);
            assert_eq!(error.selection.fallback, None);
            assert_eq!(*calls.lock().unwrap(), [true]);
            assert!(
                timeout(Duration::from_millis(50), udp.recv(&mut buf))
                    .await
                    .is_err()
            );
        } else {
            assert_eq!(error.selection.transport, Transport::H2);
            assert_eq!(error.selection.fallback, Some(FallbackReason::Timeout));
            assert_eq!(*calls.lock().unwrap(), [true, false]);
            timeout(Duration::from_secs(1), udp.recv(&mut buf)).await??;
        }
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn cancelling_a_pending_h3_handshake_never_opens_tcp() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let proxy = ForwardProxy::new(config(address), Dialer::default())?;
    let mut events = proxy.subscribe();
    let mut buf = [0; 2048];
    tokio::select! {
        _ = proxy.connect("target.test:443") => panic!("unexpected completion"),
        result = udp.recv(&mut buf) => { result?; }
    }
    assert!(
        timeout(Duration::from_millis(300), tcp.accept())
            .await
            .is_err()
    );
    assert!(events.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn socks_rejects_udp_without_confirming_a_local_relay() -> Result<()> {
    let proxy = Arc::new(ForwardProxy::new(
        config("127.0.0.1:443".parse()?),
        Dialer::new(|_, _| panic!("unexpected dial")),
    )?);
    let outbound = ProxyOutbound::from(proxy);
    assert!(!outbound.supports_udp());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let check = async {
        let mut client = TcpStream::connect(address).await?;
        client
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut reply = vec![];
        client.read_to_end(&mut reply).await?;
        assert_eq!(reply, [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = inbound::socks(outbound,listener) => panic!("SOCKS ended {result:?}"),
        result = timeout(Duration::from_secs(2), check) => result??,
    }
    Ok(())
}
