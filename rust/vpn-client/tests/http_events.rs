use anyhow::Result;
use gsmlg_vpn_client::{
    dialer::Dialer,
    engine::Engine,
    forward_proxy::{Config, Failure, ForwardProxy},
    inbound::{
        self, HttpProxyEvent, HttpProxyFailure, HttpRequestKind, ProxyOutbound, TcpTransport,
    },
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::broadcast::{self, error::TryRecvError},
    time::timeout,
};

async fn request(addr: SocketAddr, line: &str) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(format!(
        "{line} HTTP/1.1\r\nHost: private-header.test\r\nProxy-Authorization: Basic private-header\r\n\r\n"
    ).as_bytes()).await?;
    Ok(stream)
}

async fn response(mut stream: TcpStream, status: &str) -> Result<()> {
    let mut data = String::new();
    stream.read_to_string(&mut data).await?;
    assert!(data.starts_with(status), "{data:?}");
    Ok(())
}

#[tokio::test]
async fn failures_are_per_request_and_do_not_include_unrelated_opens() -> Result<()> {
    let deny = Dialer::new(|_, _| Err(io::Error::other("private-protection-error")));
    let engine = Engine::with_dialer(
        serde_json::from_value(serde_json::json!({
            "outbounds": {"edge":{"address":"127.0.0.1:443","server_name":"vpn.test","token":"private-token"}},
            "default_outbound":"edge",
        }))?,
        deny.clone(),
    )?;
    let proxy = Arc::new(ForwardProxy::new(
        Config::new(
            "127.0.0.1:443".into(),
            "proxy.test".into(),
            "private-user".into(),
            "private-password".into(),
        ),
        deny,
    )?);
    for (outbound, failure) in [
        (
            ProxyOutbound::Vpn(engine.clone()),
            HttpProxyFailure::Protection,
        ),
        (
            ProxyOutbound::Forward(proxy.clone()),
            HttpProxyFailure::Forward(Failure::Protection),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let other = TcpListener::bind("127.0.0.1:0").await?;
        let other_addr = other.local_addr()?;
        let (tx, mut rx) = broadcast::channel(16);
        let check = async {
            let (a, b, c) = tokio::try_join!(
                request(addr, "CONNECT [2001:db8::1]:8443"),
                request(addr, "CONNECT [2001:db8::1]:8443"),
                request(addr, "GET http://example.test/private-path?q=private-query"),
            )?;
            assert!(proxy.connect("other.test:443").await.is_err());
            response(
                request(other_addr, "CONNECT other.test:443").await?,
                "HTTP/1.1 502",
            )
            .await?;
            assert!(
                engine
                    .probe_url("edge", "http://other.test/")
                    .await
                    .is_err()
            );
            for stream in [a, b, c] {
                response(stream, "HTTP/1.1 502").await?;
            }
            let mut connects = 0;
            for _ in 0..3 {
                let event: HttpProxyEvent = rx.try_recv()?;
                assert_eq!(event.result, Err(failure));
                assert_eq!(event.transport, None);
                assert!(!format!("{event:?}").contains("private-"));
                match event.kind {
                    HttpRequestKind::Http => {
                        assert_eq!((event.host.as_str(), event.port), ("example.test", 80))
                    }
                    HttpRequestKind::Connect => {
                        assert_eq!((event.host.as_str(), event.port), ("2001:db8::1", 8443));
                        connects += 1;
                    }
                }
            }
            assert_eq!(connects, 2);
            assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = inbound::http_proxy(outbound.clone(), other) => panic!("other listener ended: {result:?}"),
            result = inbound::http_proxy_with_events(outbound, listener, tx) => panic!("listener ended: {result:?}"),
            result = timeout(Duration::from_secs(5),check) => result??,
        }
    }
    Ok(())
}

#[tokio::test]
async fn slow_or_detached_consumers_do_not_stall_the_listener() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let engine = Engine::new(serde_json::from_value(
        serde_json::json!({"default_outbound":"reject"}),
    )?)?;
    let (tx, mut rx) = broadcast::channel(1);
    let check = async {
        response(request(addr, "GET /invalid").await?, "HTTP/1.1 400").await?;
        for line in [
            "CONNECT private-user@example.test:443",
            "GET http://private-user@example.test/",
        ] {
            let mut invalid = request(addr, line).await?;
            assert_eq!(invalid.read(&mut [0; 1]).await?, 0);
        }
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        for port in 80..83 {
            response(
                request(addr, &format!("CONNECT example.test:{port}")).await?,
                "HTTP/1.1 502",
            )
            .await?;
        }
        assert_eq!(rx.try_recv(), Err(TryRecvError::Lagged(2)));
        let event: HttpProxyEvent = rx.try_recv()?;
        assert_eq!(event.port, 82);
        assert_eq!(event.transport, None);
        assert_eq!(event.result, Err(HttpProxyFailure::Policy));
        drop(rx);
        response(
            request(addr, "CONNECT example.test:443").await?,
            "HTTP/1.1 502",
        )
        .await
    };
    tokio::select! {
        result = inbound::http_proxy_with_events(engine, listener, tx) => panic!("listener ended: {result:?}"),
        result = timeout(Duration::from_secs(5),check) => result?,
    }
}

#[tokio::test]
async fn successful_connect_is_reported_while_the_tunnel_is_live() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let target = origin.local_addr()?;
    let engine = Engine::new(serde_json::from_value(
        serde_json::json!({"default_outbound":"direct"}),
    )?)?;
    let (tx, mut rx) = broadcast::channel(1);
    let check = async {
        let mut client = request(addr, &format!("CONNECT {target}")).await?;
        let (mut upstream, _) = origin.accept().await?;
        let event: HttpProxyEvent = rx.recv().await?;
        assert_eq!(event.kind, HttpRequestKind::Connect);
        assert_eq!(event.transport, Some(TcpTransport::Direct));
        assert_eq!(event.result, Ok(()));
        assert_eq!(event.host, "127.0.0.1");
        assert_eq!(event.port, target.port());
        client.write_all(b"private-body").await?;
        let mut buf = [0; 12];
        upstream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"private-body");
        drop(upstream);
        drop(client);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = inbound::http_proxy_with_events(engine, listener, tx) => panic!("listener ended: {result:?}"),
        result = timeout(Duration::from_secs(5),check) => result?,
    }
}

// Go starts the actual VPN or forward_proxy handler and supplies a short-lived
// CA. Keep assertions on the public Rust types, independent of any log format.
#[tokio::test]
#[ignore = "run by the Go transport integration tests with HTTP_EVENTS_RUST"]
async fn live_upstream() -> Result<()> {
    use std::env;
    use tokio::net::TcpSocket;

    let protocol = match env::var("TEST_TRANSPORT")?.as_str() {
        "H3" => TcpTransport::H3,
        "Quic" => TcpTransport::Quic,
        "H2" => TcpTransport::H2,
        _ => panic!("unexpected test protocol"),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    // Hold a port without listening so a VPN open fails after negotiation.
    let refused = TcpSocket::new_v4()?;
    refused.bind("127.0.0.1:0".parse()?)?;
    let origin = TcpListener::bind("[::1]:0").await?;
    let plain = TcpListener::bind("127.0.0.1:0").await?;
    let (outbound, connect, http, denied, failure) = if let Ok(config) = env::var("TEST_VPN_CONFIG")
    {
        let engine = Engine::new(serde_json::from_str(&config)?)?;
        (
            ProxyOutbound::Vpn(engine),
            origin.local_addr()?.to_string(),
            plain.local_addr()?.to_string(),
            refused.local_addr()?.to_string(),
            HttpProxyFailure::Open,
        )
    } else {
        let mut config = Config::new(
            env::var("TEST_PROXY_ADDRESS")?,
            "proxy.test".into(),
            "relay".into(),
            env::var("TEST_PROXY_PASSWORD")?,
        );
        config.ca_file = env::var("TEST_PROXY_CA")?;
        config.h3_timeout = Duration::from_millis(600);
        (
            ProxyOutbound::Forward(Arc::new(ForwardProxy::new(config, Dialer::default())?)),
            "origin.test:443".to_owned(),
            "origin.test:80".to_owned(),
            "origin.test:25".to_owned(),
            HttpProxyFailure::Forward(Failure::Rejected(http::StatusCode::FORBIDDEN)),
        )
    };
    let (tx, mut rx) = broadcast::channel(8);
    let check = async {
        let tunnel = format!("CONNECT {connect}");
        let get = format!(
            "GET http://{}/private-path?private-query",
            http.trim_end_matches(":80")
        );
        let reject = format!("CONNECT {denied}");
        let started = std::time::Instant::now();
        let (mut first, mut second, _plain, failed) = tokio::try_join!(
            request(addr, &tunnel),
            request(addr, &tunnel),
            request(addr, &get),
            request(addr, &reject),
        )?;
        let mut expected = vec![
            (HttpRequestKind::Connect, &connect, Ok(())),
            (HttpRequestKind::Connect, &connect, Ok(())),
            (HttpRequestKind::Http, &http, Ok(())),
            (HttpRequestKind::Connect, &denied, Err(failure)),
        ];
        // Completion order can differ from dispatch order. Both CONNECTs
        // must already have events while the clients still hold them open.
        while !expected.is_empty() {
            let event: HttpProxyEvent = rx.recv().await?;
            assert_eq!(event.transport, Some(protocol));
            assert!(!event.elapsed.is_zero());
            assert!(event.elapsed <= started.elapsed());
            if protocol == TcpTransport::H2 && matches!(outbound, ProxyOutbound::Forward(_)) {
                // The fixture silently drops UDP. Include the H3 timeout
                // in this open's duration, even when the H2 open failed.
                assert!(event.elapsed >= Duration::from_millis(590));
            }
            assert!(!format!("{event:?}").contains("private-"));
            let index = expected
                .iter()
                .position(|(kind, target, result)| {
                    let (host, port) = gsmlg_vpn_client::config::split_host_port(target).unwrap();
                    event.kind == *kind
                        && event.host == host
                        && event.port == port
                        && event.result == *result
                })
                .unwrap_or_else(|| panic!("unexpected event {event:?}"));
            let _ = expected.swap_remove(index);
        }
        for client in [&mut first, &mut second] {
            let mut status = [0; 12];
            client.read_exact(&mut status).await?;
            assert_eq!(&status, b"HTTP/1.1 200");
        }
        response(
            failed,
            if matches!(outbound, ProxyOutbound::Forward(_)) {
                "HTTP/1.1 403"
            } else {
                "HTTP/1.1 502"
            },
        )
        .await?;
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = inbound::http_proxy_with_events(outbound.clone(), listener, tx) => panic!("listener ended: {result:?}"),
        result = timeout(Duration::from_secs(10),check) => result??,
    }
    if let ProxyOutbound::Forward(proxy) = outbound {
        proxy.close().await;
    }
    Ok(())
}
