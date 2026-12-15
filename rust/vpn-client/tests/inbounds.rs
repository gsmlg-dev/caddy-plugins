use anyhow::{Context, Result};
use gsmlg_vpn_client::{config::Config, engine::Engine, inbound, transport::TaskGuard};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

fn engine() -> Arc<Engine> {
    Engine::new(
        serde_json::from_value::<Config>(serde_json::json!({"default_outbound":"direct"})).unwrap(),
    )
    .unwrap()
}
async fn tcp_echo() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {accepted=listener.accept()=>{let Ok((stream,_))=accepted else{break};tasks.spawn(async move{let(mut read,mut write)=stream.into_split();let _=tokio::io::copy(&mut read,&mut write).await;});},_=tasks.join_next(),if !tasks.is_empty()=>{}}
        }
    });
    (address, task)
}
async fn socks_handshake(
    address: std::net::SocketAddr,
    command: u8,
    target: std::net::SocketAddr,
) -> Result<(TcpStream, String)> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, command, 0, 1];
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!()
    };
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0; 3];
    stream.read_exact(&mut head).await?;
    assert_eq!(head, [5, 0, 0]);
    let bound = inbound::read_socks_address(&mut stream).await?;
    Ok((stream, bound))
}
#[tokio::test]
async fn socks_tcp_udp_and_http_connect_preserve_payloads_and_half_close() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (echo, echo_task) = tcp_echo().await;
        let engine = engine();
        let socks = TcpListener::bind("127.0.0.1:0").await?;
        let socks_address = socks.local_addr()?;
        let http = TcpListener::bind("127.0.0.1:0").await?;
        let http_address = http.local_addr()?;
        let _tasks = TaskGuard(vec![
            echo_task,
            tokio::spawn(async move {
                let _ = inbound::socks(engine, socks).await;
            }),
            tokio::spawn(async move {
                let _ = inbound::http_proxy(self::engine(), http).await;
            }),
        ]);
        let (mut stream, _) = socks_handshake(socks_address, 1, echo).await?;
        stream.write_all(b"SOCKS full duplex").await?;
        stream.shutdown().await?;
        let mut response = vec![];
        stream.read_to_end(&mut response).await?;
        assert_eq!(response, b"SOCKS full duplex");
        let mut stream = TcpStream::connect(http_address).await?;
        stream
            .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
            .await?;
        let mut header = vec![];
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await?);
        }
        assert!(header.starts_with(b"HTTP/1.1 200"));
        stream.write_all(b"HTTP full duplex").await?;
        stream.shutdown().await?;
        let mut response = vec![];
        stream.read_to_end(&mut response).await?;
        assert_eq!(response, b"HTTP full duplex");
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_target = udp_echo.local_addr()?;
        let echo = tokio::spawn(async move {
            let mut packet = [0; 1024];
            let (n, peer) = udp_echo.recv_from(&mut packet).await.unwrap();
            udp_echo.send_to(&packet[..n], peer).await.unwrap();
        });
        let (_control, bound) = socks_handshake(socks_address, 3, "0.0.0.0:0".parse()?).await?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&udp_target.port().to_be_bytes());
        packet.extend_from_slice(b"UDP datagram");
        udp.send_to(&packet, &bound).await?;
        let mut response = [0; 1024];
        let (n, _) = udp.recv_from(&mut response).await?;
        assert_eq!(&response[..n], &packet);
        echo.await?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("inbound test timeout")?
}
#[tokio::test]
async fn dns_udp_tcp_answers_populate_domain_rules() -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType, Query},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = upstream_udp.local_addr()?;
        let upstream_tcp = TcpListener::bind(upstream).await?;
        fn answer(data: &[u8]) -> Vec<u8> {
            let mut message = Message::from_vec(data).unwrap();
            message.set_message_type(MessageType::Response);
            message.add_answer(Record::from_rdata(
                Name::from_ascii("example.test.").unwrap(),
                120,
                RData::A(A("192.0.2.9".parse().unwrap())),
            ));
            message.to_vec().unwrap()
        }
        let udp_task = tokio::spawn(async move {
            let mut bytes = [0; 1024];
            let (n, peer) = upstream_udp.recv_from(&mut bytes).await.unwrap();
            upstream_udp
                .send_to(&answer(&bytes[..n]), peer)
                .await
                .unwrap();
        });
        let tcp_task = tokio::spawn(async move {
            let (mut socket, _) = upstream_tcp.accept().await.unwrap();
            let n = socket.read_u16().await.unwrap() as usize;
            let mut bytes = vec![0; n];
            socket.read_exact(&mut bytes).await.unwrap();
            let response = answer(&bytes);
            socket.write_u16(response.len() as u16).await.unwrap();
            socket.write_all(&response).await.unwrap();
        });
        let config: Config = serde_json::from_value(
            serde_json::json!({"default_outbound":"direct","dns_upstream":upstream.to_string()}),
        )?;
        let engine = Engine::new(config)?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let local = udp.local_addr()?;
        let tcp = TcpListener::bind(local).await?;
        let e = engine.clone();
        let f = engine.clone();
        let _tasks = TaskGuard(vec![
            udp_task,
            tcp_task,
            tokio::spawn(async move {
                let _ = gsmlg_vpn_client::dns::udp(e, udp).await;
            }),
            tokio::spawn(async move {
                let _ = gsmlg_vpn_client::dns::tcp(f, tcp).await;
            }),
        ]);
        let mut query = Message::new();
        query.set_id(42).add_query(Query::query(
            Name::from_ascii("example.test.")?,
            RecordType::A,
        ));
        let query = query.to_vec()?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        udp.send_to(&query, local).await?;
        let mut response = [0; 1024];
        let (n, _) = udp.recv_from(&mut response).await?;
        assert_eq!(Message::from_vec(&response[..n])?.answers().len(), 1);
        let mut tcp = TcpStream::connect(local).await?;
        tcp.write_u16(query.len() as u16).await?;
        tcp.write_all(&query).await?;
        let n = tcp.read_u16().await? as usize;
        let mut response = vec![0; n];
        tcp.read_exact(&mut response).await?;
        assert_eq!(Message::from_vec(&response)?.answers().len(), 1);
        assert_eq!(
            engine.metadata("192.0.2.9:443", "tcp", "tun")?.domain,
            "example.test"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("DNS test timeout")?
}

#[tokio::test]
async fn ipv6_forward_proxy_and_probe_use_one_pair_of_brackets() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("[::1]:0").await?;
        let authority = origin.local_addr()?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let addr = proxy.local_addr()?;
        let _proxy = TaskGuard(vec![tokio::spawn(async move {
            let _ = inbound::http_proxy(engine(), proxy).await;
        })]);
        let server = tokio::spawn(async move {
            for path in ["/forward", "/probe?q=1"] {
                let (mut conn, _) = origin.accept().await?;
                let mut data = Vec::new();
                while !data.ends_with(b"\r\n\r\n") {
                    data.push(conn.read_u8().await?);
                }
                let headers = std::str::from_utf8(&data)?;
                assert!(headers.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                let hosts: Vec<_> = headers
                    .lines()
                    .filter(|h| h.to_ascii_lowercase().starts_with("host:"))
                    .collect();
                assert_eq!(hosts, [format!("Host: {authority}")]);
                conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let mut conn = TcpStream::connect(addr).await?;
        conn.write_all(
            format!("GET http://{authority}/forward HTTP/1.1\r\nHost: ignored.test\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        conn.shutdown().await?;
        let mut response = Vec::new();
        conn.read_to_end(&mut response).await?;
        assert!(
            response.starts_with(b"HTTP/1.1 204"),
            "response: {response:?}"
        );
        let health = engine()
            .probe_url("direct", &format!("http://{authority}/probe?q=1"))
            .await?;
        assert!(health.healthy);
        server.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("IPv6 HTTP test timed out")?
}

#[tokio::test]
async fn ipv6_https_probe_starts_tls_with_an_ip_identity() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("[::1]:0").await?;
        let authority = origin.local_addr()?;
        let server = async {
            let (stream, _) = origin.accept().await?;
            let start =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                    .await?;
            let hello = start.client_hello();
            // A literal IP is verified as an IP SAN, never sent as DNS SNI.
            assert!(hello.server_name().is_none());
            assert_eq!(hello.alpn().unwrap().collect::<Vec<_>>(), [b"http/1.1"]);
            // No server certificate is supplied. The probe must fail closed.
            Ok::<_, anyhow::Error>(())
        };
        let engine = engine();
        let url = format!("https://{authority}/");
        let (served, result) = tokio::join!(server, engine.probe_url("direct", &url));
        served?;
        assert!(result.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("IPv6 TLS ClientHello timeout")?
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_with_physical_egress_resolves_its_dns_hostname_on_demand() -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{RData, Record, RecordType, rdata::A},
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let tcp = TcpListener::bind("localhost:0").await?;
        let local = tcp.local_addr()?;
        let udp = UdpSocket::bind(local).await?;
        let upstream = format!("localhost:{}", local.port());
        let mut cfg: Config = serde_json::from_value(serde_json::json!({
            "default_outbound":"direct","dns_upstream":upstream,"egress_interface":"lo"
        }))?;
        let _guard = gsmlg_vpn_client::platform::prepare(&mut cfg).await?;
        assert_eq!(cfg.dns_upstream, upstream);
        let engine = Engine::new(cfg)?;
        // A query to the resolver itself must not ask it to resolve itself.
        let mut tcp_query = engine.tcp_via("direct", &upstream).await?;
        tcp_query.write_all(b"tcp").await?;
        let (mut received, _) = tcp.accept().await?;
        let mut data = [0; 3];
        received.read_exact(&mut data).await?;
        assert_eq!(&data, b"tcp");
        let pipe = engine.udp_via("direct", &upstream).await?;
        pipe.send.send(bytes::Bytes::from_static(b"udp")).await?;
        let mut data = [0; 512];
        let n = udp.recv(&mut data).await?;
        assert_eq!(&data[..n], b"udp");

        // Other names must still use the configured resolver on the bound path.
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("origin.test:{}", origin.local_addr()?.port());
        let serve = async {
            for kind in [RecordType::A, RecordType::AAAA] {
                let (n, peer) = udp.recv_from(&mut data).await?;
                let mut answer = Message::from_vec(&data[..n])?;
                let question = answer.queries()[0].clone();
                assert_eq!(question.name().to_utf8(), "origin.test.");
                assert_eq!(question.query_type(), kind);
                answer.set_message_type(MessageType::Response);
                if kind == RecordType::A {
                    answer.add_answer(Record::from_rdata(
                        question.name().clone(),
                        30,
                        RData::A(A(std::net::Ipv4Addr::LOCALHOST)),
                    ));
                }
                udp.send_to(&answer.to_vec()?, peer).await?;
            }
            origin.accept().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(serve, engine.tcp_via("direct", &target))?;

        for invalid_id in [true, false] {
            let invalid_reply = async {
                let (n, peer) = udp.recv_from(&mut data).await?;
                let mut reply = Message::from_vec(&data[..n])?;
                reply.set_message_type(MessageType::Response);
                if invalid_id {
                    let id = reply.id().wrapping_add(1);
                    reply.set_id(id);
                } else {
                    reply.take_queries();
                }
                udp.send_to(&reply.to_vec()?, peer).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (served, result) = tokio::join!(invalid_reply, engine.tcp_via("direct", &target));
            served?;
            let error = result.err().context("mismatched DNS reply was accepted")?;
            assert!(error.to_string().contains("mismatched bound DNS response"));
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("proxy resolver bootstrap timeout")?
}
