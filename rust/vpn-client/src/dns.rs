use crate::engine::Engine;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
};

pub async fn udp(engine: Arc<Engine>, socket: UdpSocket) -> Result<()> {
    let socket = Arc::new(socket);
    let limit = Arc::new(Semaphore::new(256));
    let mut requests = JoinSet::new();
    let mut buffer = vec![0; 65535];
    loop {
        tokio::select! {
            request = socket.recv_from(&mut buffer) => {
                let (n, peer) = request?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let data = buffer[..n].to_vec();
                let engine = engine.clone();
                let socket = socket.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    if let Ok(response) = respond(&engine, &data, false, peer).await {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

pub async fn tcp(engine: Arc<Engine>, listener: TcpListener) -> Result<()> {
    let limit = Arc::new(Semaphore::new(256));
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            request = listener.accept() => {
                let (stream, peer) = request?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let engine = engine.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    let _ = tcp_connection(&engine, stream, peer).await;
                });
            }
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

async fn tcp_connection(engine: &Engine, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    loop {
        let query = tokio::time::timeout(Duration::from_secs(30), async {
            let n = stream.read_u16().await? as usize;
            if n < 12 {
                bail!("DNS query too short");
            }
            let mut data = vec![0; n];
            stream.read_exact(&mut data).await?;
            Ok::<_, anyhow::Error>(data)
        })
        .await
        .context("DNS connection idle timeout")??;
        let response = respond(engine, &query, true, peer).await?;
        stream.write_u16(response.len().try_into()?).await?;
        stream.write_all(&response).await?;
    }
}

async fn respond(engine: &Engine, data: &[u8], tcp: bool, peer: SocketAddr) -> Result<Vec<u8>> {
    match tokio::time::timeout(Duration::from_secs(10), exchange(engine, data, tcp, peer)).await {
        Ok(Ok(response)) => Ok(response),
        _ => {
            let mut response = Message::from_vec(data)?;
            response
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::ServFail);
            response.take_answers();
            response.take_name_servers();
            response.take_additionals();
            Ok(response.to_vec()?)
        }
    }
}

async fn exchange(engine: &Engine, data: &[u8], tcp: bool, peer: SocketAddr) -> Result<Vec<u8>> {
    let query = Message::from_vec(data)?;
    if query.message_type() != MessageType::Query {
        bail!("DNS request is not a query");
    }
    let question = query
        .queries()
        .first()
        .context("DNS query contains no question")?;
    let mut meta = engine.metadata(
        &engine.config.dns_upstream,
        if tcp { "tcp" } else { "udp" },
        "dns",
    )?;
    meta.src_ip = peer.ip().to_canonical().to_string();
    meta.src_port = peer.port();
    meta.domain = question
        .name()
        .to_utf8()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let outbound = if engine.config.dns_outbound.is_empty() {
        engine.policy.decide(&meta).outbound
    } else {
        engine.config.dns_outbound.clone()
    };
    let response = if tcp {
        let mut stream = engine
            .tcp_via(&outbound, &engine.config.dns_upstream)
            .await?;
        stream.write_u16(data.len().try_into()?).await?;
        stream.write_all(data).await?;
        let n = stream.read_u16().await? as usize;
        let mut response = vec![0; n];
        stream.read_exact(&mut response).await?;
        response
    } else {
        let mut pipe = engine
            .udp_via(&outbound, &engine.config.dns_upstream)
            .await?;
        pipe.send.send(Bytes::copy_from_slice(data)).await?;
        pipe.receive
            .recv()
            .await
            .context("DNS tunnel closed")?
            .to_vec()
    };
    let message = Message::from_vec(&response)?;
    if message.message_type() != MessageType::Response
        || message.id() != query.id()
        || message.queries() != query.queries()
    {
        bail!("DNS response does not match query");
    }
    remember_answers(engine, &message);
    Ok(response)
}

/// Call only after a response was matched to its original query and flow.
pub(crate) fn remember_answers(engine: &Engine, message: &Message) {
    if message.message_type() != MessageType::Response
        || message.truncated()
        || message.response_code() != ResponseCode::NoError
    {
        return;
    }
    let Some(question) = message.queries().first() else {
        return;
    };
    let domain = question.name().to_utf8();
    let mut canonical = question.name().clone();
    let mut minimum = u32::MAX;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        if seen.len() >= 32 || !seen.insert(canonical.to_utf8().to_ascii_lowercase()) {
            return;
        }
        let alias = message.answers().iter().find(|record| {
            record.name() == &canonical
                && matches!(record.data(), hickory_proto::rr::RData::CNAME(_))
        });
        let Some(alias) = alias else { break };
        let hickory_proto::rr::RData::CNAME(target) = alias.data() else {
            unreachable!()
        };
        minimum = minimum.min(alias.ttl());
        canonical = target.0.clone();
    }
    for record in message
        .answers()
        .iter()
        .filter(|record| record.name() == &canonical)
    {
        let ip = match record.data() {
            hickory_proto::rr::RData::A(ip) => Some(IpAddr::V4(ip.0)),
            hickory_proto::rr::RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
            _ => None,
        };
        if let Some(ip) = ip {
            engine.remember_dns(ip, domain.clone(), minimum.min(record.ttl()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, CNAME},
        },
    };
    fn message(alias_ttl: u32) -> Message {
        let mut message = Message::new();
        message
            .set_message_type(MessageType::Response)
            .add_query(Query::query(
                Name::from_ascii("app.example.").unwrap(),
                RecordType::A,
            ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("app.example.").unwrap(),
            alias_ttl,
            RData::CNAME(CNAME(Name::from_ascii("edge.example.").unwrap())),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("edge.example.").unwrap(),
            300,
            RData::A(A("192.0.2.8".parse().unwrap())),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("unrelated.example.").unwrap(),
            300,
            RData::A(A("192.0.2.9".parse().unwrap())),
        ));
        message
    }
    #[test]
    fn alias_cache_uses_minimum_ttl_and_excludes_zero_or_unrelated_answers() {
        let engine = Engine::new(
            serde_json::from_value(serde_json::json!({"default_outbound":"direct"})).unwrap(),
        )
        .unwrap();
        let start = std::time::Instant::now();
        remember_answers(&engine, &message(17));
        let cache = engine.dns_cache.read().unwrap();
        let entry = &cache[&"192.0.2.8".parse().unwrap()];
        assert_eq!(entry.names.len(), 1);
        assert!(entry.names["app.example"].duration_since(start) < Duration::from_secs(18));
        assert!(!cache.contains_key(&"192.0.2.9".parse().unwrap()));
        drop(cache);
        remember_answers(&engine, &message(0));
        assert!(engine.dns_cache.read().unwrap().is_empty());
    }
}
