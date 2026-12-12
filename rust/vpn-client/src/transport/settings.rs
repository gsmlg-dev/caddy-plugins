//! Observe peer HTTP/3 SETTINGS while forwarding the identical bytes to h3.
//! h3 0.0.9 does not expose getters for the two extension settings we must verify.
use bytes::Bytes;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming};
use std::task::{Context, Poll};
use tokio::sync::watch;

pub struct Observed {
    inner: h3_quinn::Connection,
    settings: watch::Sender<Option<(bool, bool)>>,
}
impl Observed {
    pub fn new(connection: quinn::Connection) -> (Self, watch::Receiver<Option<(bool, bool)>>) {
        let (tx, rx) = watch::channel(None);
        (
            Self {
                inner: h3_quinn::Connection::new(connection),
                settings: tx,
            },
            rx,
        )
    }
}

impl quic::OpenStreams<Bytes> for Observed {
    type BidiStream = h3_quinn::BidiStream<Bytes>;
    type SendStream = h3_quinn::SendStream<Bytes>;
    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        <h3_quinn::Connection as quic::OpenStreams<Bytes>>::poll_open_bidi(&mut self.inner, cx)
    }
    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        <h3_quinn::Connection as quic::OpenStreams<Bytes>>::poll_open_send(&mut self.inner, cx)
    }
    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        <h3_quinn::Connection as quic::OpenStreams<Bytes>>::close(&mut self.inner, code, reason)
    }
}
impl quic::Connection<Bytes> for Observed {
    type RecvStream = ObservedRecv;
    type OpenStreams = h3_quinn::OpenStreams;
    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        <h3_quinn::Connection as quic::Connection<Bytes>>::poll_accept_recv(&mut self.inner, cx)
            .map(|r| {
                r.map(|inner| ObservedRecv {
                    inner,
                    settings: self.settings.clone(),
                    prefix: vec![],
                    done: false,
                })
            })
    }
    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        <h3_quinn::Connection as quic::Connection<Bytes>>::poll_accept_bidi(&mut self.inner, cx)
    }
    fn opener(&self) -> Self::OpenStreams {
        <h3_quinn::Connection as quic::Connection<Bytes>>::opener(&self.inner)
    }
}
pub struct ObservedRecv {
    inner: h3_quinn::RecvStream,
    settings: watch::Sender<Option<(bool, bool)>>,
    prefix: Vec<u8>,
    done: bool,
}
impl quic::RecvStream for ObservedRecv {
    type Buf = Bytes;
    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let result = quic::RecvStream::poll_data(&mut self.inner, cx);
        if !self.done
            && let Poll::Ready(Ok(Some(ref bytes))) = result
        {
            if self.prefix.len() + bytes.len() > 65536 {
                self.done = true;
                let _ = self.settings.send(Some((false, false)));
            } else {
                self.prefix.extend_from_slice(bytes);
                match parse_settings(&self.prefix) {
                    Ok(Some(flags)) => {
                        self.done = true;
                        let _ = self.settings.send(Some(flags));
                    }
                    Ok(None) => {}
                    Err(()) => self.done = true,
                }
            }
        }
        result
    }
    fn stop_sending(&mut self, code: u64) {
        quic::RecvStream::stop_sending(&mut self.inner, code)
    }
    fn recv_id(&self) -> quic::StreamId {
        quic::RecvStream::recv_id(&self.inner)
    }
}
fn parse_settings(input: &[u8]) -> Result<Option<(bool, bool)>, ()> {
    let Ok((stream, n)) = gsmlg_vpn_protocol::decode_varint(input) else {
        return Ok(None);
    };
    if stream != 0 {
        return Err(());
    }
    let Ok((kind, m)) = gsmlg_vpn_protocol::decode_varint(&input[n..]) else {
        return Ok(None);
    };
    if kind != 4 {
        return Err(());
    }
    let Ok((len, k)) = gsmlg_vpn_protocol::decode_varint(&input[n + m..]) else {
        return Ok(None);
    };
    if len > 65536 {
        return Err(());
    }
    let Some(mut body) = input.get(n + m + k..n + m + k + len as usize) else {
        return Ok(None);
    };
    let (mut datagram, mut connect) = (false, false);
    while !body.is_empty() {
        let (id, i) = gsmlg_vpn_protocol::decode_varint(body).map_err(|_| ())?;
        let (value, j) = gsmlg_vpn_protocol::decode_varint(&body[i..]).map_err(|_| ())?;
        if id == 0x33 {
            datagram = value == 1;
        }
        if id == 8 {
            connect = value == 1;
        }
        body = &body[i + j..];
    }
    Ok(Some((datagram, connect)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_settings() {
        let b = [0, 4, 4, 0x33, 1, 8, 1];
        for i in 0..b.len() {
            assert!(parse_settings(&b[..i]).unwrap().is_none());
        }
        assert_eq!(parse_settings(&b).unwrap(), Some((true, true)));
    }
}
