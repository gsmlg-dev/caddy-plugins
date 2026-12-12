//! Wire types and bounded, deterministic codecs for gsmlg-vpn/1.
//! This crate has no network, runtime, operating-system or Caddy dependencies.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
mod configuration;
pub use configuration::*;
mod packet;
pub use packet::*;

pub const ALPN: &[u8] = b"gsmlg-vpn/1";
pub const VERSION: u32 = 1;
pub const MAX_CONTROL: usize = 65_536;
pub const MAX_CAPSULE: usize = 1_048_576;
pub const MAX_VARINT: u64 = (1 << 62) - 1;
pub const DATAGRAM_CAPSULE: u64 = 0;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("truncated message")]
    Truncated,
    #[error("message exceeds protocol size limit")]
    TooLarge,
    #[error("invalid protocol message: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Open {
    pub version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub context_id: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct Reply {
    pub version: u32,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub context_id: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl Open {
    pub fn new(mode: &str, token: String) -> Self {
        Self {
            version: VERSION,
            token,
            mode: mode.into(),
            target: String::new(),
            context_id: 0,
            mtu: 0,
            capabilities: vec![],
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::Invalid("unsupported version"));
        }
        if self.context_id > MAX_VARINT {
            return Err(Error::Invalid("context id out of range"));
        }
        match self.mode.as_str() {
            "ip" if self.context_id == 0 && self.target.is_empty() => {}
            "udp" if self.context_id == 0 && !self.target.is_empty() => {}
            "tcp" if !self.target.is_empty() => {}
            _ => return Err(Error::Invalid("invalid mode, target or context")),
        }
        Ok(())
    }
}

impl Reply {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::Invalid("unsupported reply version"));
        }
        if self.status != "ok" && self.status != "error" {
            return Err(Error::Invalid("invalid reply status"));
        }
        if self.context_id > MAX_VARINT {
            return Err(Error::Invalid("context id out of range"));
        }
        Ok(())
    }
}

pub fn encode_control<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(value)?;
    if body.is_empty() || body.len() > MAX_CONTROL {
        return Err(Error::TooLarge);
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn decode_control<'a, T: Deserialize<'a>>(frame: &'a [u8]) -> Result<T, Error> {
    let header: [u8; 4] = frame.get(..4).ok_or(Error::Truncated)?.try_into().unwrap();
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_CONTROL {
        return Err(Error::TooLarge);
    }
    let body = frame.get(4..4 + length).ok_or(Error::Truncated)?;
    if frame.len() != length + 4 {
        return Err(Error::Invalid("trailing control bytes"));
    }
    decode_json(body)
}

/// Reject duplicate or ambiguous top-level keys before deserializing typed fields.
/// Unknown lowercase keys remain extensible for future compatible capabilities.
pub fn decode_json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Error> {
    use serde::de::{self, MapAccess, Visitor};
    struct Keys;
    impl<'de> Visitor<'de> for Keys {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a control JSON object")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
            let mut seen = std::collections::BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if key.is_empty()
                    || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    || !seen.insert(key)
                {
                    return Err(de::Error::custom("duplicate or noncanonical control key"));
                }
                map.next_value::<de::IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let mut reader = serde_json::Deserializer::from_slice(body);
    serde::de::Deserializer::deserialize_map(&mut reader, Keys)?;
    reader.end()?;
    Ok(serde_json::from_slice(body)?)
}

pub fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<(), Error> {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < (1 << 30) {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else if value <= MAX_VARINT {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    } else {
        return Err(Error::Invalid("varint out of range"));
    }
    Ok(())
}

pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(..len).ok_or(Error::Truncated)?;
    let mut value = (first & 0x3f) as u64;
    for byte in &bytes[1..] {
        value = (value << 8) | (*byte as u64);
    }
    Ok((value, len))
}

pub fn datagram(context: u64, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    encode_varint(context, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn parse_datagram(input: &[u8]) -> Result<(u64, &[u8]), Error> {
    let (context, n) = decode_varint(input)?;
    Ok((context, &input[n..]))
}

pub fn capsule(kind: u64, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_CAPSULE {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(payload.len() + 16);
    encode_varint(kind, &mut out)?;
    encode_varint(payload.len() as u64, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Returns one complete capsule; a truncated prefix is retryable by the caller.
pub fn parse_capsule(input: &[u8]) -> Result<(u64, &[u8], usize), Error> {
    let (kind, n) = decode_varint(input)?;
    let (length, m) = decode_varint(&input[n..])?;
    if length > MAX_CAPSULE as u64 {
        return Err(Error::TooLarge);
    }
    let end = n + m + length as usize;
    Ok((kind, input.get(n + m..end).ok_or(Error::Truncated)?, end))
}

/// Validates IP packet framing before injecting packets into a TUN interface.
pub fn ip_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr), Error> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return Err(Error::Truncated);
            }
            let header = (packet[0] as usize & 15) * 4;
            let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if header < 20 || header > packet.len() || length != packet.len() {
                return Err(Error::Invalid("IPv4 length"));
            }
            Ok((
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
            ))
        }
        Some(6) => {
            if packet.len() < 40 {
                return Err(Error::Truncated);
            }
            let length = u16::from_be_bytes([packet[4], packet[5]]) as usize + 40;
            if length != packet.len() {
                return Err(Error::Invalid("IPv6 length"));
            }
            Ok((
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24]).unwrap(),
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).unwrap(),
                )),
            ))
        }
        _ => Err(Error::Invalid("IP version")),
    }
}

/// Percent-encode a path variable using RFC 3986 unreserved characters only.
pub fn path_variable(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quic_varint_vectors() {
        for (value, hex) in [
            (0, "00"),
            (63, "3f"),
            (64, "4040"),
            (15293, "7bbd"),
            (16384, "80004000"),
            (494878333, "9d7f3e7d"),
            (151288809941952652, "c2197c5eff14e88c"),
        ] {
            let mut out = vec![];
            encode_varint(value, &mut out).unwrap();
            assert_eq!(
                out.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                hex
            );
            assert_eq!(decode_varint(&out).unwrap(), (value, out.len()));
            for n in 0..out.len() {
                assert!(matches!(decode_varint(&out[..n]), Err(Error::Truncated)));
            }
        }
    }
    #[test]
    fn control_and_capsules_are_bounded() {
        let open = Open::new("ip", "secret".into());
        let data = encode_control(&open).unwrap();
        assert_eq!(decode_control::<Open>(&data).unwrap(), open);
        assert!(decode_control::<Open>(&[0, 2, 0, 0]).is_err());
        let payload = datagram(64, b"hello").unwrap();
        let encoded = capsule(0, &payload).unwrap();
        let (kind, body, n) = parse_capsule(&encoded).unwrap();
        assert_eq!((kind, n), (0, encoded.len()));
        assert_eq!(parse_datagram(body).unwrap(), (64, &b"hello"[..]));
        for n in 0..encoded.len() {
            assert!(parse_capsule(&encoded[..n]).is_err());
        }
    }
    #[test]
    fn ip_and_ipv6_path_validation() {
        assert_eq!(path_variable("2001:db8::1"), "2001%3Adb8%3A%3A1");
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        packet[12] = 10;
        packet[16] = 11;
        assert!(ip_addresses(&packet).is_ok());
        packet.push(0);
        assert!(ip_addresses(&packet).is_err());
    }
}
