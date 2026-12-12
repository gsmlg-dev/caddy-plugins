use super::{Error, configuration::ip_bytes, ip_addresses};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}
#[derive(Clone, Debug)]
pub struct Packet {
    pub flow: Flow,
    pub network: &'static str,
    pub header_len: usize,
    pub fragmented: bool,
    pub fragment_offset: u16,
    pub unsafe_mapping: bool,
}

pub fn parse_ip(packet: &[u8]) -> Result<Packet, Error> {
    let (src, dst) = ip_addresses(packet)?;
    let (mut protocol, mut header_len, fragmented, fragment_offset, mut unsafe_mapping);
    if src.is_ipv4() {
        protocol = packet[9];
        header_len = (packet[0] as usize & 15) * 4;
        let field = u16::from_be_bytes([packet[6], packet[7]]);
        fragmented = field & 0x3fff != 0;
        fragment_offset = field & 0x1fff;
        unsafe_mapping = false;
        let mut offset = 20;
        while offset < header_len {
            match packet[offset] {
                0 => break,
                1 => offset += 1,
                kind => {
                    if offset + 2 > header_len
                        || packet[offset + 1] < 2
                        || offset + packet[offset + 1] as usize > header_len
                    {
                        return Err(Error::Invalid("IPv4 options"));
                    }
                    if kind == 131 || kind == 137 {
                        unsafe_mapping = true;
                    }
                    offset += packet[offset + 1] as usize;
                }
            }
        }
    } else {
        protocol = packet[6];
        header_len = 40;
        let mut is_fragmented = false;
        let mut fragment = 0;
        unsafe_mapping = false;
        let mut extensions = 0;
        loop {
            let length = match protocol {
                0 | 43 | 60 => {
                    if header_len + 2 > packet.len() {
                        return Err(Error::Truncated);
                    }
                    if protocol == 43 {
                        unsafe_mapping = true;
                    }
                    (packet[header_len + 1] as usize + 1) * 8
                }
                44 => {
                    if header_len + 8 > packet.len() {
                        return Err(Error::Truncated);
                    }
                    is_fragmented = true;
                    fragment =
                        u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]) >> 3;
                    8
                }
                51 => {
                    if header_len + 2 > packet.len() {
                        return Err(Error::Truncated);
                    }
                    unsafe_mapping = true;
                    (packet[header_len + 1] as usize + 2) * 4
                }
                _ => break,
            };
            extensions += 1;
            if extensions > 16 || length < 8 || header_len + length > packet.len() {
                return Err(Error::Invalid("IPv6 extension chain"));
            }
            protocol = packet[header_len];
            header_len += length;
            if fragment != 0 {
                break;
            }
        }
        fragmented = is_fragmented;
        fragment_offset = fragment;
    }
    let network = match protocol {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => "ip",
    };
    let (mut src_port, mut dst_port) = (0, 0);
    if fragment_offset == 0 && (protocol == 6 || protocol == 17) {
        if packet.len() < header_len + 4 {
            return Err(Error::Truncated);
        }
        src_port = u16::from_be_bytes([packet[header_len], packet[header_len + 1]]);
        dst_port = u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]);
    }
    Ok(Packet {
        flow: Flow {
            src,
            dst,
            src_port,
            dst_port,
            protocol,
        },
        network,
        header_len,
        fragmented,
        fragment_offset,
        unsafe_mapping,
    })
}

/// Preserve complete IP packets. Only address mapping requires transport parsing.
/// Fragmented, authenticated, source-routed and ICMP-error mappings fail closed.
pub fn rewrite_addresses(
    packet: &[u8],
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
) -> Result<Vec<u8>, Error> {
    let parsed = parse_ip(packet)?;
    let src = source.unwrap_or(parsed.flow.src);
    let dst = destination.unwrap_or(parsed.flow.dst);
    if src.is_ipv4() != parsed.flow.src.is_ipv4() || dst.is_ipv4() != parsed.flow.dst.is_ipv4() {
        return Err(Error::Invalid("address mapping family mismatch"));
    }
    let mut result = packet.to_vec();
    if src == parsed.flow.src && dst == parsed.flow.dst {
        return Ok(result);
    }
    if parsed.fragmented || parsed.unsafe_mapping {
        return Err(Error::Invalid("packet cannot be safely address-mapped"));
    }
    let payload = &packet[parsed.header_len..];
    if icmp_error(&parsed, payload) {
        return rewrite_icmp_error(packet, &parsed, src, dst);
    }
    let checksum_offset = match parsed.flow.protocol {
        6 => {
            if payload.len() < 20
                || (payload[12] as usize >> 4) * 4 < 20
                || (payload[12] as usize >> 4) * 4 > payload.len()
            {
                return Err(Error::Invalid("TCP header"));
            }
            Some(16)
        }
        17 => {
            if payload.len() < 8
                || u16::from_be_bytes([payload[4], payload[5]]) as usize != payload.len()
            {
                return Err(Error::Invalid("UDP length"));
            }
            Some(6)
        }
        1 if src.is_ipv4() && payload.len() >= 8 && (payload[0] == 0 || payload[0] == 8) => None,
        58 if src.is_ipv6() && payload.len() >= 8 && (payload[0] == 128 || payload[0] == 129) => {
            Some(2)
        }
        _ => return Err(Error::Invalid("transport cannot be safely address-mapped")),
    };
    if let Some(offset) = checksum_offset {
        let position = parsed.header_len + offset;
        let old = u16::from_be_bytes([result[position], result[position + 1]]);
        if parsed.flow.protocol == 17 && old == 0 {
            if src.is_ipv6() {
                return Err(Error::Invalid("IPv6 UDP checksum is zero"));
            }
        } else {
            let mut value = replace_checksum(old, &ip_bytes(parsed.flow.src), &ip_bytes(src));
            value = replace_checksum(value, &ip_bytes(parsed.flow.dst), &ip_bytes(dst));
            if parsed.flow.protocol == 17 && value == 0 {
                value = 0xffff;
            }
            result[position..position + 2].copy_from_slice(&value.to_be_bytes());
        }
    }
    if src.is_ipv4() {
        result[12..16].copy_from_slice(&ip_bytes(src));
        result[16..20].copy_from_slice(&ip_bytes(dst));
        result[10..12].fill(0);
        let value = internet_checksum(&result[..parsed.header_len]);
        result[10..12].copy_from_slice(&value.to_be_bytes());
    } else {
        result[8..24].copy_from_slice(&ip_bytes(src));
        result[24..40].copy_from_slice(&ip_bytes(dst));
    }
    Ok(result)
}

fn icmp_error(parsed: &Packet, payload: &[u8]) -> bool {
    match (parsed.flow.protocol, payload.first()) {
        (1, Some(3 | 11 | 12)) if parsed.flow.src.is_ipv4() => true,
        (58, Some(1..=4)) if parsed.flow.src.is_ipv6() => true,
        _ => false,
    }
}
/// Metadata from the original packet quoted by ICMP errors, including PMTU errors.
/// RFCs permit quotations shorter than the original packet length.
pub fn icmp_quoted_packet(packet: &[u8]) -> Result<Option<Packet>, Error> {
    let outer = parse_ip(packet)?;
    let payload = &packet[outer.header_len..];
    if !icmp_error(&outer, payload) {
        return Ok(None);
    }
    if payload.len() < 8 {
        return Err(Error::Truncated);
    }
    let quote = parse_quote(&payload[8..])?;
    if quote.flow.src.is_ipv4() != outer.flow.src.is_ipv4() {
        return Err(Error::Invalid("ICMP quote family mismatch"));
    }
    Ok(Some(quote))
}
fn parse_quote(quote: &[u8]) -> Result<Packet, Error> {
    let mut available = quote.to_vec();
    match quote.first().map(|v| v >> 4) {
        Some(4) => {
            if quote.len() < 20 {
                return Err(Error::Truncated);
            }
            let declared = u16::from_be_bytes([quote[2], quote[3]]) as usize;
            if declared < 20 {
                return Err(Error::Invalid("quoted IPv4 length"));
            }
            available.truncate(declared.min(quote.len()));
            let size = available.len() as u16;
            available[2..4].copy_from_slice(&size.to_be_bytes());
        }
        Some(6) => {
            if quote.len() < 40 {
                return Err(Error::Truncated);
            }
            let declared = u16::from_be_bytes([quote[4], quote[5]]) as usize + 40;
            available.truncate(declared.min(quote.len()));
            let size = (available.len() - 40) as u16;
            available[4..6].copy_from_slice(&size.to_be_bytes());
        }
        _ => return Err(Error::Invalid("quoted IP version")),
    }
    parse_ip(&available)
}
fn rewrite_icmp_error(
    packet: &[u8],
    outer: &Packet,
    src: IpAddr,
    dst: IpAddr,
) -> Result<Vec<u8>, Error> {
    let quote = icmp_quoted_packet(packet)?.ok_or(Error::Invalid("not an ICMP error"))?;
    let map = |ip| {
        if ip == outer.flow.src {
            src
        } else if ip == outer.flow.dst {
            dst
        } else {
            ip
        }
    };
    let quoted_src = map(quote.flow.src);
    let quoted_dst = map(quote.flow.dst);
    let mut result = packet.to_vec();
    let offset = outer.header_len + 8;
    if quoted_src != quote.flow.src || quoted_dst != quote.flow.dst {
        if quote.unsafe_mapping {
            return Err(Error::Invalid(
                "quoted packet cannot be safely address-mapped",
            ));
        }
        let checksum_offset = if quote.fragment_offset != 0 {
            None
        } else {
            match quote.flow.protocol {
                6 => Some(16),
                17 => Some(6),
                58 => Some(2),
                1 => None,
                _ => {
                    return Err(Error::Invalid(
                        "quoted protocol cannot be safely address-mapped",
                    ));
                }
            }
        };
        if let Some(checksum_offset) = checksum_offset {
            let position = offset + quote.header_len + checksum_offset;
            if result.len() == position + 1 {
                return Err(Error::Truncated);
            }
            if result.len() >= position + 2 {
                let old = u16::from_be_bytes([result[position], result[position + 1]]);
                if quote.flow.protocol == 17 && old == 0 {
                    if quoted_src.is_ipv6() {
                        return Err(Error::Invalid("quoted IPv6 UDP checksum is zero"));
                    }
                } else {
                    let mut value =
                        replace_checksum(old, &ip_bytes(quote.flow.src), &ip_bytes(quoted_src));
                    value =
                        replace_checksum(value, &ip_bytes(quote.flow.dst), &ip_bytes(quoted_dst));
                    if quote.flow.protocol == 17 && value == 0 {
                        value = 0xffff;
                    }
                    result[position..position + 2].copy_from_slice(&value.to_be_bytes());
                }
            }
        }
        replace_header(
            &mut result[offset..],
            quote.header_len,
            quoted_src,
            quoted_dst,
        );
    }
    replace_header(&mut result, outer.header_len, src, dst);
    result[outer.header_len + 2..outer.header_len + 4].fill(0);
    let mut checksum_data = vec![];
    if src.is_ipv6() {
        checksum_data.extend(ip_bytes(src));
        checksum_data.extend(ip_bytes(dst));
        checksum_data.extend_from_slice(&((result.len() - outer.header_len) as u32).to_be_bytes());
        checksum_data.extend_from_slice(&[0, 0, 0, 58]);
    }
    checksum_data.extend_from_slice(&result[outer.header_len..]);
    let value = internet_checksum(&checksum_data);
    result[outer.header_len + 2..outer.header_len + 4].copy_from_slice(&value.to_be_bytes());
    Ok(result)
}
fn replace_header(packet: &mut [u8], header_len: usize, src: IpAddr, dst: IpAddr) {
    if src.is_ipv4() {
        packet[12..16].copy_from_slice(&ip_bytes(src));
        packet[16..20].copy_from_slice(&ip_bytes(dst));
        packet[10..12].fill(0);
        let value = internet_checksum(&packet[..header_len]);
        packet[10..12].copy_from_slice(&value.to_be_bytes());
    } else {
        packet[8..24].copy_from_slice(&ip_bytes(src));
        packet[24..40].copy_from_slice(&ip_bytes(dst));
    }
}
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        sum += if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn replace_checksum(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut sum = (!checksum) as u32;
    for (a, b) in old
        .as_chunks::<2>()
        .0
        .iter()
        .zip(new.as_chunks::<2>().0.iter())
    {
        sum += (!u16::from_be_bytes([a[0], a[1]])) as u32 + u16::from_be_bytes([b[0], b[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
