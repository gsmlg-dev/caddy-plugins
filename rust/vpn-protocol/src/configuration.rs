use super::{Error, decode_varint, encode_varint};
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub request_id: u64,
    pub prefix: IpNet,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    pub ip_protocol: u8,
}

pub fn encode_addresses(addresses: &[Address]) -> Result<Vec<u8>, Error> {
    if addresses.len() > 256 {
        return Err(Error::TooLarge);
    }
    let mut bytes = vec![];
    for address in addresses {
        if address.prefix.addr() != address.prefix.network() {
            return Err(Error::Invalid("assigned prefix has host bits"));
        }
        encode_varint(address.request_id, &mut bytes)?;
        encode_ip(address.prefix.addr(), &mut bytes);
        bytes.push(address.prefix.prefix_len());
    }
    Ok(bytes)
}
pub fn decode_addresses(mut bytes: &[u8]) -> Result<Vec<Address>, Error> {
    let mut addresses = vec![];
    while !bytes.is_empty() {
        if addresses.len() == 256 {
            return Err(Error::TooLarge);
        }
        let (request_id, n) = decode_varint(bytes)?;
        bytes = &bytes[n..];
        let (address, n) = decode_ip(bytes)?;
        bytes = &bytes[n..];
        let prefix = *bytes.first().ok_or(Error::Truncated)?;
        bytes = &bytes[1..];
        let prefix =
            IpNet::new(address, prefix).map_err(|_| Error::Invalid("assigned prefix length"))?;
        if prefix.addr() != prefix.network() {
            return Err(Error::Invalid("assigned prefix has host bits"));
        }
        addresses.push(Address { request_id, prefix });
    }
    Ok(addresses)
}
pub fn encode_routes(routes: &[Route]) -> Result<Vec<u8>, Error> {
    validate_routes(routes)?;
    let mut bytes = vec![];
    for route in routes {
        encode_ip(route.start_ip, &mut bytes);
        bytes.extend(ip_bytes(route.end_ip));
        bytes.push(route.ip_protocol);
    }
    Ok(bytes)
}
pub fn decode_routes(mut bytes: &[u8]) -> Result<Vec<Route>, Error> {
    let mut routes = vec![];
    while !bytes.is_empty() {
        if routes.len() == 256 {
            return Err(Error::TooLarge);
        }
        let (start_ip, n) = decode_ip(bytes)?;
        bytes = &bytes[n..];
        let width = if start_ip.is_ipv4() { 4 } else { 16 };
        let data = bytes.get(..width + 1).ok_or(Error::Truncated)?;
        let end_ip = if width == 4 {
            IpAddr::from(<[u8; 4]>::try_from(&data[..4]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&data[..16]).unwrap())
        };
        routes.push(Route {
            start_ip,
            end_ip,
            ip_protocol: data[width],
        });
        bytes = &bytes[width + 1..];
    }
    validate_routes(&routes)?;
    Ok(routes)
}
fn validate_routes(routes: &[Route]) -> Result<(), Error> {
    if routes.len() > 256 {
        return Err(Error::TooLarge);
    }
    for (i, route) in routes.iter().enumerate() {
        if route.start_ip.is_ipv4() != route.end_ip.is_ipv4() || route.start_ip > route.end_ip {
            return Err(Error::Invalid("route range"));
        }
        if i > 0 {
            let p = &routes[i - 1];
            if (p.start_ip.is_ipv6(), p.ip_protocol, p.start_ip)
                >= (route.start_ip.is_ipv6(), route.ip_protocol, route.start_ip)
            {
                return Err(Error::Invalid("unordered routes"));
            }
        }
        for p in &routes[..i] {
            if p.start_ip.is_ipv4() == route.start_ip.is_ipv4()
                && (p.ip_protocol == route.ip_protocol
                    || p.ip_protocol == 0
                    || route.ip_protocol == 0)
                && p.start_ip <= route.end_ip
                && route.start_ip <= p.end_ip
            {
                return Err(Error::Invalid("overlapping routes"));
            }
        }
    }
    Ok(())
}
pub fn routes_from_prefixes(prefixes: &[String]) -> Result<Vec<Route>, Error> {
    if prefixes.len() > 256 {
        return Err(Error::TooLarge);
    }
    let mut routes = vec![];
    for prefix in prefixes {
        let net: IpNet = prefix.parse().map_err(|_| Error::Invalid("route prefix"))?;
        routes.push(Route {
            start_ip: net.network(),
            end_ip: net.broadcast(),
            ip_protocol: 0,
        });
    }
    routes.sort();
    let mut merged: Vec<Route> = vec![];
    for route in routes {
        if let Some(previous) = merged.last_mut()
            && previous.start_ip.is_ipv4() == route.start_ip.is_ipv4()
            && (previous.end_ip >= route.start_ip
                || next_ip(previous.end_ip) == Some(route.start_ip))
        {
            previous.end_ip = previous.end_ip.max(route.end_ip);
            continue;
        }
        merged.push(route);
    }
    validate_routes(&merged)?;
    Ok(merged)
}
fn next_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).checked_add(1).map(|n| IpAddr::V4(n.into())),
        IpAddr::V6(ip) => u128::from(ip).checked_add(1).map(|n| IpAddr::V6(n.into())),
    }
}
fn encode_ip(ip: IpAddr, bytes: &mut Vec<u8>) {
    bytes.push(if ip.is_ipv4() { 4 } else { 6 });
    bytes.extend(ip_bytes(ip));
}
pub(crate) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}
fn decode_ip(bytes: &[u8]) -> Result<(IpAddr, usize), Error> {
    match bytes.first() {
        Some(4) => Ok((
            IpAddr::from(<[u8; 4]>::try_from(bytes.get(1..5).ok_or(Error::Truncated)?).unwrap()),
            5,
        )),
        Some(6) => Ok((
            IpAddr::from(<[u8; 16]>::try_from(bytes.get(1..17).ok_or(Error::Truncated)?).unwrap()),
            17,
        )),
        None => Err(Error::Truncated),
        _ => Err(Error::Invalid("address family")),
    }
}
