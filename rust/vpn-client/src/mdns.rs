//! Session-scoped DNS-SD reflection. Raw IP authorization is unchanged.
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, PTR, SRV},
        },
    };
    fn cfg(services: Option<Vec<String>>) -> Config {
        Config {
            interfaces: vec!["vpn0".into(), "lan0".into()],
            ipv4: true,
            ipv6: true,
            services,
        }
    }
    #[test]
    fn offers_are_bounded_and_selection_cannot_expand_authority() {
        let local = cfg(Some(vec!["_ssh._tcp".into()]));
        assert_eq!(local.offer().unwrap(), "mdns-v1/46/_ssh._tcp");
        assert!(
            Selection::accepted(&local, &["mdns-v1/4/_ssh._tcp".into()])
                .unwrap()
                .is_some()
        );
        assert!(Selection::accepted(&local, &["mdns-v1/46/*".into()]).is_err());
        assert!(Selection::accepted(&local, &["mdns-v1/46/_ipp._tcp".into()]).is_err());
        assert!(cfg(Some(vec![])).validate().is_err());
        assert!(Selection::parse("mdns-v1/64/*").is_err());
        assert!(Selection::parse("mdns-v1/4/_ssh._tcp,_ssh._tcp").is_err());
    }
    #[test]
    fn service_lists_use_the_wire_byte_limit() {
        let allowed = cfg(Some((0..40).map(|i| format!("_svc{i}._tcp")).collect()));
        assert!(allowed.validate().is_ok());
        let too_long = cfg(Some((0..100).map(|i| format!("_svc{i}._tcp")).collect()));
        assert!(too_long.validate().is_err());
    }

    #[test]
    fn mixed_records_in_every_section_keep_only_allowed_service_dependencies() {
        let selection = Selection::parse("mdns-v1/46/_ssh._tcp").unwrap();
        let mut filter = Filter::new(selection);
        let name = |value: &str| Name::from_ascii(value).unwrap();
        let mut message = Message::new();
        message.set_message_type(MessageType::Response);
        message.add_answer(Record::from_rdata(
            name("_ssh._tcp.local."),
            120,
            RData::PTR(PTR(name("box._ssh._tcp.local."))),
        ));
        message.add_name_server(Record::from_rdata(
            name("box._ssh._tcp.local."),
            120,
            RData::SRV(SRV::new(0, 0, 22, name("box.local."))),
        ));
        message.add_additional(Record::from_rdata(
            name("box.local."),
            120,
            RData::A(A("192.0.2.7".parse().unwrap())),
        ));
        for owner in ["_ipp._tcp.local.", "printer.local."] {
            message.add_additional(Record::from_rdata(
                name(owner),
                120,
                RData::A(A("192.0.2.8".parse().unwrap())),
            ));
        }
        let output = Message::from_vec(
            &filter
                .filter(&message.to_vec().unwrap(), Instant::now())
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(output.answers().len(), 1);
        assert_eq!(output.name_servers().len(), 1);
        assert_eq!(output.additionals().len(), 1);
        let mut query = Message::new();
        query.add_query(Query::query(name("printer.local."), RecordType::A));
        assert!(
            filter
                .filter(&query.to_vec().unwrap(), Instant::now())
                .unwrap()
                .is_none()
        );
        query.take_queries();
        query.add_query(Query::query(name("box.local."), RecordType::A));
        assert!(
            filter
                .filter(&query.to_vec().unwrap(), Instant::now())
                .unwrap()
                .is_some()
        );
        assert!(
            filter
                .filter(
                    &query.to_vec().unwrap(),
                    Instant::now() + Duration::from_secs(121)
                )
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn host_permissions_follow_live_instances_and_never_query_known_answers() {
        let name = |value: &str| Name::from_ascii(value).unwrap();
        let mut filter = Filter::new(Selection::parse("mdns-v1/4/_ssh._tcp").unwrap());
        let srv = |instance: &str, target: &str, ttl: u32| {
            Record::from_rdata(
                name(instance),
                ttl,
                RData::SRV(SRV::new(0, 0, 22, name(target))),
            )
        };
        let mut query = Message::new();
        query.add_query(Query::query(name("_ssh._tcp.local."), RecordType::PTR));
        query.add_answer(srv("box._ssh._tcp.local.", "box.local.", 120));
        filter
            .filter(&query.to_vec().unwrap(), Instant::now())
            .unwrap();
        let lookup = |target: &str| {
            let mut query = Message::new();
            query.add_query(Query::query(name(target), RecordType::A));
            query.to_vec().unwrap()
        };
        assert!(
            filter
                .filter(&lookup("box.local."), Instant::now())
                .unwrap()
                .is_none()
        );
        let mut reply = Message::new();
        reply
            .set_message_type(MessageType::Response)
            .add_answer(srv("box._ssh._tcp.local.", "box.local.", 120))
            .add_answer(srv("other._ssh._tcp.local.", "box.local.", 120));
        filter
            .filter(&reply.to_vec().unwrap(), Instant::now())
            .unwrap();
        reply.take_answers();
        reply.add_answer(srv("box._ssh._tcp.local.", "box.local.", 0));
        filter
            .filter(&reply.to_vec().unwrap(), Instant::now())
            .unwrap();
        assert!(
            filter
                .filter(&lookup("box.local."), Instant::now())
                .unwrap()
                .is_some()
        );
        reply.take_answers();
        reply.add_answer(srv("other._ssh._tcp.local.", "replacement.local.", 120));
        filter
            .filter(&reply.to_vec().unwrap(), Instant::now())
            .unwrap();
        assert!(
            filter
                .filter(&lookup("box.local."), Instant::now())
                .unwrap()
                .is_none()
        );
        assert!(
            filter
                .filter(&lookup("replacement.local."), Instant::now())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn service_names_use_dns_labels_and_subtypes_keep_their_parent_service() {
        assert!(!local_name(r"host\.local."));
        assert_eq!(service_relation(r"fake\._ssh._tcp.local.", "_ssh._tcp"), 0);
        assert_eq!(
            service_relation("extra.box._ssh._tcp.local.", "_ssh._tcp"),
            0
        );
        assert_eq!(service_relation("box._ssh._tcp.local.", "_ssh._tcp"), 2);
        assert_eq!(
            service_relation("_color._sub._ssh._tcp.local.", "_ssh._tcp"),
            3
        );
        let mut filter = Filter::new(Selection::parse("mdns-v1/4/_ssh._tcp").unwrap());
        let mut message = Message::new();
        message.set_message_type(MessageType::Response);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("_color._sub._ssh._tcp.local.").unwrap(),
            120,
            RData::PTR(PTR(Name::from_ascii("box._ssh._tcp.local.").unwrap())),
        ));
        assert!(
            filter
                .filter(&message.to_vec().unwrap(), Instant::now())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn framing_and_qu_direction_are_checked() {
        let query = [0; 12];
        let frame = Frame {
            family: 4,
            kind: 1,
            request_id: 7,
            dns: query.to_vec(),
        };
        assert_eq!(
            Frame::decode(&frame.encode().unwrap()).unwrap().request_id,
            7
        );
        assert!(
            Frame {
                family: 4,
                kind: 0,
                request_id: 7,
                dns: query.to_vec()
            }
            .encode()
            .is_err()
        );
        assert!(
            Frame {
                family: 6,
                kind: 2,
                request_id: 7,
                dns: query.to_vec()
            }
            .encode()
            .is_err()
        );
        assert!(Frame::decode(&[0; 11]).is_err());
    }
}

use anyhow::{Context, Result, bail};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{RData, RecordType},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    time::{Duration, Instant},
};

pub const CAPSULE: u64 = 0x47534d;
pub const MAX_DNS: usize = 9000;
static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn dropped_packets() -> u64 {
    DROPPED.load(std::sync::atomic::Ordering::Relaxed)
}
fn record_drop(reason: &str) {
    let count = DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    tracing::debug!(reason, count, "mDNS packet dropped");
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<String>>,
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.interfaces.len() != 2
            || self.interfaces[0] == self.interfaces[1]
            || self.interfaces.iter().any(|name| {
                name.is_empty()
                    || name.len() > 15
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
        {
            bail!("mDNS requires distinct VPN and LAN interface names");
        }
        if !self.ipv4 && !self.ipv6 {
            bail!("mDNS requires ipv4 or ipv6");
        }
        if let Some(services) = &self.services {
            if services.is_empty() {
                bail!("mDNS services must be nonempty when specified");
            }
            let mut seen = BTreeSet::new();
            for service in services {
                if !valid_service(service) || !seen.insert(service) {
                    bail!("invalid or duplicate mDNS service type");
                }
            }
        }
        self.offer()?;
        Ok(())
    }
    pub fn offer(&self) -> Result<String> {
        let families = match (self.ipv4, self.ipv6) {
            (true, true) => "46",
            (true, false) => "4",
            (false, true) => "6",
            _ => bail!("mDNS requires an address family"),
        };
        let services = self
            .services
            .as_ref()
            .map(|services| {
                let mut services = services.clone();
                services.sort();
                services.join(",")
            })
            .unwrap_or_else(|| "*".into());
        let offer = format!("mdns-v1/{families}/{services}");
        Selection::parse(&offer)?;
        Ok(offer)
    }
}
fn valid_service(service: &str) -> bool {
    let Some((name, protocol)) = service.split_once('.') else {
        return false;
    };
    name.starts_with('_')
        && name.len() > 1
        && name.len() <= 63
        && name[1..]
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && matches!(protocol, "_tcp" | "_udp")
}
#[derive(Clone, Debug)]
pub struct Selection {
    pub ipv4: bool,
    pub ipv6: bool,
    services: Option<BTreeSet<String>>,
}
impl Selection {
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > 1024 || !value.is_ascii() {
            bail!("invalid mDNS capability length");
        }
        let mut parts = value.split('/');
        if parts.next() != Some("mdns-v1") {
            bail!("unsupported mDNS capability");
        }
        let families = parts.next().context("missing mDNS address families")?;
        if !matches!(families, "4" | "6" | "46") {
            bail!("invalid mDNS address families");
        }
        let raw = parts.next().context("missing mDNS service policy")?;
        if parts.next().is_some() {
            bail!("invalid mDNS capability");
        }
        let services = if raw == "*" {
            None
        } else {
            let mut services = BTreeSet::new();
            for service in raw.split(',') {
                if !valid_service(service) || !services.insert(service.to_owned()) {
                    bail!("invalid or duplicate mDNS service type");
                }
            }
            Some(services)
        };
        Ok(Self {
            ipv4: families.contains('4'),
            ipv6: families.contains('6'),
            services,
        })
    }
    pub fn validate_selection(&self, value: &str) -> Result<()> {
        let selected = Self::parse(value)?;
        if selected.ipv4 && !self.ipv4
            || selected.ipv6 && !self.ipv6
            || self.services.as_ref().is_some_and(|allowed| {
                selected
                    .services
                    .as_ref()
                    .is_none_or(|selected| !selected.is_subset(allowed))
            })
        {
            bail!("peer expanded the offered mDNS authority");
        }
        Ok(())
    }
    pub fn accepted(config: &Config, capabilities: &[String]) -> Result<Option<Self>> {
        let values: Vec<_> = capabilities
            .iter()
            .filter(|value| value.starts_with("mdns-v1/"))
            .collect();
        if values.is_empty() {
            return Ok(None);
        }
        if values.len() != 1 {
            bail!("duplicate mDNS selection");
        }
        let selected = Self::parse(values[0])?;
        let offered = Self::parse(&config.offer()?)?;
        if selected.ipv4 && !offered.ipv4
            || selected.ipv6 && !offered.ipv6
            || offered.services.as_ref().is_some_and(|allowed| {
                selected
                    .services
                    .as_ref()
                    .is_none_or(|selected| !selected.is_subset(allowed))
            })
        {
            bail!("peer expanded the offered mDNS authority");
        }
        Ok(Some(selected))
    }
    fn family(&self, family: u8) -> bool {
        match family {
            4 => self.ipv4,
            6 => self.ipv6,
            _ => false,
        }
    }
    fn service_name(&self, name: &str) -> bool {
        self.services.as_ref().is_none_or(|services| {
            services
                .iter()
                .any(|service| service_relation(name, service) != 0)
        })
    }
}
fn local_name(value: &str) -> bool {
    hickory_proto::rr::Name::from_ascii(value).is_ok_and(|name| {
        name.num_labels() > 1
            && name
                .iter()
                .last()
                .is_some_and(|label| label.eq_ignore_ascii_case(b"local"))
    })
}
fn service_relation(name: &str, service: &str) -> u8 {
    let Ok(name) = hickory_proto::rr::Name::from_ascii(name) else {
        return 0;
    };
    let Ok(zone) = hickory_proto::rr::Name::from_ascii(format!("{service}.local.")) else {
        return 0;
    };
    if !zone.zone_of(&name) {
        return 0;
    }
    let labels: Vec<_> = name.iter().collect();
    match labels.len() {
        3 => 1,
        4 => 2,
        5 if labels[1].eq_ignore_ascii_case(b"_sub")
            && labels[0].first() == Some(&b'_')
            && labels[0].len() > 1 =>
        {
            3
        }
        _ => 0,
    }
}
#[derive(Clone, Debug)]
pub struct Frame {
    pub family: u8,
    pub kind: u8,
    pub request_id: u64,
    pub dns: Vec<u8>,
}
impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !matches!(self.family, 4 | 6)
            || self.kind > 2
            || (self.kind == 0) != (self.request_id == 0)
            || !(12..=MAX_DNS).contains(&self.dns.len())
        {
            bail!("invalid mDNS frame");
        }
        let response = self.dns[2] & 0x80 != 0;
        if self.kind == 1 && response || self.kind == 2 && !response {
            bail!("mDNS query direction mismatch");
        }
        let mut bytes = vec![self.family, self.kind];
        bytes.extend_from_slice(&self.request_id.to_be_bytes());
        bytes.extend_from_slice(&self.dns);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !(22..=MAX_DNS + 10).contains(&bytes.len()) {
            record_drop("invalid_frame_size");
            bail!("invalid mDNS frame size");
        }
        let frame = Self {
            family: bytes[0],
            kind: bytes[1],
            request_id: u64::from_be_bytes(bytes[2..10].try_into().unwrap()),
            dns: bytes[10..].to_vec(),
        };
        frame.encode()?;
        Ok(frame)
    }
}
struct HostGrant {
    target: String,
    expires: Instant,
}
pub struct Filter {
    selection: Selection,
    instances: HashMap<String, HostGrant>,
}
impl Filter {
    pub fn new(selection: Selection) -> Self {
        Self {
            selection,
            instances: HashMap::new(),
        }
    }
    pub fn filter(&mut self, bytes: &[u8], now: Instant) -> Result<Option<Vec<u8>>> {
        if !(12..=MAX_DNS).contains(&bytes.len()) {
            record_drop("dns_size");
            bail!("mDNS DNS size exceeded");
        }
        let mut message = Message::from_vec(bytes)?;
        if message.op_code() != OpCode::Query
            || message.truncated()
            || message.extensions().is_some()
            || message.signature().len() > 0
        {
            bail!("unsupported mDNS DNS message");
        }
        self.instances.retain(|_, grant| grant.expires > now);
        let all: Vec<_> = message
            .answers()
            .iter()
            .chain(message.name_servers())
            .chain(message.additionals())
            .cloned()
            .collect();
        let instance = |name: &str| {
            self.selection.services.as_ref().is_none_or(|services| {
                services
                    .iter()
                    .any(|service| service_relation(name, service) == 2)
            })
        };
        let service = |name: &str| {
            self.selection.services.as_ref().is_none_or(|services| {
                services
                    .iter()
                    .any(|service| matches!(service_relation(name, service), 1 | 3))
            })
        };
        let mut goodbye_hosts = BTreeSet::new();
        if message.message_type() == MessageType::Response {
            for record in &all {
                let owner = record.name().to_ascii().to_ascii_lowercase();
                if instance(&owner)
                    && local_name(&owner)
                    && u16::from(record.dns_class()) & 0x7fff == 1
                    && let RData::SRV(srv) = record.data()
                {
                    let target = srv.target().to_ascii().to_ascii_lowercase();
                    if local_name(&target)
                        && (self.instances.len() < 1024 || self.instances.contains_key(&owner))
                    {
                        if record.ttl() == 0 {
                            if let Some(previous) = self.instances.remove(&owner) {
                                goodbye_hosts.insert(previous.target);
                            }
                        } else {
                            self.instances.insert(
                                owner,
                                HostGrant {
                                    target,
                                    expires: now
                                        + Duration::from_secs(record.ttl().min(120) as u64),
                                },
                            );
                        }
                    }
                }
            }
        }
        let hosts: BTreeSet<_> = self
            .instances
            .values()
            .map(|grant| grant.target.as_str())
            .collect();
        let enumeration = "_services._dns-sd._udp.local.";
        let permitted_name = |name: &str| {
            local_name(name) && (self.selection.service_name(name) || hosts.contains(name))
        };
        let questions = message
            .take_queries()
            .into_iter()
            .filter(|query| {
                let owner = query.name().to_ascii().to_ascii_lowercase();
                let kind = query.query_type();
                let allowed = if self.selection.services.is_none() {
                    local_name(&owner)
                } else {
                    (owner == enumeration || service(&owner))
                        && matches!(kind, RecordType::PTR | RecordType::ANY)
                        || instance(&owner)
                            && matches!(kind, RecordType::SRV | RecordType::TXT | RecordType::ANY)
                        || hosts.contains(owner.as_str())
                            && matches!(kind, RecordType::A | RecordType::AAAA | RecordType::ANY)
                };
                allowed && u16::from(query.query_class()) & 0x7fff == 1
            })
            .collect::<Vec<_>>();
        let keep = |record: &hickory_proto::rr::Record| {
            let owner = record.name().to_ascii().to_ascii_lowercase();
            if u16::from(record.dns_class()) & 0x7fff != 1 || !local_name(&owner) {
                return false;
            }
            match record.data() {
                RData::PTR(ptr) => {
                    let target = ptr.0.to_ascii().to_ascii_lowercase();
                    if owner == enumeration {
                        return self.selection.services.as_ref().is_none_or(|services| {
                            services
                                .iter()
                                .any(|service| service_relation(&target, service) == 1)
                        }) && local_name(&target);
                    }
                    service(&owner)
                        && local_name(&target)
                        && instance(&target)
                        && self.selection.services.as_ref().is_none_or(|services| {
                            services.iter().any(|service| {
                                matches!(service_relation(&owner, service), 1 | 3)
                                    && service_relation(&target, service) == 2
                            })
                        })
                }
                RData::SRV(srv) => instance(&owner) && local_name(&srv.target().to_ascii()),
                RData::TXT(_) => instance(&owner),
                RData::A(_) | RData::AAAA(_) => {
                    self.selection.services.is_none()
                        || hosts.contains(owner.as_str())
                        || goodbye_hosts.contains(&owner)
                }
                RData::Unknown {
                    code: RecordType::NSEC,
                    rdata,
                } => permitted_name(&owner) && valid_nsec(rdata.anything(), &owner),
                _ => false,
            }
        };
        let answers = message
            .take_answers()
            .into_iter()
            .filter(&keep)
            .collect::<Vec<_>>();
        let authority = message
            .take_name_servers()
            .into_iter()
            .filter(&keep)
            .collect::<Vec<_>>();
        let additional = message
            .take_additionals()
            .into_iter()
            .filter(&keep)
            .collect::<Vec<_>>();
        if questions.is_empty()
            && answers.is_empty()
            && authority.is_empty()
            && additional.is_empty()
        {
            return Ok(None);
        }
        message
            .add_queries(questions)
            .add_answers(answers)
            .add_name_servers(authority)
            .add_additionals(additional);
        let output = message.to_vec()?;
        if output.len() > MAX_DNS {
            bail!("filtered mDNS message exceeds size limit");
        }
        Ok(Some(output))
    }
}

#[cfg(target_os = "linux")]
#[path = "mdns_linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::start;
#[cfg(not(target_os = "linux"))]
pub async fn start(
    _config: &Config,
    _selection: Selection,
    _channel: crate::transport::DiscoveryChannel,
) -> Result<crate::transport::TaskGuard> {
    bail!("built-in mDNS reflection currently requires Linux");
}

fn valid_nsec(data: &[u8], owner: &str) -> bool {
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
    let mut index = 0;
    loop {
        let Some(length) = data.get(index).copied() else {
            return false;
        };
        if length > 63 {
            return false;
        }
        index += 1;
        if length == 0 {
            break;
        }
        if index + length as usize > data.len() {
            return false;
        }
        index += length as usize;
    }
    let mut decoder = BinDecoder::new(data);
    let Ok(name) = hickory_proto::rr::Name::read(&mut decoder) else {
        return false;
    };
    if !name.to_ascii().eq_ignore_ascii_case(owner) {
        return false;
    }
    let mut previous = None;
    while index < data.len() {
        let Some(window) = data.get(index).copied() else {
            return false;
        };
        let Some(length) = data.get(index + 1).copied() else {
            return false;
        };
        if length == 0
            || length > 32
            || previous.is_some_and(|previous| window <= previous)
            || index + 2 + length as usize > data.len()
        {
            return false;
        }
        previous = Some(window);
        index += 2 + length as usize;
    }
    previous.is_some()
}
