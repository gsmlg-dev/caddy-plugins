use super::*;
use bytes::Bytes;
use std::{
    ffi::CString,
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{Arc, Mutex, OnceLock},
};
use tokio::{io::unix::AsyncFd, sync::mpsc};

#[derive(Clone)]
struct Packet {
    family: u8,
    source: SocketAddr,
    dns: Vec<u8>,
    multicast: bool,
}
struct Socket {
    fd: AsyncFd<OwnedFd>,
    family: u8,
    index: u32,
    prefixes: Vec<ipnet::IpNet>,
}
fn option<T: ?Sized>(fd: i32, level: i32, key: i32, value: &T) -> Result<()> {
    // SAFETY: the live socket and correctly sized immutable option value are valid for setsockopt.
    if unsafe {
        libc::setsockopt(
            fd,
            level,
            key,
            value as *const T as *const libc::c_void,
            mem::size_of_val(value) as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error()).context("configure mDNS socket");
    }
    Ok(())
}
fn prefixes(name: &str) -> Result<Vec<ipnet::IpNet>> {
    // getifaddrs includes IPv6 addresses still undergoing duplicate address
    // detection. Those addresses cannot bind a specific QU listener yet.
    let ipv6_addresses = match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.into()),
    };
    let ready_v6: BTreeSet<_> = ipv6_addresses
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 6 || fields[5] != name {
                return None;
            }
            let flags = u32::from_str_radix(fields[4], 16).ok()?;
            if flags & 0x48 != 0 {
                return None;
            }
            Some(Ipv6Addr::from(u128::from_str_radix(fields[0], 16).ok()?))
        })
        .collect();
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes the list, which is freed after iteration.
    if unsafe { libc::getifaddrs(&mut list) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut result = Vec::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: every pointer comes from the live getifaddrs list.
        let item = unsafe { &*current };
        if !item.ifa_name.is_null()
            && unsafe { std::ffi::CStr::from_ptr(item.ifa_name) }.to_bytes() == name.as_bytes()
            && !item.ifa_addr.is_null()
            && !item.ifa_netmask.is_null()
        {
            let family = unsafe { (*item.ifa_addr).sa_family } as i32;
            let pair = unsafe {
                match family {
                    libc::AF_INET => {
                        let address = &*(item.ifa_addr as *const libc::sockaddr_in);
                        let mask = &*(item.ifa_netmask as *const libc::sockaddr_in);
                        Some((
                            IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())),
                            u32::from_be(mask.sin_addr.s_addr).count_ones() as u8,
                        ))
                    }
                    libc::AF_INET6 => {
                        let address = &*(item.ifa_addr as *const libc::sockaddr_in6);
                        let mask = &*(item.ifa_netmask as *const libc::sockaddr_in6);
                        Some((
                            IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)),
                            mask.sin6_addr
                                .s6_addr
                                .iter()
                                .map(|byte| byte.count_ones() as u8)
                                .sum(),
                        ))
                    }
                    _ => None,
                }
            };
            if let Some((ip, bits)) = pair
                && let Ok(prefix) = ipnet::IpNet::new(ip, bits)
            {
                if prefix.addr().is_ipv4()
                    || matches!(prefix.addr(),IpAddr::V6(ip) if ready_v6.contains(&ip))
                {
                    result.push(prefix);
                }
            }
        }
        current = item.ifa_next;
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(result)
}
fn suppression() -> &'static Mutex<HashMap<(u32, u8, u64), Instant>> {
    static CACHE: OnceLock<Mutex<HashMap<(u32, u8, u64), Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn digest(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut state = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut state);
    state.finish()
}
impl Socket {
    fn open(name: &str, family: u8, unicast: Option<IpAddr>) -> Result<Arc<Self>> {
        let name = CString::new(name)?;
        // SAFETY: name is a valid NUL-terminated interface name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            bail!("mDNS LAN interface does not exist");
        }
        let prefixes = prefixes(name.to_str()?)?;
        if !prefixes
            .iter()
            .any(|prefix| prefix.addr().is_ipv4() == (family == 4))
        {
            bail!("mDNS LAN interface has no address for selected family {family}");
        }
        // SAFETY: the result is exclusively owned by OwnedFd on success.
        let raw = unsafe {
            libc::socket(
                if family == 4 {
                    libc::AF_INET
                } else {
                    libc::AF_INET6
                },
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error()).context("open mDNS socket");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        option(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, &1i32)?;
        option(
            raw,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            &*name.as_bytes_with_nul(),
        )?;
        if family == 4 {
            option(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, &1i32)?;
            option(raw, libc::IPPROTO_IP, libc::IP_RECVTTL, &1i32)?;
            option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_ALL, &0i32)?;
            option(raw, libc::IPPROTO_IP, libc::IP_TTL, &255i32)?;
            option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &255i32)?;
            let mut request: libc::ip_mreqn = unsafe { mem::zeroed() };
            request.imr_multiaddr.s_addr = u32::from_ne_bytes([224, 0, 0, 251]);
            request.imr_ifindex = index as i32;
            if unicast.is_none() {
                option(raw, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &request)?;
            }
            option(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &request)?;
            let address = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: 5353u16.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: unicast
                        .and_then(|ip| {
                            if let IpAddr::V4(ip) = ip {
                                Some(u32::from_ne_bytes(ip.octets()))
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0),
                },
                sin_zero: [0; 8],
            };
            if unsafe {
                libc::bind(
                    raw,
                    (&address as *const libc::sockaddr_in).cast(),
                    mem::size_of_val(&address) as _,
                )
            } < 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("bind mDNS UDP 5353 (check competing services)");
            }
        } else {
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &1i32)?;
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &1i32)?;
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1i32)?;
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &255i32)?;
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, &255i32)?;
            option(raw, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &index)?;
            let mut group: libc::ipv6_mreq = unsafe { mem::zeroed() };
            group.ipv6mr_multiaddr.s6_addr = "ff02::fb".parse::<Ipv6Addr>()?.octets();
            group.ipv6mr_interface = index;
            if unicast.is_none() {
                option(raw, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &group)?;
            }
            let address = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: 5353u16.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: unicast
                        .and_then(|ip| {
                            if let IpAddr::V6(ip) = ip {
                                Some(ip.octets())
                            } else {
                                None
                            }
                        })
                        .unwrap_or([0; 16]),
                },
                sin6_scope_id: if unicast.is_some() { index } else { 0 },
            };
            if unsafe {
                libc::bind(
                    raw,
                    (&address as *const libc::sockaddr_in6).cast(),
                    mem::size_of_val(&address) as _,
                )
            } < 0
            {
                return Err(std::io::Error::last_os_error()).context("bind IPv6 mDNS UDP 5353");
            }
        }
        Ok(Arc::new(Self {
            fd: unsafe { AsyncFd::register(fd) }?,
            family,
            index,
            prefixes,
        }))
    }
    fn receive_now(&self) -> std::io::Result<Option<Packet>> {
        let mut bytes = [0u8; MAX_DNS + 1];
        let mut control = [0usize; 32];
        let mut source: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut header: libc::msghdr = unsafe { mem::zeroed() };
        header.msg_name = (&mut source as *mut libc::sockaddr_storage).cast();
        header.msg_namelen = mem::size_of_val(&source) as _;
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = mem::size_of_val(&control);
        let n = unsafe { libc::recvmsg(self.fd.get_ref().as_raw_fd(), &mut header, 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || !(12..=MAX_DNS).contains(&(n as usize))
        {
            record_drop("truncated_or_oversize_lan_dns");
            return Ok(None);
        }
        let mut index = 0;
        let mut ttl = 0;
        let mut destination = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&header);
            while !cmsg.is_null() {
                let item = &*cmsg;
                if item.cmsg_level == libc::IPPROTO_IP
                    && item.cmsg_type == libc::IP_PKTINFO
                    && item.cmsg_len
                        >= libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as _) as usize
                {
                    let info =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>());
                    index = info.ipi_ifindex as u32;
                    destination = Some(IpAddr::V4(Ipv4Addr::from(
                        info.ipi_addr.s_addr.to_ne_bytes(),
                    )));
                }
                if item.cmsg_level == libc::IPPROTO_IPV6
                    && item.cmsg_type == libc::IPV6_PKTINFO
                    && item.cmsg_len
                        >= libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as _) as usize
                {
                    let info =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>());
                    index = info.ipi6_ifindex;
                    destination = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                }
                if ((item.cmsg_level == libc::IPPROTO_IP && item.cmsg_type == libc::IP_TTL)
                    || (item.cmsg_level == libc::IPPROTO_IPV6
                        && item.cmsg_type == libc::IPV6_HOPLIMIT))
                    && item.cmsg_len >= libc::CMSG_LEN(mem::size_of::<i32>() as _) as usize
                {
                    ttl = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<i32>());
                }
                cmsg = libc::CMSG_NXTHDR(&header, cmsg);
            }
        }
        if index != self.index || ttl != 255 {
            return Ok(None);
        }
        let source = unsafe {
            match source.ss_family as i32 {
                libc::AF_INET => {
                    let source =
                        &*(&source as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                    SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(source.sin_addr.s_addr.to_ne_bytes())),
                        u16::from_be(source.sin_port),
                    )
                }
                libc::AF_INET6 => {
                    let source =
                        &*(&source as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                    SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(source.sin6_addr.s6_addr),
                        u16::from_be(source.sin6_port),
                        0,
                        self.index,
                    ))
                }
                _ => return Ok(None),
            }
        };
        if source.port() != 5353
            || source.ip().is_unspecified()
            || source.ip().is_multicast()
            || !self
                .prefixes
                .iter()
                .any(|prefix| prefix.contains(&source.ip()))
        {
            return Ok(None);
        }
        let group: IpAddr = if self.family == 4 {
            "224.0.0.251".parse().unwrap()
        } else {
            "ff02::fb".parse().unwrap()
        };
        if !destination.is_some_and(|destination| {
            destination == group
                || self
                    .prefixes
                    .iter()
                    .any(|prefix| prefix.addr() == destination)
        }) {
            return Ok(None);
        }
        let dns = bytes[..n as usize].to_vec();
        let now = Instant::now();
        let mut cache = suppression().lock().unwrap();
        cache.retain(|_, expiry| *expiry > now);
        if cache.contains_key(&(self.index, self.family, digest(&dns))) {
            return Ok(None);
        }
        Ok(Some(Packet {
            family: self.family,
            source,
            dns,
            multicast: destination == Some(group),
        }))
    }
    async fn receive(&self) -> Result<Packet> {
        loop {
            let mut ready = self.fd.readable().await?;
            match ready.try_io(|_| self.receive_now()) {
                Ok(Ok(Some(packet))) => return Ok(packet),
                Ok(Ok(None)) | Err(_) => continue,
                Ok(Err(error)) => return Err(error.into()),
            }
        }
    }
    async fn emit(&self, dns: &[u8], destination: Option<SocketAddr>) -> Result<()> {
        let destination = destination.unwrap_or_else(|| {
            if self.family == 4 {
                SocketAddr::new("224.0.0.251".parse().unwrap(), 5353)
            } else {
                SocketAddr::V6(SocketAddrV6::new(
                    "ff02::fb".parse().unwrap(),
                    5353,
                    0,
                    self.index,
                ))
            }
        });
        let now = Instant::now();
        {
            let mut cache = suppression().lock().unwrap();
            cache.retain(|_, expires| *expires > now);
            if cache.len() >= 4096 {
                bail!("mDNS suppression cache saturated");
            }
            cache.insert(
                (self.index, self.family, digest(dns)),
                now + Duration::from_secs(2),
            );
        }
        let send = || {
            let n = unsafe {
                match destination {
                    SocketAddr::V4(value) => {
                        let address = libc::sockaddr_in {
                            sin_family: libc::AF_INET as _,
                            sin_port: value.port().to_be(),
                            sin_addr: libc::in_addr {
                                s_addr: u32::from_ne_bytes(value.ip().octets()),
                            },
                            sin_zero: [0; 8],
                        };
                        libc::sendto(
                            self.fd.get_ref().as_raw_fd(),
                            dns.as_ptr().cast(),
                            dns.len(),
                            0,
                            (&address as *const libc::sockaddr_in).cast(),
                            mem::size_of_val(&address) as _,
                        )
                    }
                    SocketAddr::V6(value) => {
                        let address = libc::sockaddr_in6 {
                            sin6_family: libc::AF_INET6 as _,
                            sin6_port: value.port().to_be(),
                            sin6_flowinfo: 0,
                            sin6_addr: libc::in6_addr {
                                s6_addr: value.ip().octets(),
                            },
                            sin6_scope_id: self.index,
                        };
                        libc::sendto(
                            self.fd.get_ref().as_raw_fd(),
                            dns.as_ptr().cast(),
                            dns.len(),
                            0,
                            (&address as *const libc::sockaddr_in6).cast(),
                            mem::size_of_val(&address) as _,
                        )
                    }
                }
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else if n as usize != dns.len() {
                Err(std::io::ErrorKind::WriteZero.into())
            } else {
                Ok(())
            }
        };
        loop {
            let mut ready = self.fd.writable().await?;
            match ready.try_io(|_| send()) {
                Ok(result) => return Ok(result?),
                Err(_) => continue,
            }
        }
    }
}
struct Query {
    family: u8,
    source: Option<SocketAddr>,
    questions: Vec<hickory_proto::op::Query>,
    expires: Instant,
}
fn related(message: &Message, questions: &[hickory_proto::op::Query]) -> bool {
    message
        .answers()
        .iter()
        .chain(message.name_servers())
        .any(|record| {
            questions.iter().any(|query| {
                query.name() == record.name()
                    && (query.query_type() == record.record_type()
                        || query.query_type() == RecordType::ANY)
            })
        })
}
struct Rate {
    since: Instant,
    count: u32,
}
impl Rate {
    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.count = 0;
        }
        self.count += 1;
        self.count <= 64
    }
}

// QU destinations are private to the originating session. The peer sees
// only the random ID and the filtered DNS message, never a forwarding address.
struct Reflection {
    filter: Filter,
    local_queries: HashMap<u64, Query>,
    remote_queries: HashMap<u64, Query>,
    rate: Rate,
    seen: HashMap<(bool, u8, u8, u64, Option<SocketAddr>, u64), Instant>,
}

fn requests_unicast(message: &Message) -> bool {
    message.message_type() == MessageType::Query
        && message
            .queries()
            .iter()
            .any(|query| u16::from(query.query_class()) & 0x8000 != 0)
}

impl Reflection {
    fn new(selection: Selection) -> Self {
        Self {
            filter: Filter::new(selection),
            local_queries: HashMap::new(),
            remote_queries: HashMap::new(),
            rate: Rate {
                since: Instant::now(),
                count: 0,
            },
            seen: HashMap::new(),
        }
    }

    fn admit(&mut self, now: Instant) -> bool {
        if !self.rate.allow(now) {
            record_drop("rate_limit");
            return false;
        }
        self.local_queries.retain(|_, query| query.expires > now);
        self.remote_queries.retain(|_, query| query.expires > now);
        self.seen.retain(|_, expires| *expires > now);
        self.seen.len() < 512
    }

    fn from_lan(&mut self, packet: Packet, now: Instant, send: &mpsc::Sender<Bytes>) -> Result<()> {
        // An unrelated unicast reply must not grant access to host records.
        let matches = |query: &Query, message: &Message| {
            query.family == packet.family
                && query.expires > now
                && related(message, &query.questions)
        };
        if !packet.multicast {
            let message = Message::from_vec(&packet.dns)?;
            if message.message_type() != MessageType::Response
                || !self
                    .remote_queries
                    .values()
                    .any(|query| matches(query, &message))
            {
                return Ok(());
            }
        }
        let Some(dns) = self.filter.filter(&packet.dns, now)? else {
            return Ok(());
        };
        let message = Message::from_vec(&dns)?;
        let key = (true, packet.family, 0, 0, Some(packet.source), digest(&dns));
        if self.seen.contains_key(&key) {
            return Ok(());
        }
        self.seen.insert(key, now + Duration::from_secs(2));
        let emit = |kind, request_id| -> Result<()> {
            let frame = Frame {
                family: packet.family,
                kind,
                request_id,
                dns: dns.clone(),
            };
            if send.try_send(Bytes::from(frame.encode()?)).is_err() {
                record_drop("outgoing_queue_full");
            }
            Ok(())
        };
        if message.message_type() == MessageType::Response {
            // Bound fan-out, even when many LAN hosts requested the same RR.
            for (&id, _) in self
                .remote_queries
                .iter()
                .filter(|(_, query)| matches(query, &message))
                .take(4)
            {
                emit(2, id)?;
            }
            if !packet.multicast {
                return Ok(());
            }
        }
        if !requests_unicast(&message) {
            return emit(0, 0);
        }
        if self.local_queries.len() >= 256 {
            return Ok(());
        }
        let mut id = rand::random::<u64>();
        while id == 0 || self.local_queries.contains_key(&id) {
            id = rand::random()
        }
        self.local_queries.insert(
            id,
            Query {
                family: packet.family,
                source: Some(packet.source),
                questions: message.queries().to_vec(),
                expires: now + Duration::from_secs(5),
            },
        );
        emit(1, id)
    }

    fn from_peer(&mut self, frame: Frame, now: Instant) -> Option<(Vec<u8>, Option<SocketAddr>)> {
        if !self.filter.selection.family(frame.family) {
            return None;
        }
        let key = (
            false,
            frame.family,
            frame.kind,
            frame.request_id,
            None,
            digest(&frame.dns),
        );
        if self.seen.contains_key(&key) {
            return None;
        }
        let matches = |query: &Query, message: &Message| {
            query.family == frame.family
                && query.expires > now
                && related(message, &query.questions)
        };
        let original = Message::from_vec(&frame.dns).ok()?;
        if (frame.kind == 1) != requests_unicast(&original) {
            return None;
        }
        if frame.kind == 1
            && (self.remote_queries.len() >= 256
                || self.remote_queries.contains_key(&frame.request_id))
        {
            return None;
        }
        if frame.kind == 2 && !matches(self.local_queries.get(&frame.request_id)?, &original) {
            return None;
        }
        let dns = self.filter.filter(&frame.dns, now).ok()??;
        let message = Message::from_vec(&dns).ok()?;
        let destination = match frame.kind {
            1 => {
                if !requests_unicast(&message) {
                    return None;
                }
                self.remote_queries.insert(
                    frame.request_id,
                    Query {
                        family: frame.family,
                        source: None,
                        questions: message.queries().to_vec(),
                        expires: now + Duration::from_secs(5),
                    },
                );
                None
            }
            2 => {
                let query = self.local_queries.get(&frame.request_id)?;
                if !matches(query, &message) {
                    return None;
                }
                Some(query.source?)
            }
            _ => None,
        };
        self.seen.insert(key, now + Duration::from_secs(2));
        Some((dns, destination))
    }
}

pub async fn start(
    config: &Config,
    selection: Selection,
    mut channel: crate::transport::DiscoveryChannel,
) -> Result<crate::transport::TaskGuard> {
    config.validate()?;
    let mut sockets = HashMap::new();
    for family in [4, 6] {
        if selection.family(family) {
            sockets.insert(family, Socket::open(&config.interfaces[1], family, None)?);
        }
    }
    // Specific local-address listeners receive QU answers even while an Avahi
    // style wildcard UDP 5353 socket shares the LAN multicast membership.
    let mut receivers: Vec<_> = sockets.values().cloned().collect();
    for prefix in prefixes(&config.interfaces[1])? {
        let family = if prefix.addr().is_ipv4() { 4 } else { 6 };
        if selection.family(family) {
            receivers.push(Socket::open(
                &config.interfaces[1],
                family,
                Some(prefix.addr()),
            )?);
        }
    }
    let (local, mut packets) = mpsc::channel(128);
    let mut tasks = Vec::new();
    for socket in &receivers {
        let socket = socket.clone();
        let local = local.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match socket.receive().await {
                    Ok(packet) => {
                        if local.try_send(packet).is_err() {
                            record_drop("lan_queue_full");
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error,"mDNS LAN receive failed");
                        break;
                    }
                }
            }
        }));
    }
    drop(local);
    tasks.push(tokio::spawn(async move {
        let mut reflection = Reflection::new(selection);
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(packet) = packet else { break };
                    let now = Instant::now();
                    if reflection.admit(now)
                        && let Err(error) = reflection.from_lan(packet, now, &channel.send)
                    {
                        tracing::debug!(%error, "discarded mDNS LAN packet");
                    }
                }
                frame = channel.receive.recv() => {
                    let Some(frame) = frame else { break };
                    let now = Instant::now();
                    if !reflection.admit(now) { continue; }
                    let Ok(frame) = Frame::decode(&frame) else { continue };
                    let Some(socket) = sockets.get(&frame.family) else { continue };
                    let Some((dns, target)) = reflection.from_peer(frame, now) else { continue };
                    if let Err(error) = socket.emit(&dns, target).await {
                        tracing::debug!(%error, "mDNS LAN send failed");
                    }
                }
            }
        }
    }));
    Ok(crate::transport::TaskGuard(tasks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query as Question,
        rr::{DNSClass, Name},
    };

    #[test]
    fn qu_state_requires_a_matching_query_flag_and_live_id() {
        let now = Instant::now();
        let mut state = Reflection::new(Selection::parse("mdns-v1/4/*").unwrap());
        let mut question = Question::query(Name::from_ascii("box.local.").unwrap(), RecordType::A);
        let frame = |kind, question| {
            let mut msg = Message::new();
            msg.add_query(question);
            Frame {
                family: 4,
                kind,
                request_id: if kind == 1 { 17 } else { 0 },
                dns: msg.to_vec().unwrap(),
            }
        };
        assert!(state.from_peer(frame(1, question.clone()), now).is_none());
        question.set_query_class(DNSClass::from(0x8001));
        assert!(state.from_peer(frame(0, question.clone()), now).is_none());
        assert!(state.remote_queries.is_empty());
        assert!(state.from_peer(frame(1, question.clone()), now).is_some());
        assert!(state.from_peer(frame(1, question), now).is_none());
        assert_eq!(state.remote_queries.len(), 1);
        state.admit(now + Duration::from_secs(6));
        assert!(state.remote_queries.is_empty());
    }
}
