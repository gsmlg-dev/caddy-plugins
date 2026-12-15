use super::*;
use crate::config::{Config, Tun};
use bytes::Bytes;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    sync::Arc,
};
use tokio::io::unix::AsyncFd;

#[derive(Default)]
pub struct RouteGuard {
    undo: Vec<Vec<String>>,
}
impl Drop for RouteGuard {
    fn drop(&mut self) {
        for command in self.undo.iter().rev() {
            if let Some((program, args)) = command.split_first() {
                let _ = std::process::Command::new(program).args(args).output();
            }
        }
    }
}
async fn command(args: &[String]) -> Result<Vec<u8>> {
    let (program, args) = args.split_first().context("empty command")?;
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(program)
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("network command timed out")??;
    if !output.status.success() {
        bail!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}

async fn resolve_hosts(config: &mut Config) -> Result<BTreeSet<IpAddr>> {
    let mut addresses = BTreeSet::new();
    for outbound in config.outbounds.values_mut() {
        let first = tokio::net::lookup_host(&outbound.address)
            .await?
            .next()
            .context("VPN endpoint resolved to no addresses")?;
        outbound.address = first.to_string();
        addresses.insert(first.ip());
    }
    // DIRECT binds its DNS sockets to the physical interface. A host route
    // here would also bypass the TUN for unrelated traffic to the resolver.
    let upstream = tokio::net::lookup_host(&config.dns_upstream)
        .await?
        .next()
        .context("DNS upstream resolved to no addresses")?;
    config.dns_upstream = upstream.to_string();
    Ok(addresses)
}

/// Resolve before installing routes; pin outer VPN connections to numeric hosts.
/// Host bypasses belong to this guard and never replace existing routes.
pub async fn prepare(config: &mut Config) -> Result<RouteGuard> {
    // Proxy sockets resolve only the selected node. A TUN, including one
    // configured by the operator, still needs numeric outer endpoints.
    if config.tun.is_none() {
        return Ok(RouteGuard::default());
    }
    let addresses = resolve_hosts(config).await?;
    let configure = config.tun.as_ref().is_some_and(|t| t.configure);
    if !configure {
        return Ok(RouteGuard::default());
    }
    #[derive(Deserialize)]
    struct Route {
        dev: String,
        #[serde(default)]
        gateway: String,
    }
    let mut guard = RouteGuard::default();
    for ip in addresses {
        if ip.is_loopback() {
            continue;
        }
        let family = if ip.is_ipv4() { "-4" } else { "-6" };
        let address = ip.to_string();
        let mut get = args(&["ip", "-j", family, "route", "get", &address]);
        if !config.egress_interface.is_empty() {
            get.extend(args(&["oif", &config.egress_interface]));
        }
        let routes: Vec<Route> = serde_json::from_slice(&command(&get).await?)?;
        let route = routes
            .first()
            .filter(|r| !r.dev.is_empty())
            .context("cannot determine original physical egress route")?;
        if config.egress_interface.is_empty() {
            config.egress_interface = route.dev.clone();
        }
        if config.egress_interface != route.dev {
            bail!("multiple physical interfaces require an explicit egress_interface");
        }
        let prefix = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
        let existing: Vec<serde_json::Value> = serde_json::from_slice(
            &command(&args(&[
                "ip", "-j", family, "route", "show", "exact", &prefix,
            ]))
            .await?,
        )?;
        if !existing.is_empty() {
            continue;
        }
        let mut add = args(&["ip", family, "route", "add", &prefix]);
        if !route.gateway.is_empty() {
            add.extend(args(&["via", &route.gateway]));
        }
        add.extend(args(&["dev", &route.dev]));
        command(&add).await?;
        add[3] = "del".into();
        guard.undo.push(add);
    }
    Ok(guard)
}

pub struct Device {
    cleanup: RouteGuard,
    file: AsyncFd<File>,
    pub name: String,
}
impl Device {
    pub async fn open(config: &Tun) -> Result<Arc<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("open /dev/net/tun (requires Linux TUN and CAP_NET_ADMIN)")?;
        {
            // SAFETY: zeroed ifreq is valid, name is validated before opening a device.
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            for (dst, byte) in request.ifr_name.iter_mut().zip(config.name.bytes()) {
                *dst = byte as libc::c_char;
            }
            request.ifr_ifru.ifru_flags =
                (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
            // SAFETY: request has the exact ifreq layout required by TUNSETIFF.
            if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("create exclusively owned TUN");
            }
        }
        // SAFETY: this nonblocking descriptor is owned here until deregistration;
        // all operations only read/write it and cannot close or replace it.
        let mut device = Self {
            file: unsafe { AsyncFd::register(file) }?,
            name: config.name.clone(),
            cleanup: RouteGuard::default(),
        };
        if config.configure {
            command(&args(&[
                "ip",
                "link",
                "set",
                "dev",
                &device.name,
                "mtu",
                &config.mtu.to_string(),
                "up",
            ]))
            .await?;
            for address in &config.addresses {
                command(&args(&[
                    "ip",
                    "address",
                    "add",
                    address,
                    "dev",
                    &device.name,
                ]))
                .await?;
            }
            for route in &config.routes {
                for route in split_default(route) {
                    let family = if route.contains(':') { "-6" } else { "-4" };
                    command(&args(&[
                        "ip",
                        family,
                        "route",
                        "add",
                        &route,
                        "dev",
                        &device.name,
                    ]))
                    .await?;
                }
            }
            if !config.dns.is_empty() {
                let mut dns = args(&["resolvectl", "dns", &device.name]);
                dns.extend(config.dns.clone());
                command(&dns).await?;
                device
                    .cleanup
                    .undo
                    .push(args(&["resolvectl", "revert", &device.name]));
                command(&args(&["resolvectl", "domain", &device.name, "~."])).await?;
            }
        }
        Ok(Arc::new(device))
    }
}
#[async_trait::async_trait]
impl crate::tun::PacketDevice for Device {
    async fn read_packet(&self) -> Result<Bytes> {
        let mut packet = vec![0; 65535];
        loop {
            let mut ready = self.file.readable().await?;
            match ready.try_io(|file| file.get_ref().read(&mut packet)) {
                Ok(result) => {
                    let n = result?;
                    if n == 0 {
                        bail!("TUN closed");
                    }
                    packet.truncate(n);
                    return Ok(Bytes::from(packet));
                }
                Err(_) => continue,
            }
        }
    }
    async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        gsmlg_vpn_protocol::ip_addresses(packet)?;
        loop {
            let mut ready = self.file.writable().await?;
            match ready.try_io(|file| file.get_ref().write(packet)) {
                Ok(result) => {
                    if result? != packet.len() {
                        bail!("short TUN packet write");
                    }
                    return Ok(());
                }
                Err(_) => continue,
            }
        }
    }
}
fn split_default(route: &str) -> Vec<String> {
    match route {
        "0.0.0.0/0" => vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()],
        "::/0" => vec!["::/1".into(), "8000::/1".into()],
        _ => vec![route.into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn only_vpn_endpoints_get_physical_host_routes() {
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "outbounds": {"edge": {"address":"192.0.2.4:443", "server_name":"vpn.test", "token":"test"}},
            "default_outbound":"edge",
            "tun":{"name":"vpn0", "configure":true}
        }))
        .unwrap();
        let expected = BTreeSet::from(["192.0.2.4".parse().unwrap()]);
        assert_eq!(resolve_hosts(&mut config).await.unwrap(), expected);
        config.dns_upstream = "[2001:db8::1]:53".into();
        config.dns_outbound = "direct".into();
        assert_eq!(resolve_hosts(&mut config).await.unwrap(), expected);
    }

    #[tokio::test]
    async fn proxy_preparation_does_not_resolve_unused_endpoints_or_dns() {
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "outbounds": {"unused": {"address":"[invalid]:443", "server_name":"vpn.test", "token":"test"}},
            "default_outbound":"direct",
            "dns_upstream":"[invalid]:53"
        }))
        .unwrap();
        config.validate().unwrap();
        let before = serde_json::to_value(&config).unwrap();
        let guard = prepare(&mut config)
            .await
            .expect("proxy startup must not resolve unused hosts");
        assert!(guard.undo.is_empty());
        assert_eq!(serde_json::to_value(&config).unwrap(), before);
    }

    #[tokio::test]
    async fn operator_managed_tun_still_pins_endpoints_and_dns() {
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "outbounds": {"edge": {"address":"localhost:443", "server_name":"vpn.test", "token":"test"}},
            "default_outbound":"edge", "dns_upstream":"localhost:53",
            "tun":{"name":"vpn0", "configure":false}
        })).unwrap();
        let guard = prepare(&mut config).await.unwrap();
        assert!(guard.undo.is_empty());
        let endpoint: SocketAddr = config.outbounds["edge"].address.parse().unwrap();
        let resolver: SocketAddr = config.dns_upstream.parse().unwrap();
        assert!(endpoint.ip().is_loopback());
        assert_eq!(endpoint.port(), 443);
        assert!(resolver.ip().is_loopback());
        assert_eq!(resolver.port(), 53);
    }

    #[test]
    fn defaults_preserve_original_default() {
        assert_eq!(split_default("0.0.0.0/0"), ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(split_default("10.0.0.0/8"), ["10.0.0.0/8"]);
    }
}
