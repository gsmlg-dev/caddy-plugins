use anyhow::{Context, Result, bail};
use gsmlg_vpn_rules::{Policy, Rule, normalize_outbound};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    pub address: String,
    pub server_name: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub token_env: String,
    #[serde(default)]
    pub ca_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_ping_from: Option<IpAddr>,
    #[serde(default = "protocols")]
    pub protocols: Vec<String>,
    #[serde(default = "dial_timeout")]
    pub dial_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_connect: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_disconnect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<crate::mdns::Config>,
}
fn protocols() -> Vec<String> {
    vec!["quic".into(), "h3".into(), "h2".into()]
}
fn dial_timeout() -> u64 {
    3000
}
impl Outbound {
    pub fn credential(&self) -> Result<String> {
        if !self.token_env.is_empty() {
            std::env::var(&self.token_env).with_context(|| {
                format!(
                    "credential environment variable {} is not set",
                    self.token_env
                )
            })
        } else {
            Ok(self.token.clone())
        }
    }
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.dial_timeout_ms)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    #[serde(rename = "type")]
    pub kind: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub selected: String,
    #[serde(default = "interval")]
    pub interval_seconds: u64,
    #[serde(default)]
    pub url: String,
}
fn interval() -> u64 {
    30
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub name: String,
    #[serde(default = "mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub configure: bool,
}
fn mtu() -> u32 {
    1280
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub outbounds: BTreeMap<String, Outbound>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub rule_sets: BTreeMap<String, Vec<Rule>>,
    pub default_outbound: String,
    #[serde(default)]
    pub tun: Option<Tun>,
    #[serde(default)]
    pub direct_device: Option<Tun>,
    #[serde(default)]
    pub egress_interface: String,
    #[serde(default)]
    pub socks_listen: String,
    #[serde(default)]
    pub http_listen: String,
    #[serde(default)]
    pub dns_listen: String,
    #[serde(default = "dns_upstream")]
    pub dns_upstream: String,
    #[serde(default)]
    pub dns_outbound: String,
}
fn dns_upstream() -> String {
    "1.1.1.1:53".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read(path).context("read client config")?;
        if content.len() > 1024 * 1024 {
            bail!("client configuration exceeds 1 MiB");
        }
        let cfg: Self = serde_json::from_slice(&content).context("parse client config")?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn policy(&self) -> Result<Policy> {
        Ok(Policy::compile(
            &self.rules,
            &self.rule_sets,
            &self.default_outbound,
        )?)
    }
    pub fn validate(&self) -> Result<()> {
        self.policy()?;
        for (name, o) in &self.outbounds {
            if name.is_empty()
                || ["direct", "reject"].contains(&normalize_outbound(name).as_str())
                || self.groups.contains_key(name)
            {
                bail!("invalid or duplicate outbound name {name}");
            }
            if o.address.is_empty() || o.server_name.is_empty() {
                bail!("outbound {name} requires address and server_name");
            }
            split_host_port(&o.address).context("outbound address")?;
            rustls::pki_types::ServerName::try_from(o.server_name.clone())
                .map_err(|_| anyhow::anyhow!("invalid server_name in outbound {name}"))?;
            if (!o.token.is_empty()) == (!o.token_env.is_empty()) {
                bail!("outbound {name}: exactly one of token/token_env is required");
            }
            if o.dial_timeout_ms == 0 || o.dial_timeout_ms > 120_000 {
                bail!("invalid dial_timeout_ms in outbound {name}");
            }
            if let Some(ip) = o.allow_ping_from
                && (ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || match ip {
                        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
                        IpAddr::V6(v6) => {
                            v6.is_unicast_link_local() || v6.to_ipv4_mapped().is_some()
                        }
                    })
            {
                bail!("outbound {name}: allow_ping_from requires a unicast peer address");
            }
            if let Some(mdns) = &o.mdns {
                mdns.validate()?;
                let tun = self.tun.as_ref().context("mDNS requires a TUN inbound")?;
                if mdns.interfaces[0] != tun.name {
                    bail!("mDNS first interface must match the VPN TUN name");
                }
            }
            if self.tun.is_none() && (!o.on_connect.is_empty() || !o.on_disconnect.is_empty()) {
                bail!("outbound {name}: session hooks require a local TUN inbound");
            }
            for path in [&o.on_connect, &o.on_disconnect] {
                if !path.is_empty() && (!Path::new(path).is_absolute() || path.contains('\0')) {
                    bail!("outbound {name}: session hooks require absolute executable paths");
                }
            }
            if o.protocols.is_empty()
                || o.protocols
                    .iter()
                    .any(|p| !["quic", "h3", "h2"].contains(&p.as_str()))
            {
                bail!("outbound {name}: protocols must contain quic/h3/h2");
            }
        }
        for (name, g) in &self.groups {
            if name.is_empty() || ["direct", "reject"].contains(&normalize_outbound(name).as_str())
            {
                bail!("invalid group name {name}");
            }
            if !["select", "fallback", "url-test"].contains(&g.kind.as_str())
                || g.members.is_empty()
                || g.interval_seconds == 0
            {
                bail!("invalid group {name}");
            }
            if !g.selected.is_empty() && !g.members.contains(&g.selected) {
                bail!("selected member is not in group {name}");
            }
            if g.kind == "url-test"
                && (g
                    .url
                    .parse::<http::Uri>()
                    .ok()
                    .and_then(|u| u.scheme_str().map(str::to_string))
                    .filter(|s| s == "http" || s == "https")
                    .is_none())
            {
                bail!("url-test group {name} requires an explicit http/https url");
            }
            self.visit(name, &mut BTreeSet::new())?;
        }
        self.visit(&self.default_outbound, &mut BTreeSet::new())?;
        for r in &self.rules {
            self.visit(&r.outbound, &mut BTreeSet::new())?;
        }
        if !self.dns_outbound.is_empty() {
            self.visit(&self.dns_outbound, &mut BTreeSet::new())?;
        }
        for address in [&self.socks_listen, &self.http_listen, &self.dns_listen] {
            if address.is_empty() {
                continue;
            }
            let a: SocketAddr = address
                .parse()
                .context("local listener must be numeric host:port")?;
            if !a.ip().is_loopback() {
                bail!("local proxy/DNS listeners must bind loopback");
            }
        }
        split_host_port(&self.dns_upstream).context("dns_upstream")?;
        for t in self.tun.iter().chain(self.direct_device.iter()) {
            if t.name.is_empty()
                || t.name.len() > 15
                || !t
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                bail!("invalid TUN interface name");
            }
            if t.mtu != 1280 {
                bail!("v1 IP profile requires TUN MTU 1280");
            }
            for p in t.addresses.iter().chain(t.routes.iter()) {
                p.parse::<ipnet::IpNet>().context("invalid TUN prefix")?;
            }
            for ip in &t.dns {
                ip.parse::<std::net::IpAddr>()
                    .context("invalid TUN DNS address")?;
            }
        }
        if self.egress_interface.len() > 15
            || self
                .egress_interface
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !b"_.-".contains(&b))
        {
            bail!("invalid egress_interface");
        }
        if self.tun.is_some() && self.direct_device.is_none() {
            let may_direct = std::iter::once(&self.default_outbound)
                .chain(self.rules.iter().map(|r| &r.outbound))
                .chain(self.groups.values().flat_map(|g| g.members.iter()))
                .any(|name| normalize_outbound(name) == "direct");
            if may_direct {
                bail!(
                    "TUN rules referencing DIRECT require an explicit direct_device with administrator configured policy routing/NAT"
                );
            }
        }
        if let (Some(tun), Some(direct)) = (&self.tun, &self.direct_device)
            && tun.name == direct.name
        {
            bail!("TUN and direct_device must use different interfaces");
        }
        Ok(())
    }
    fn visit(&self, name: &str, seen: &mut BTreeSet<String>) -> Result<()> {
        if ["direct", "reject"].contains(&normalize_outbound(name).as_str())
            || self.outbounds.contains_key(name)
        {
            return Ok(());
        }
        if !seen.insert(name.into()) {
            bail!("outbound group cycle at {name}");
        }
        let g = self
            .groups
            .get(name)
            .with_context(|| format!("unknown outbound {name}"))?;
        for member in &g.members {
            self.visit(member, seen)?;
        }
        seen.remove(name);
        Ok(())
    }
}

/// Socket targets always include a port. HTTP preserves the URI authority,
/// including explicit ports, whereas TLS verifies the bare DNS or IP name.
pub(crate) struct HttpTarget<'a> {
    pub address: String,
    pub authority: &'a str,
    pub host: String,
    pub port: u16,
}

impl<'a> HttpTarget<'a> {
    pub fn from_uri(uri: &'a http::Uri) -> Result<Self> {
        let authority = uri.authority().context("HTTP authority missing")?.as_str();
        let host = uri.host().context("HTTP host missing")?;
        // http::Uri::host() already includes the brackets around IPv6.
        if authority.contains('@') || (authority != host && uri.port_u16().is_none()) {
            bail!("invalid HTTP authority");
        }
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        let address = format!("{host}:{port}");
        let (host, _) = split_host_port(&address)?;
        Ok(Self {
            address,
            authority,
            host,
            port,
        })
    }
}

pub fn split_host_port(value: &str) -> Result<(String, u16)> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = value.rsplit_once(':').context("target must include port")?;
    if host.is_empty()
        || host.contains(':')
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b"/?#@".contains(&b))
    {
        bail!("invalid target host");
    }
    let port: u16 = port.parse().context("invalid target port")?;
    if port == 0 {
        bail!("port must be nonzero");
    }
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_hooks_require_a_local_tun() {
        for hook in ["on_connect", "on_disconnect"] {
            let mut outbound = serde_json::json!({"address":"127.0.0.1:443","server_name":"vpn.test","token":"secret"});
            outbound[hook] = "/administrator/session-hook".into();
            let mut config: Config = serde_json::from_value(
                serde_json::json!({"outbounds":{"edge":outbound},"default_outbound":"edge"}),
            )
            .unwrap();
            assert!(config.validate().unwrap_err().to_string().contains("TUN"));
            config.tun = Some(Tun {
                name: "vpn0".into(),
                mtu: 1280,
                addresses: vec![],
                routes: vec![],
                dns: vec![],
                configure: false,
            });
            config.validate().unwrap();
        }
    }
}

#[cfg(test)]
mod http_target_tests {
    use super::HttpTarget;
    use rustls::pki_types::ServerName;

    #[test]
    fn http_authority_socket_and_tls_names() {
        for (url, address, authority, bare) in [
            ("http://[::1]/", "[::1]:80", "[::1]", "::1"),
            ("http://[::1]:8080/", "[::1]:8080", "[::1]:8080", "::1"),
            (
                "https://[2001:db8::1]/",
                "[2001:db8::1]:443",
                "[2001:db8::1]",
                "2001:db8::1",
            ),
            ("https://[::1]:8443/", "[::1]:8443", "[::1]:8443", "::1"),
            (
                "http://127.0.0.1:80/",
                "127.0.0.1:80",
                "127.0.0.1:80",
                "127.0.0.1",
            ),
            ("https://vpn.test/", "vpn.test:443", "vpn.test", "vpn.test"),
            (
                "https://vpn.test:8443/",
                "vpn.test:8443",
                "vpn.test:8443",
                "vpn.test",
            ),
        ] {
            let uri = url.parse().unwrap();
            let target = HttpTarget::from_uri(&uri).unwrap();
            assert_eq!(target.address, address);
            assert_eq!(target.authority, authority);
            assert_eq!(target.host, bare);
            let tls_name = ServerName::try_from(target.host).unwrap();
            assert_eq!(
                matches!(tls_name, ServerName::IpAddress(_)),
                bare.parse::<std::net::IpAddr>().is_ok()
            );
        }
    }
}
