//! First-match policy evaluation shared by the Caddy and Rust clients.
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub outbound: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Metadata {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub inbound: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub outbound: String,
    pub rule_index: i32,
    #[serde(default)]
    pub rule_type: String,
    #[serde(default)]
    pub rule_value: String,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid routing rule: {0}")]
pub struct Error(pub String);

#[derive(Clone, Debug)]
enum Matcher {
    Domain(String),
    Suffix(String),
    Keyword(String),
    Cidr(IpNet, bool),
    Network(String),
    Inbound(String),
    Port(Vec<(u16, u16)>),
    Set(Arc<RuleSet>),
    Match,
}
#[derive(Clone, Debug)]
struct RuleSet {
    matchers: Vec<Matcher>,
    height: usize,
}
struct Compiler<'a> {
    sets: &'a BTreeMap<String, Vec<Rule>>,
    cache: BTreeMap<String, Arc<RuleSet>>,
    seen: BTreeSet<String>,
    count: usize,
}

#[derive(Clone, Debug)]
pub struct Policy {
    rules: Vec<(Rule, Matcher)>,
    fallback: String,
}

pub fn normalize_outbound(name: &str) -> String {
    if name.eq_ignore_ascii_case("direct") {
        "direct".into()
    } else if name.eq_ignore_ascii_case("reject") {
        "reject".into()
    } else {
        name.to_owned()
    }
}

fn domain(value: &str) -> String {
    let value = value.trim();
    let value = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 || value.parse::<IpAddr>().is_ok() {
        return String::new();
    }
    if value.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return String::new();
    }
    value
}
fn validate_outbound(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > 256
        || value.chars().any(char::is_control)
    {
        Err(Error("invalid outbound".into()))
    } else {
        Ok(())
    }
}

impl Policy {
    pub fn compile(
        rules: &[Rule],
        sets: &BTreeMap<String, Vec<Rule>>,
        fallback: &str,
    ) -> Result<Self, Error> {
        validate_outbound(fallback)?;
        if rules.len() > 10000 || sets.len() > 10000 {
            return Err(Error("routing configuration exceeds 10000 matchers".into()));
        }
        let mut compiler = Compiler {
            sets,
            cache: BTreeMap::new(),
            seen: BTreeSet::new(),
            count: 0,
        };
        // Validate all definitions, including unused sets, for deterministic config rejection.
        for name in sets.keys() {
            compiler.compile_set(name, 0)?;
        }
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            validate_outbound(&rule.outbound)?;
            compiled.push(compiler.compile_matcher(rule, 0)?);
        }
        Ok(Self {
            rules: compiled,
            fallback: normalize_outbound(fallback),
        })
    }
    pub fn decide(&self, meta: &Metadata) -> Decision {
        for (i, (rule, matcher)) in self.rules.iter().enumerate() {
            if matches(matcher, meta) {
                return Decision {
                    outbound: normalize_outbound(&rule.outbound),
                    rule_index: i as i32,
                    rule_type: rule.kind.to_uppercase(),
                    rule_value: rule.value.clone(),
                };
            }
        }
        Decision {
            outbound: self.fallback.clone(),
            rule_index: -1,
            rule_type: "DEFAULT".into(),
            rule_value: String::new(),
        }
    }
}

impl Compiler<'_> {
    fn compile_set(&mut self, name: &str, depth: usize) -> Result<Arc<RuleSet>, Error> {
        if depth > 32 || name.is_empty() || self.seen.contains(name) {
            return Err(Error("invalid or recursive rule-set".into()));
        }
        if let Some(compiled) = self.cache.get(name) {
            if depth + compiled.height > 32 {
                return Err(Error("rule-set nesting exceeds 32".into()));
            }
            return Ok(compiled.clone());
        }
        let rules = self
            .sets
            .get(name)
            .ok_or_else(|| Error(format!("unknown rule-set {name}")))?;
        self.seen.insert(name.into());
        let mut matchers = vec![];
        let mut height = 1;
        for rule in rules {
            if !rule.outbound.is_empty() {
                return Err(Error("rule-set members cannot select outbound".into()));
            }
            let (_, matcher) = self.compile_matcher(rule, depth)?;
            if let Matcher::Set(set) = &matcher {
                height = height.max(set.height + 1);
            }
            matchers.push(matcher);
        }
        if depth + height > 32 {
            return Err(Error("rule-set nesting exceeds 32".into()));
        }
        self.seen.remove(name);
        let result = Arc::new(RuleSet { matchers, height });
        self.cache.insert(name.into(), result.clone());
        Ok(result)
    }
    fn compile_matcher(&mut self, original: &Rule, depth: usize) -> Result<(Rule, Matcher), Error> {
        self.count += 1;
        if self.count > 10000 {
            return Err(Error("routing configuration exceeds 10000 matchers".into()));
        }
        let mut rule = original.clone();
        rule.kind = rule.kind.trim().to_ascii_uppercase();
        rule.value = rule.value.trim().into();
        let value = &rule.value;
        let required = || {
            if value.is_empty() {
                Err(Error(format!("{} requires value", rule.kind)))
            } else {
                Ok(())
            }
        };
        let matcher = match rule.kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                let normalized = domain(value);
                if normalized.is_empty() {
                    return Err(Error("invalid ASCII domain".into()));
                }
                if rule.kind == "DOMAIN" {
                    Matcher::Domain(normalized)
                } else {
                    Matcher::Suffix(normalized)
                }
            }
            "DOMAIN-KEYWORD" => {
                required()?;
                if !value.is_ascii() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(Error("invalid domain keyword".into()));
                }
                Matcher::Keyword(value.to_ascii_lowercase())
            }
            "IP-CIDR" | "SRC-IP-CIDR" => {
                let mut net: IpNet = value
                    .parse()
                    .map_err(|_| Error("invalid IP prefix".into()))?;
                if net.addr().is_ipv6() && net.addr().to_canonical().is_ipv4() {
                    if net.prefix_len() < 96 {
                        return Err(Error("ambiguous mapped IPv4 prefix".into()));
                    }
                    net = IpNet::new(net.addr().to_canonical(), net.prefix_len() - 96)
                        .map_err(|_| Error("invalid mapped IPv4 prefix".into()))?;
                }
                Matcher::Cidr(net.trunc(), rule.kind == "SRC-IP-CIDR")
            }
            "NETWORK" => {
                let n = value.to_lowercase();
                if !["tcp", "udp", "icmp", "icmpv6"].contains(&n.as_str()) {
                    return Err(Error("invalid network".into()));
                }
                Matcher::Network(n)
            }
            "INBOUND" => {
                let value = value.trim();
                if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
                    return Err(Error("invalid inbound".into()));
                }
                Matcher::Inbound(value.into())
            }
            "DST-PORT" => {
                required()?;
                if value.len() > 1024 {
                    return Err(Error("port list exceeds limit".into()));
                }
                let mut ports = vec![];
                for range in value.split(',') {
                    let p = range.trim().split('-').collect::<Vec<_>>();
                    if p.len() > 2 {
                        return Err(Error("invalid port range".into()));
                    }
                    let lo: u16 = p[0].parse().map_err(|_| Error("invalid port".into()))?;
                    let hi = if p.len() == 2 {
                        p[1].parse().map_err(|_| Error("invalid port".into()))?
                    } else {
                        lo
                    };
                    if lo == 0 || hi < lo {
                        return Err(Error("invalid port range".into()));
                    }
                    ports.push((lo, hi));
                }
                Matcher::Port(ports)
            }
            "RULE-SET" => {
                required()?;
                Matcher::Set(self.compile_set(value, depth + 1)?)
            }
            "MATCH" => {
                if !value.is_empty() {
                    return Err(Error("MATCH has no value".into()));
                }
                Matcher::Match
            }
            _ => return Err(Error(format!("unknown type {}", rule.kind))),
        };
        rule.value = match &matcher {
            Matcher::Domain(v) | Matcher::Suffix(v) | Matcher::Keyword(v) | Matcher::Network(v) => {
                v.clone()
            }
            Matcher::Cidr(net, _) => net.to_string(),
            _ => rule.value,
        };
        Ok((rule, matcher))
    }
}

fn matches(m: &Matcher, v: &Metadata) -> bool {
    let name = domain(&v.domain);
    match m {
        Matcher::Domain(d) => !name.is_empty() && name == *d,
        Matcher::Suffix(d) => !name.is_empty() && (name == *d || name.ends_with(&format!(".{d}"))),
        Matcher::Keyword(d) => !name.is_empty() && name.contains(d),
        Matcher::Cidr(prefix, src) => {
            let s = if *src { &v.src_ip } else { &v.dst_ip };
            s.parse::<IpAddr>()
                .ok()
                .map(|ip| prefix.contains(&ip.to_canonical()))
                .unwrap_or(false)
        }
        Matcher::Network(n) => v.network.trim().eq_ignore_ascii_case(n),
        Matcher::Inbound(name) => &v.inbound == name,
        Matcher::Port(ranges) => {
            ["tcp", "udp"].contains(&v.network.trim().to_ascii_lowercase().as_str())
                && ranges
                    .iter()
                    .any(|(lo, hi)| (*lo..=*hi).contains(&v.dst_port))
        }
        Matcher::Set(set) => set.matchers.iter().any(|m| matches(m, v)),
        Matcher::Match => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suffix_has_label_boundary_and_first_match_wins() {
        let rules = vec![
            Rule {
                kind: "DOMAIN-SUFFIX".into(),
                value: "example.com".into(),
                outbound: "vpn".into(),
            },
            Rule {
                kind: "MATCH".into(),
                value: String::new(),
                outbound: "DIRECT".into(),
            },
        ];
        let p = Policy::compile(&rules, &BTreeMap::new(), "reject").unwrap();
        assert_eq!(
            p.decide(&Metadata {
                domain: "WWW.Example.COM.".into(),
                ..Default::default()
            })
            .outbound,
            "vpn"
        );
        assert_eq!(
            p.decide(&Metadata {
                domain: "badexample.com".into(),
                ..Default::default()
            })
            .outbound,
            "direct"
        );
    }
    #[test]
    fn cycles_and_bad_ports_are_rejected() {
        let r = Rule {
            kind: "RULE-SET".into(),
            value: "loop".into(),
            outbound: String::new(),
        };
        let sets = BTreeMap::from([("loop".into(), vec![r])]);
        assert!(Policy::compile(&[], &sets, "direct").is_err());
        let r = Rule {
            kind: "DST-PORT".into(),
            value: "100-20".into(),
            outbound: "direct".into(),
        };
        assert!(Policy::compile(&[r], &BTreeMap::new(), "direct").is_err());
    }
    #[test]
    fn shared_go_rust_fixtures() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vpn/testdata/rules.json");
        let content =
            std::fs::read_to_string(path).expect("shared Go/Rust rules fixture must exist");
        let root: serde_json::Value = serde_json::from_str(&content).unwrap();
        for case in root["cases"].as_array().unwrap() {
            let rules: Vec<Rule> = serde_json::from_value(case["rules"].clone()).unwrap();
            let sets = serde_json::from_value(
                case.get("rule_sets")
                    .cloned()
                    .unwrap_or(serde_json::json!({})),
            )
            .unwrap();
            let p =
                Policy::compile(&rules, &sets, case["default_outbound"].as_str().unwrap()).unwrap();
            let meta = serde_json::from_value(case["metadata"].clone()).unwrap();
            let d = p.decide(&meta);
            assert_eq!(
                d.outbound,
                case["expected"]["outbound"].as_str().unwrap(),
                "{}",
                case["name"]
            );
            assert_eq!(
                d.rule_index as i64,
                case["expected"]["rule_index"].as_i64().unwrap(),
                "{}",
                case["name"]
            );
        }
        for case in root["invalid"].as_array().unwrap() {
            let rules: Vec<Rule> =
                serde_json::from_value(case.get("rules").cloned().unwrap_or(serde_json::json!([])))
                    .unwrap();
            let sets = serde_json::from_value(
                case.get("rule_sets")
                    .cloned()
                    .unwrap_or(serde_json::json!({})),
            )
            .unwrap();
            assert!(
                Policy::compile(
                    &rules,
                    &sets,
                    case.get("default_outbound")
                        .and_then(|v| v.as_str())
                        .unwrap_or("direct")
                )
                .is_err(),
                "{}",
                case["name"]
            );
        }
    }
}
