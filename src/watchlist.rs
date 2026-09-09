use crate::attribution::{Endpoint, EndpointKind};
use crate::packet::{IpProtocol, TrafficDirection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Label {
    Watched,
    Trusted,
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDirection {
    In,
    Out,
}

impl RuleDirection {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "in" => Some(Self::In),
            "out" => Some(Self::Out),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }

    fn matches(self, direction: TrafficDirection) -> bool {
        matches!(
            (self, direction),
            (Self::In, TrafficDirection::Download) | (Self::Out, TrafficDirection::Upload)
        )
    }
}

impl Label {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "watched" => Some(Self::Watched),
            "trusted" => Some(Self::Trusted),
            "ignored" => Some(Self::Ignored),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Watched => "watched",
            Self::Trusted => "trusted",
            Self::Ignored => "ignored",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTarget {
    ExactDomain(String),
    DomainSuffix(String),
    ExactIp(IpAddr),
    Cidr { addr: IpAddr, prefix_len: u8 },
}

impl RuleTarget {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::ExactDomain(_) => "exact_domain",
            Self::DomainSuffix(_) => "domain_suffix",
            Self::ExactIp(_) => "exact_ip",
            Self::Cidr { .. } => "cidr",
        }
    }

    pub fn value_str(&self) -> String {
        match self {
            Self::ExactDomain(d) | Self::DomainSuffix(d) => d.clone(),
            Self::ExactIp(ip) => ip.to_string(),
            Self::Cidr { addr, prefix_len } => format!("{addr}/{prefix_len}"),
        }
    }

    pub fn from_storage(kind: &str, value: &str) -> Result<Self, String> {
        match kind {
            "exact_domain" => parse_domain(value).map(Self::ExactDomain),
            "domain_suffix" => parse_domain(value).map(Self::DomainSuffix),
            "exact_ip" => value
                .parse::<IpAddr>()
                .map(Self::ExactIp)
                .map_err(|err| format!("invalid IP '{value}': {err}")),
            "cidr" => parse_cidr(value),
            other => Err(format!("unknown target kind '{other}'")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: NonZeroU32,
    pub target: RuleTarget,
    pub label: Label,
    pub protocol: Option<IpProtocol>,
    pub direction: Option<RuleDirection>,
    pub created_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchlistRuleSnapshot {
    pub id: NonZeroU32,
    pub target_kind: String,
    pub target_value: String,
    // Optional so a snapshot from an older daemon, which does not send this field, still
    // deserializes.
    // Without that, `watchlist list` and the viewer TUI both fail outright in the window
    // between installing a new binary and restarting the service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<Label>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<RuleDirection>,
}

impl From<&Rule> for WatchlistRuleSnapshot {
    fn from(rule: &Rule) -> Self {
        Self {
            id: rule.id,
            target_kind: rule.target.kind_str().to_string(),
            target_value: rule.target.value_str(),
            label: Some(rule.label),
            protocol: rule.protocol.map(protocol_storage_key).map(str::to_string),
            direction: rule.direction,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedLabel {
    pub rule_id: NonZeroU32,
    pub label: Label,
    pub specificity: u16,
}

const SPECIFICITY_EXACT: u16 = 9_999;
const SPECIFICITY_SUFFIX_BASE: u16 = 1_000;
const SPECIFICITY_SUFFIX_LABEL_CAP: usize = 90;
const SPECIFICITY_PROTOCOL_BONUS: u16 = 50;
const SPECIFICITY_DIRECTION_BONUS: u16 = 25;

#[derive(Debug, Default, Clone)]
pub struct WatchlistEngine {
    exact_domain: HashMap<String, Vec<NonZeroU32>>,
    suffixes: Vec<(String, NonZeroU32)>,
    exact_ip: HashMap<IpAddr, Vec<NonZeroU32>>,
    cidrs_v4: Vec<(u32, u8, NonZeroU32)>,
    cidrs_v6: Vec<(u128, u8, NonZeroU32)>,
    rules: HashMap<NonZeroU32, Rule>,
}

impl WatchlistEngine {
    pub fn from_rules<I: IntoIterator<Item = Rule>>(rules: I) -> Self {
        let mut engine = Self::default();
        for rule in rules {
            engine.insert(rule);
        }
        engine
            .suffixes
            .sort_by_key(|(suffix, _)| std::cmp::Reverse(label_count(suffix)));
        engine
    }

    fn insert(&mut self, rule: Rule) {
        match &rule.target {
            RuleTarget::ExactDomain(domain) => {
                self.exact_domain
                    .entry(domain.clone())
                    .or_default()
                    .push(rule.id);
            }
            RuleTarget::DomainSuffix(suffix) => {
                self.suffixes.push((suffix.clone(), rule.id));
            }
            RuleTarget::ExactIp(addr) => {
                self.exact_ip.entry(*addr).or_default().push(rule.id);
            }
            RuleTarget::Cidr { addr, prefix_len } => match addr {
                IpAddr::V4(v4) => {
                    let mask = mask_v4(*prefix_len);
                    let net = u32::from(*v4) & mask;
                    self.cidrs_v4.push((net, *prefix_len, rule.id));
                }
                IpAddr::V6(v6) => {
                    let mask = mask_v6(*prefix_len);
                    let net = u128::from(*v6) & mask;
                    self.cidrs_v6.push((net, *prefix_len, rule.id));
                }
            },
        }
        self.rules.insert(rule.id, rule);
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.values()
    }

    pub fn get_rule(&self, id: NonZeroU32) -> Option<&Rule> {
        self.rules.get(&id)
    }

    pub fn match_endpoint(&self, endpoint: &Endpoint) -> Option<MatchedLabel> {
        resolve_candidates(
            [
                self.match_endpoint_direction(endpoint, TrafficDirection::Download),
                self.match_endpoint_direction(endpoint, TrafficDirection::Upload),
            ]
            .into_iter()
            .flatten(),
        )
    }

    pub fn match_endpoint_direction(
        &self,
        endpoint: &Endpoint,
        direction: TrafficDirection,
    ) -> Option<MatchedLabel> {
        let mut candidates: Vec<MatchedLabel> = Vec::new();

        if endpoint.kind == EndpointKind::Domain {
            let name = endpoint.name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(ids) = self.exact_domain.get(&name) {
                for &id in ids {
                    self.push_candidate(
                        &mut candidates,
                        id,
                        SPECIFICITY_EXACT,
                        endpoint.protocol,
                        direction,
                    );
                }
            }
            for (suffix, id) in &self.suffixes {
                if domain_has_suffix(&name, suffix) {
                    let labels = label_count(suffix).min(SPECIFICITY_SUFFIX_LABEL_CAP) as u16;
                    let score = SPECIFICITY_SUFFIX_BASE + labels * 10;
                    self.push_candidate(&mut candidates, *id, score, endpoint.protocol, direction);
                }
            }
        }

        if let Some(ip) = endpoint_ip(endpoint) {
            if let Some(ids) = self.exact_ip.get(&ip) {
                for &id in ids {
                    self.push_candidate(
                        &mut candidates,
                        id,
                        SPECIFICITY_EXACT,
                        endpoint.protocol,
                        direction,
                    );
                }
            }
            match ip {
                IpAddr::V4(v4) => {
                    let value = u32::from(v4);
                    for &(net, prefix, id) in &self.cidrs_v4 {
                        if (value & mask_v4(prefix)) == net {
                            self.push_candidate(
                                &mut candidates,
                                id,
                                u16::from(prefix),
                                endpoint.protocol,
                                direction,
                            );
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    let value = u128::from(v6);
                    for &(net, prefix, id) in &self.cidrs_v6 {
                        if (value & mask_v6(prefix)) == net {
                            self.push_candidate(
                                &mut candidates,
                                id,
                                u16::from(prefix),
                                endpoint.protocol,
                                direction,
                            );
                        }
                    }
                }
            }
        }

        resolve_candidates(candidates)
    }

    fn push_candidate(
        &self,
        out: &mut Vec<MatchedLabel>,
        id: NonZeroU32,
        base_score: u16,
        endpoint_protocol: IpProtocol,
        endpoint_direction: TrafficDirection,
    ) {
        let Some(rule) = self.rules.get(&id) else {
            return;
        };
        if let Some(required) = rule.protocol
            && required != endpoint_protocol
        {
            return;
        }
        if let Some(required) = rule.direction
            && !required.matches(endpoint_direction)
        {
            return;
        }
        let protocol_bonus = if rule.protocol.is_some() {
            SPECIFICITY_PROTOCOL_BONUS
        } else {
            0
        };
        let direction_bonus = if rule.direction.is_some() {
            SPECIFICITY_DIRECTION_BONUS
        } else {
            0
        };
        out.push(MatchedLabel {
            rule_id: id,
            label: rule.label,
            specificity: base_score + protocol_bonus + direction_bonus,
        });
    }
}

/// Pick the winning label: highest specificity, then drop `Ignored` unless it is alone, then
/// `Watched` before `Trusted` before `Ignored`.
///
/// This is the single definition of that order. It was previously written out three times —
/// here, in the tracker, and again as `label_rank` in the storage reports — which is three
/// places to keep in step.
pub fn resolve_candidates<I: IntoIterator<Item = MatchedLabel>>(
    candidates: I,
) -> Option<MatchedLabel> {
    let candidates: Vec<MatchedLabel> = candidates.into_iter().collect();
    let max_score = candidates.iter().map(|c| c.specificity).max()?;
    let tied: Vec<MatchedLabel> = candidates
        .into_iter()
        .filter(|c| c.specificity == max_score)
        .collect();

    let has_non_ignored = tied.iter().any(|c| c.label != Label::Ignored);
    let pool: Vec<MatchedLabel> = if has_non_ignored {
        tied.into_iter()
            .filter(|c| c.label != Label::Ignored)
            .collect()
    } else {
        tied
    };

    pool.into_iter().min_by_key(|c| label_rank(c.label))
}

/// Precedence of a label when two rules tie on specificity. Lower wins.
pub fn label_rank(label: Label) -> u8 {
    match label {
        Label::Watched => 0,
        Label::Trusted => 1,
        Label::Ignored => 2,
    }
}

fn label_count(domain: &str) -> usize {
    domain.split('.').filter(|s| !s.is_empty()).count()
}

fn domain_has_suffix(name: &str, suffix: &str) -> bool {
    if name == suffix {
        return true;
    }
    if name.len() <= suffix.len() {
        return false;
    }
    let boundary = name.len() - suffix.len() - 1;
    name.as_bytes()[boundary] == b'.' && name.ends_with(suffix)
}

fn endpoint_ip(endpoint: &Endpoint) -> Option<IpAddr> {
    if endpoint.kind != EndpointKind::Ip {
        return None;
    }
    crate::tracker::parse_ip_endpoint(&endpoint.name).map(|endpoint| endpoint.addr)
}

fn mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

pub fn parse_target(input: &str) -> Result<RuleTarget, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("target cannot be empty".to_string());
    }
    if trimmed.contains('/') {
        return parse_cidr(trimmed);
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        return parse_domain(rest).map(RuleTarget::DomainSuffix);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(RuleTarget::ExactIp(ip));
    }
    parse_domain(trimmed).map(RuleTarget::ExactDomain)
}

pub fn parse_protocol(value: &str) -> Result<IpProtocol, String> {
    match value.to_ascii_lowercase().as_str() {
        "tcp" => Ok(IpProtocol::Tcp),
        "udp" => Ok(IpProtocol::Udp),
        other => Err(format!(
            "unsupported protocol '{other}' (use 'tcp' or 'udp')"
        )),
    }
}

pub fn protocol_storage_key(protocol: IpProtocol) -> &'static str {
    match protocol {
        IpProtocol::Tcp => "tcp",
        IpProtocol::Udp => "udp",
        IpProtocol::Other(_) => "other",
    }
}

pub fn parse_protocol_storage(value: &str) -> Result<IpProtocol, String> {
    match value {
        "tcp" => Ok(IpProtocol::Tcp),
        "udp" => Ok(IpProtocol::Udp),
        other => Err(format!("unknown stored protocol '{other}'")),
    }
}

fn parse_domain(value: &str) -> Result<String, String> {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("domain cannot be empty".to_string());
    }
    if !normalized.is_ascii() {
        return Err(format!("domain '{value}' must be ASCII"));
    }
    if normalized.len() > 253 {
        return Err(format!("domain '{value}' exceeds 253 characters"));
    }
    for label in normalized.split('.') {
        if label.is_empty() {
            return Err(format!("domain '{value}' has an empty label"));
        }
        if label.len() > 63 {
            return Err(format!("domain '{value}' has a label over 63 characters"));
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(format!(
                "domain '{value}' has a label starting or ending with '-'"
            ));
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err(format!(
                "domain '{value}' has an invalid character (allowed: alnum and '-')"
            ));
        }
    }
    Ok(normalized)
}

fn parse_cidr(value: &str) -> Result<RuleTarget, String> {
    let (addr_str, prefix_str) = value
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{value}' (missing '/')"))?;
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|err| format!("invalid CIDR address '{addr_str}': {err}"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|err| format!("invalid CIDR prefix '{prefix_str}': {err}"))?;
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max {
        return Err(format!(
            "CIDR prefix /{prefix_len} exceeds maximum /{max} for this address family"
        ));
    }
    let normalized = match addr {
        IpAddr::V4(v4) => {
            let masked = u32::from(v4) & mask_v4(prefix_len);
            IpAddr::V4(masked.into())
        }
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & mask_v6(prefix_len);
            IpAddr::V6(masked.into())
        }
    };
    Ok(RuleTarget::Cidr {
        addr: normalized,
        prefix_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::AttributionSource;

    fn rule(id: u32, target: RuleTarget, label: Label, protocol: Option<IpProtocol>) -> Rule {
        Rule {
            id: NonZeroU32::new(id).unwrap(),
            target,
            label,
            protocol,
            direction: None,
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    fn directional_rule(
        id: u32,
        target: RuleTarget,
        label: Label,
        direction: RuleDirection,
    ) -> Rule {
        Rule {
            direction: Some(direction),
            ..rule(id, target, label, None)
        }
    }

    fn domain_endpoint(name: &str, protocol: IpProtocol) -> Endpoint {
        Endpoint {
            kind: EndpointKind::Domain,
            name: name.to_string(),
            source: AttributionSource::TlsSni,
            protocol,
        }
    }

    fn ip_endpoint(name: &str, protocol: IpProtocol) -> Endpoint {
        Endpoint {
            kind: EndpointKind::Ip,
            name: name.to_string(),
            source: AttributionSource::RawIp,
            protocol,
        }
    }

    #[test]
    fn parses_each_target_kind() {
        assert_eq!(
            parse_target("example.com").unwrap(),
            RuleTarget::ExactDomain("example.com".to_string())
        );
        assert_eq!(
            parse_target(".example.com").unwrap(),
            RuleTarget::DomainSuffix("example.com".to_string())
        );
        assert_eq!(
            parse_target("1.2.3.4").unwrap(),
            RuleTarget::ExactIp("1.2.3.4".parse().unwrap())
        );
        let cidr = parse_target("10.0.0.0/8").unwrap();
        assert_eq!(cidr.kind_str(), "cidr");
        let cidr_v6 = parse_target("2001:db8::/32").unwrap();
        assert_eq!(cidr_v6.kind_str(), "cidr");
    }

    #[test]
    fn rejects_invalid_targets() {
        assert!(parse_target("").is_err());
        assert!(parse_target("-bad.com").is_err());
        assert!(parse_target("bad-.com").is_err());
        assert!(parse_target("under_score.com").is_err());
        assert!(parse_target("1.2.3.4/33").is_err());
        assert!(parse_target("1.2.3.4/").is_err());
        assert!(parse_target("not_an_ip/24").is_err());
        assert!(parse_target("2001:db8::/129").is_err());
    }

    #[test]
    fn normalizes_domain_input() {
        assert_eq!(
            parse_target("Example.COM.").unwrap(),
            RuleTarget::ExactDomain("example.com".to_string())
        );
    }

    #[test]
    fn exact_domain_matches_only_that_host() {
        let engine = WatchlistEngine::from_rules([rule(
            1,
            RuleTarget::ExactDomain("example.com".to_string()),
            Label::Watched,
            None,
        )]);
        let hit = engine.match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp));
        assert_eq!(hit.unwrap().label, Label::Watched);
        assert!(
            engine
                .match_endpoint(&domain_endpoint("foo.example.com", IpProtocol::Tcp))
                .is_none()
        );
        assert!(
            engine
                .match_endpoint(&domain_endpoint("notexample.com", IpProtocol::Tcp))
                .is_none()
        );
    }

    #[test]
    fn suffix_matches_subdomains_and_apex() {
        let engine = WatchlistEngine::from_rules([rule(
            1,
            RuleTarget::DomainSuffix("example.com".to_string()),
            Label::Trusted,
            None,
        )]);
        assert_eq!(
            engine
                .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Trusted
        );
        assert_eq!(
            engine
                .match_endpoint(&domain_endpoint("a.b.example.com", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Trusted
        );
        assert!(
            engine
                .match_endpoint(&domain_endpoint("notexample.com", IpProtocol::Tcp))
                .is_none()
        );
        assert!(
            engine
                .match_endpoint(&domain_endpoint("example.company", IpProtocol::Tcp))
                .is_none()
        );
    }

    #[test]
    fn exact_domain_beats_suffix() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::DomainSuffix("example.com".to_string()),
                Label::Trusted,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("foo.example.com".to_string()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("foo.example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.rule_id.get(), 2);
        assert_eq!(hit.label, Label::Watched);
    }

    #[test]
    fn longer_suffix_beats_shorter_suffix() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::DomainSuffix("com".to_string()),
                Label::Trusted,
                None,
            ),
            rule(
                2,
                RuleTarget::DomainSuffix("example.com".to_string()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("a.example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.rule_id.get(), 2);
    }

    #[test]
    fn exact_ip_matches_v4_and_v6() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::ExactIp("1.2.3.4".parse().unwrap()),
                Label::Watched,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactIp("::1".parse().unwrap()),
                Label::Trusted,
                None,
            ),
        ]);
        assert_eq!(
            engine
                .match_endpoint(&ip_endpoint("1.2.3.4:443", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Watched
        );
        assert_eq!(
            engine
                .match_endpoint(&ip_endpoint("[::1]:80", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Trusted
        );
        assert!(
            engine
                .match_endpoint(&ip_endpoint("9.9.9.9:443", IpProtocol::Tcp))
                .is_none()
        );
    }

    #[test]
    fn cidr_matches_v4_and_v6() {
        let engine = WatchlistEngine::from_rules([
            rule(1, parse_target("10.0.0.0/8").unwrap(), Label::Trusted, None),
            rule(
                2,
                parse_target("2001:db8::/32").unwrap(),
                Label::Watched,
                None,
            ),
        ]);
        assert_eq!(
            engine
                .match_endpoint(&ip_endpoint("10.5.5.5:443", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Trusted
        );
        assert_eq!(
            engine
                .match_endpoint(&ip_endpoint("[2001:db8::1]:443", IpProtocol::Tcp))
                .unwrap()
                .label,
            Label::Watched
        );
        assert!(
            engine
                .match_endpoint(&ip_endpoint("11.0.0.1:443", IpProtocol::Tcp))
                .is_none()
        );
    }

    #[test]
    fn exact_ip_beats_cidr() {
        let engine = WatchlistEngine::from_rules([
            rule(1, parse_target("10.0.0.0/8").unwrap(), Label::Trusted, None),
            rule(
                2,
                RuleTarget::ExactIp("10.5.5.5".parse().unwrap()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&ip_endpoint("10.5.5.5:443", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.rule_id.get(), 2);
    }

    #[test]
    fn longer_cidr_prefix_wins() {
        let engine = WatchlistEngine::from_rules([
            rule(1, parse_target("10.0.0.0/8").unwrap(), Label::Trusted, None),
            rule(
                2,
                parse_target("10.5.0.0/16").unwrap(),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&ip_endpoint("10.5.5.5:443", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.rule_id.get(), 2);
    }

    #[test]
    fn watched_beats_trusted_at_equal_specificity() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Trusted,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.label, Label::Watched);
    }

    #[test]
    fn ignored_drops_at_tie_with_other_label() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Ignored,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.label, Label::Watched);
    }

    #[test]
    fn ignored_wins_when_strictly_more_specific() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::DomainSuffix("example.com".to_string()),
                Label::Watched,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("ads.example.com".to_string()),
                Label::Ignored,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("ads.example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.label, Label::Ignored);
    }

    #[test]
    fn precise_watched_overrides_broad_ignored() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::DomainSuffix("example.com".to_string()),
                Label::Ignored,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("api.example.com".to_string()),
                Label::Watched,
                None,
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("api.example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.label, Label::Watched);
    }

    #[test]
    fn protocol_constraint_matches_only_target_protocol() {
        let engine = WatchlistEngine::from_rules([rule(
            1,
            RuleTarget::ExactDomain("example.com".to_string()),
            Label::Watched,
            Some(IpProtocol::Tcp),
        )]);
        assert!(
            engine
                .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
                .is_some()
        );
        assert!(
            engine
                .match_endpoint(&domain_endpoint("example.com", IpProtocol::Udp))
                .is_none()
        );
    }

    #[test]
    fn protocol_constrained_beats_unconstrained_at_same_target() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Trusted,
                None,
            ),
            rule(
                2,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Ignored,
                Some(IpProtocol::Tcp),
            ),
        ]);
        let hit = engine
            .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
            .unwrap();
        assert_eq!(hit.rule_id.get(), 2);
        assert_eq!(hit.label, Label::Ignored);
    }

    #[test]
    fn direction_constraint_matches_only_target_direction() {
        let engine = WatchlistEngine::from_rules([directional_rule(
            1,
            RuleTarget::ExactDomain("example.com".to_string()),
            Label::Watched,
            RuleDirection::Out,
        )]);
        let endpoint = domain_endpoint("example.com", IpProtocol::Tcp);

        assert_eq!(
            engine
                .match_endpoint_direction(&endpoint, TrafficDirection::Upload)
                .unwrap()
                .label,
            Label::Watched
        );
        assert!(
            engine
                .match_endpoint_direction(&endpoint, TrafficDirection::Download)
                .is_none()
        );
    }

    #[test]
    fn direction_constrained_beats_unconstrained_at_same_target() {
        let engine = WatchlistEngine::from_rules([
            rule(
                1,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Trusted,
                None,
            ),
            directional_rule(
                2,
                RuleTarget::ExactDomain("example.com".to_string()),
                Label::Watched,
                RuleDirection::Out,
            ),
        ]);
        let endpoint = domain_endpoint("example.com", IpProtocol::Tcp);

        assert_eq!(
            engine
                .match_endpoint_direction(&endpoint, TrafficDirection::Upload)
                .unwrap()
                .label,
            Label::Watched
        );
        assert_eq!(
            engine
                .match_endpoint_direction(&endpoint, TrafficDirection::Download)
                .unwrap()
                .label,
            Label::Trusted
        );
    }

    #[test]
    fn cidr_prefix_zero_matches_all() {
        let engine = WatchlistEngine::from_rules([rule(
            1,
            parse_target("0.0.0.0/0").unwrap(),
            Label::Trusted,
            None,
        )]);
        assert_eq!(
            engine
                .match_endpoint(&ip_endpoint("8.8.8.8:53", IpProtocol::Udp))
                .unwrap()
                .label,
            Label::Trusted
        );
    }

    #[test]
    fn cidr_normalizes_host_bits() {
        let target = parse_target("10.5.5.5/8").unwrap();
        match target {
            RuleTarget::Cidr { addr, prefix_len } => {
                assert_eq!(addr, "10.0.0.0".parse::<IpAddr>().unwrap());
                assert_eq!(prefix_len, 8);
            }
            _ => panic!("expected CIDR"),
        }
    }

    #[test]
    fn no_match_returns_none() {
        let engine = WatchlistEngine::default();
        assert!(
            engine
                .match_endpoint(&domain_endpoint("example.com", IpProtocol::Tcp))
                .is_none()
        );
    }

    #[test]
    fn protocol_parse_round_trip() {
        assert_eq!(parse_protocol("tcp").unwrap(), IpProtocol::Tcp);
        assert_eq!(parse_protocol("UDP").unwrap(), IpProtocol::Udp);
        assert!(parse_protocol("icmp").is_err());
    }
}
