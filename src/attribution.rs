use crate::packet::{ConnectionKey, IpProtocol, Packet, TrafficDirection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub use crate::dns::parse_response as parse_dns_response;

const DNS_TTL: Duration = Duration::from_secs(300);
const CONNECTION_TTL: Duration = Duration::from_secs(120);
const PENDING_TTL: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_millis(100);
const MAX_PENDING_PAYLOAD: usize = 16 * 1024;
const MAX_DNS_CACHE_ENTRIES: usize = 10_000;
const MAX_CONNECTION_ENTRIES: usize = 50_000;
const MAX_PENDING_PAYLOAD_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EndpointKind {
    Domain,
    Ip,
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AttributionSource {
    HttpHost,
    TlsSni,
    DnsCache,
    ReverseDns,
    RawIp,
    DnsTraffic,
}

impl AttributionSource {
    pub fn storage_key(self) -> &'static str {
        match self {
            Self::HttpHost => "http_host",
            Self::TlsSni => "tls_sni",
            Self::DnsCache => "dns_cache",
            Self::ReverseDns => "reverse_dns",
            Self::RawIp => "raw_ip",
            Self::DnsTraffic => "dns_traffic",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::HttpHost => "HttpHost",
            Self::TlsSni => "TlsSni",
            Self::DnsCache => "DnsCache",
            Self::ReverseDns => "ReverseDns",
            Self::RawIp => "IpAddress",
            Self::DnsTraffic => "DnsTraffic",
        }
    }

    pub fn from_storage_key(value: &str) -> Self {
        match value {
            "http_host" => Self::HttpHost,
            "tls_sni" => Self::TlsSni,
            "dns_cache" => Self::DnsCache,
            "reverse_dns" => Self::ReverseDns,
            "dns_traffic" => Self::DnsTraffic,
            _ => Self::RawIp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub kind: EndpointKind,
    pub name: String,
    pub source: AttributionSource,
    pub protocol: IpProtocol,
}

#[derive(Default)]
pub struct Attributor {
    dns_cache: HashMap<IpAddr, DnsEntry>,
    connections: HashMap<ConnectionKey, ConnectionEntry>,
    pending_payloads: HashMap<ConnectionKey, PendingPayload>,
    last_prune: Option<Instant>,
}

struct DnsEntry {
    hostname: String,
    seen_at: Instant,
}

struct ConnectionEntry {
    endpoint: Endpoint,
    seen_at: Instant,
}

struct PendingPayload {
    payload: Vec<u8>,
    seen_at: Instant,
}

impl Attributor {
    pub fn attribute(&mut self, packet: &Packet<'_>, now: Instant) -> Endpoint {
        self.prune_if_due(now);
        self.observe_dns(packet, now);

        if let Some(endpoint) = dns_traffic_endpoint(packet) {
            return endpoint;
        }

        let connection_key = packet.connection_key();

        if let Some(host) = parse_http_host(packet.payload) {
            let endpoint = attributed_endpoint(host, AttributionSource::HttpHost, packet);
            if let Some(key) = connection_key {
                self.remember_connection(key, endpoint.clone(), now);
            }
            return endpoint;
        }

        if let Some(sni) = parse_tls_sni(packet.payload) {
            let endpoint = attributed_endpoint(sni, AttributionSource::TlsSni, packet);
            if let Some(key) = connection_key {
                self.remember_connection(key, endpoint.clone(), now);
            }
            return endpoint;
        }

        if let Some(key) = connection_key.clone()
            && let Some(endpoint) = self.attribute_pending_payload(packet, key, now)
        {
            return endpoint;
        }

        if let Some(key) = connection_key
            && let Some(entry) = self.connections.get_mut(&key)
        {
            entry.seen_at = now;
            return entry.endpoint.clone();
        }

        if let Some(endpoint) = self.attribute_dns_cache(packet, now) {
            if let Some(key) = packet.connection_key() {
                self.remember_connection(key, endpoint.clone(), now);
            }
            return endpoint;
        }

        raw_ip_endpoint(packet)
    }

    fn remember_connection(&mut self, key: ConnectionKey, endpoint: Endpoint, now: Instant) {
        self.connections.insert(
            key,
            ConnectionEntry {
                endpoint,
                seen_at: now,
            },
        );
    }

    fn attribute_pending_payload(
        &mut self,
        packet: &Packet<'_>,
        key: ConnectionKey,
        now: Instant,
    ) -> Option<Endpoint> {
        if packet.protocol != IpProtocol::Tcp
            || packet.direction != TrafficDirection::Upload
            || packet.payload.is_empty()
        {
            return None;
        }

        let entry = self
            .pending_payloads
            .entry(key.clone())
            .or_insert(PendingPayload {
                payload: Vec::new(),
                seen_at: now,
            });
        entry.seen_at = now;

        let remaining = MAX_PENDING_PAYLOAD.saturating_sub(entry.payload.len());
        entry
            .payload
            .extend_from_slice(&packet.payload[..packet.payload.len().min(remaining)]);

        let endpoint = parse_http_host(&entry.payload)
            .map(|host| attributed_endpoint(host, AttributionSource::HttpHost, packet))
            .or_else(|| {
                parse_tls_sni(&entry.payload)
                    .map(|sni| attributed_endpoint(sni, AttributionSource::TlsSni, packet))
            });

        if let Some(endpoint) = endpoint {
            self.pending_payloads.remove(&key);
            self.remember_connection(key, endpoint.clone(), now);
            return Some(endpoint);
        }

        if entry.payload.len() >= MAX_PENDING_PAYLOAD {
            self.pending_payloads.remove(&key);
        }

        None
    }

    fn observe_dns(&mut self, packet: &Packet<'_>, now: Instant) {
        if packet.protocol != IpProtocol::Udp
            || !matches!(packet.source_port, Some(53))
            || packet.payload.len() < 12
        {
            return;
        }

        for (addr, hostname) in parse_dns_response(packet.payload) {
            let Some(hostname) = normalize_hostname(&hostname) else {
                continue;
            };
            if !self.dns_cache.contains_key(&addr) && self.dns_cache.len() >= MAX_DNS_CACHE_ENTRIES
            {
                self.evict_oldest_dns_entry();
            }
            self.dns_cache.insert(
                addr,
                DnsEntry {
                    hostname,
                    seen_at: now,
                },
            );
        }
    }

    fn attribute_dns_cache(&mut self, packet: &Packet<'_>, now: Instant) -> Option<Endpoint> {
        let addr = remote_addr(packet);
        let entry = self.dns_cache.get_mut(&addr)?;
        entry.seen_at = now;
        Some(domain_endpoint(
            entry.hostname.clone(),
            AttributionSource::DnsCache,
            packet.protocol,
        ))
    }

    fn prune(&mut self, now: Instant) {
        self.dns_cache
            .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= DNS_TTL);
        self.connections
            .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= CONNECTION_TTL);
        self.pending_payloads
            .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= PENDING_TTL);
        self.cap_maps();
    }

    fn prune_if_due(&mut self, now: Instant) {
        if self
            .last_prune
            .is_some_and(|last_prune| now.saturating_duration_since(last_prune) < PRUNE_INTERVAL)
        {
            return;
        }

        self.prune(now);
        self.last_prune = Some(now);
    }

    fn cap_maps(&mut self) {
        while self.dns_cache.len() > MAX_DNS_CACHE_ENTRIES {
            self.evict_oldest_dns_entry();
        }
        while self.connections.len() > MAX_CONNECTION_ENTRIES {
            self.evict_oldest_connection_entry();
        }
        while self.pending_payloads.len() > MAX_PENDING_PAYLOAD_ENTRIES {
            self.evict_oldest_pending_payload();
        }
    }

    fn evict_oldest_dns_entry(&mut self) {
        if let Some(addr) = self
            .dns_cache
            .iter()
            .min_by_key(|(_, entry)| entry.seen_at)
            .map(|(addr, _)| *addr)
        {
            self.dns_cache.remove(&addr);
        }
    }

    fn evict_oldest_connection_entry(&mut self) {
        if let Some(key) = self
            .connections
            .iter()
            .min_by_key(|(_, entry)| entry.seen_at)
            .map(|(key, _)| key.clone())
        {
            self.connections.remove(&key);
        }
    }

    fn evict_oldest_pending_payload(&mut self) {
        if let Some(key) = self
            .pending_payloads
            .iter()
            .min_by_key(|(_, entry)| entry.seen_at)
            .map(|(key, _)| key.clone())
        {
            self.pending_payloads.remove(&key);
        }
    }
}

fn domain_endpoint(name: String, source: AttributionSource, protocol: IpProtocol) -> Endpoint {
    Endpoint {
        kind: EndpointKind::Domain,
        name,
        source,
        protocol,
    }
}

fn attributed_endpoint(host: String, source: AttributionSource, packet: &Packet<'_>) -> Endpoint {
    if let Ok(addr) = host.parse::<IpAddr>() {
        let (_, port) = packet.remote_socket();
        return Endpoint {
            kind: EndpointKind::Ip,
            name: port
                .map(|port| SocketAddr::new(addr, port).to_string())
                .unwrap_or_else(|| addr.to_string()),
            source,
            protocol: packet.protocol,
        };
    }
    domain_endpoint(host, source, packet.protocol)
}

fn dns_traffic_endpoint(packet: &Packet<'_>) -> Option<Endpoint> {
    if packet.protocol == IpProtocol::Udp
        && (packet.source_port == Some(53) || packet.destination_port == Some(53))
    {
        return Some(Endpoint {
            kind: EndpointKind::Dns,
            name: "dns".to_string(),
            source: AttributionSource::DnsTraffic,
            protocol: packet.protocol,
        });
    }

    None
}

fn raw_ip_endpoint(packet: &Packet<'_>) -> Endpoint {
    let (addr, port) = packet.remote_socket();

    Endpoint {
        kind: EndpointKind::Ip,
        name: port
            .map(|port| SocketAddr::new(addr, port).to_string())
            .unwrap_or_else(|| addr.to_string()),
        source: AttributionSource::RawIp,
        protocol: packet.protocol,
    }
}

fn remote_addr(packet: &Packet<'_>) -> IpAddr {
    packet.remote_socket().0
}

pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    if !payload.starts_with(b"GET ")
        && !payload.starts_with(b"POST ")
        && !payload.starts_with(b"PUT ")
        && !payload.starts_with(b"DELETE ")
        && !payload.starts_with(b"HEAD ")
        && !payload.starts_with(b"OPTIONS ")
        && !payload.starts_with(b"PATCH ")
    {
        return None;
    }

    let headers = std::str::from_utf8(payload).ok()?;
    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            let host = value.trim().trim_end_matches('.');
            if let Some(host) = normalize_hostname(host) {
                return Some(host);
            }
        }
    }

    None
}

pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 22 {
        return None;
    }

    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if payload.len() < 5 + record_len || payload[5] != 1 {
        return None;
    }

    let mut offset = 9;
    offset += 2;
    offset += 32;
    let session_len = usize::from(*payload.get(offset)?);
    offset += 1 + session_len;
    let cipher_len = usize::from(u16::from_be_bytes([
        *payload.get(offset)?,
        *payload.get(offset + 1)?,
    ]));
    offset += 2 + cipher_len;
    let compression_len = usize::from(*payload.get(offset)?);
    offset += 1 + compression_len;
    let extensions_len = usize::from(u16::from_be_bytes([
        *payload.get(offset)?,
        *payload.get(offset + 1)?,
    ]));
    offset += 2;
    let extensions_end = offset.checked_add(extensions_len)?;

    while offset + 4 <= extensions_end && offset + 4 <= payload.len() {
        let extension_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([
            payload[offset + 2],
            payload[offset + 3],
        ]));
        offset += 4;
        let extension_end = offset.checked_add(extension_len)?;
        if extension_end > payload.len() {
            return None;
        }

        if extension_type == 0 {
            return parse_sni_extension(&payload[offset..extension_end]);
        }

        offset = extension_end;
    }

    None
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }

    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let mut offset: usize = 2;
    let end = offset.checked_add(list_len)?;

    while offset + 3 <= end && offset + 3 <= data.len() {
        let name_type = data[offset];
        let name_len = usize::from(u16::from_be_bytes([data[offset + 1], data[offset + 2]]));
        offset += 3;
        let name_end = offset.checked_add(name_len)?;
        if name_end > data.len() {
            return None;
        }
        if name_type == 0 {
            let name = std::str::from_utf8(&data[offset..name_end]).ok()?;
            return normalize_hostname(name);
        }
        offset = name_end;
    }

    None
}

fn normalize_hostname(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    let value = strip_http_host_port(value);
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return None;
    }

    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return None;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return None;
        }
    }

    if value.bytes().all(|b| b.is_ascii_digit() || b == b'.') && value.parse::<Ipv4Addr>().is_err()
    {
        return None;
    }

    Some(value.to_ascii_lowercase())
}

fn strip_http_host_port(value: &str) -> &str {
    if value.starts_with('[') {
        return value;
    }

    match value.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            host
        }
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::Instant;

    #[test]
    fn parses_http_host_header() {
        let payload = b"GET / HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: test\r\n\r\n";

        assert_eq!(parse_http_host(payload).as_deref(), Some("example.com"));
    }

    #[test]
    fn rejects_numeric_host_header_that_is_not_valid_ipv4() {
        let payload = b"GET / HTTP/1.1\r\nHost: 192.168.19\r\nUser-Agent: test\r\n\r\n";

        assert_eq!(parse_http_host(payload), None);
    }

    #[test]
    fn attributes_ipv4_http_host_as_ip_endpoint_with_packet_port() {
        let payload = b"GET / HTTP/1.1\r\nHost: 192.168.19.117\r\nUser-Agent: t\r\n\r\n";
        let packet = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([192, 168, 19, 117]),
            source_port: Some(49152),
            destination_port: Some(8080),
            direction: TrafficDirection::Upload,
            byte_len: payload.len() as u64,
            payload,
        };

        let endpoint = Attributor::default().attribute(&packet, Instant::now());

        assert_eq!(endpoint.kind, EndpointKind::Ip);
        assert_eq!(endpoint.name, "192.168.19.117:8080");
        assert_eq!(endpoint.source, AttributionSource::HttpHost);
    }

    #[test]
    fn invalid_ipv4_host_falls_back_to_raw_ip_attribution() {
        let payload = b"GET / HTTP/1.1\r\nHost: 192.168.19\r\nUser-Agent: t\r\n\r\n";
        let packet = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([10, 0, 0, 5]),
            source_port: Some(49152),
            destination_port: Some(8080),
            direction: TrafficDirection::Upload,
            byte_len: payload.len() as u64,
            payload,
        };

        let endpoint = Attributor::default().attribute(&packet, Instant::now());

        assert_eq!(endpoint.kind, EndpointKind::Ip);
        assert_eq!(endpoint.name, "10.0.0.5:8080");
        assert_eq!(endpoint.source, AttributionSource::RawIp);
    }

    #[test]
    fn parses_dns_a_answer() {
        let response = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184,
            216, 34,
        ];

        assert_eq!(
            parse_dns_response(&response),
            vec![(IpAddr::from([93, 184, 216, 34]), "example.com".to_string())]
        );
    }

    #[test]
    fn dns_cache_attributes_regular_traffic_before_raw_ip() {
        let mut attributor = Attributor::default();
        let now = Instant::now();
        let dns_response = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184,
            216, 34,
        ];
        let dns_packet = Packet {
            protocol: IpProtocol::Udp,
            source: IpAddr::from([1, 1, 1, 1]),
            destination: IpAddr::from([192, 168, 1, 10]),
            source_port: Some(53),
            destination_port: Some(50000),
            direction: TrafficDirection::Download,
            byte_len: dns_response.len() as u64,
            payload: &dns_response,
        };
        let web_packet = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 34]),
            source_port: Some(49152),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };

        assert_eq!(
            attributor.attribute(&dns_packet, now).source,
            AttributionSource::DnsTraffic
        );
        assert_eq!(
            attributor
                .attribute(&web_packet, now + Duration::from_secs(1))
                .source,
            AttributionSource::DnsCache
        );
        assert_eq!(
            attributor
                .attribute(&web_packet, now + Duration::from_secs(1))
                .name,
            "example.com"
        );
    }

    #[test]
    fn attributes_split_tls_sni_across_tcp_payloads() {
        let client_hello = tls_client_hello("split.example.com");
        let split_at = 32;
        let mut attributor = Attributor::default();
        let now = Instant::now();

        let first = tcp_packet(&client_hello[..split_at], TrafficDirection::Upload);
        let second = tcp_packet(&client_hello[split_at..], TrafficDirection::Upload);
        let response = tcp_packet(b"", TrafficDirection::Download);

        assert_eq!(attributor.attribute(&first, now).kind, EndpointKind::Ip);

        let endpoint = attributor.attribute(&second, now + Duration::from_secs(1));
        assert_eq!(endpoint.kind, EndpointKind::Domain);
        assert_eq!(endpoint.name, "split.example.com");
        assert_eq!(endpoint.source, AttributionSource::TlsSni);

        let endpoint = attributor.attribute(&response, now + Duration::from_secs(2));
        assert_eq!(endpoint.kind, EndpointKind::Domain);
        assert_eq!(endpoint.name, "split.example.com");
    }

    fn tcp_packet(payload: &[u8], direction: TrafficDirection) -> Packet<'_> {
        match direction {
            TrafficDirection::Upload => Packet {
                protocol: IpProtocol::Tcp,
                source: IpAddr::from([192, 168, 1, 10]),
                destination: IpAddr::from([93, 184, 216, 34]),
                source_port: Some(49152),
                destination_port: Some(443),
                direction,
                byte_len: payload.len() as u64,
                payload,
            },
            TrafficDirection::Download => Packet {
                protocol: IpProtocol::Tcp,
                source: IpAddr::from([93, 184, 216, 34]),
                destination: IpAddr::from([192, 168, 1, 10]),
                source_port: Some(443),
                destination_port: Some(49152),
                direction,
                byte_len: payload.len() as u64,
                payload,
            },
        }
    }

    fn tls_client_hello(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(1);
        let body_len = body.len() as u32;
        handshake.extend_from_slice(&[
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(22);
        record.extend_from_slice(&[0x03, 0x03]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }
}
