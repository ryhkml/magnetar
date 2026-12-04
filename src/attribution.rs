use crate::packet::{ConnectionKey, IpProtocol, Packet, TrafficDirection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub use crate::dns::parse_response as parse_dns_response;

const DNS_TTL: Duration = Duration::from_secs(300);
const CONNECTION_TTL: Duration = Duration::from_secs(120);
const PENDING_TTL: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_millis(100);
const MAX_PENDING_PAYLOAD: usize = 8 * 1024;
const MAX_DNS_CACHE_ENTRIES: usize = 10_000;
const DNS_CACHE_EVICTION_BATCH: usize = 512;
const MAX_CONNECTION_ENTRIES: usize = 50_000;
const MAX_PENDING_PAYLOAD_ENTRIES: usize = 2_000;
const PENDING_CAP_LOG_INTERVAL: Duration = Duration::from_secs(60);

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
    quic_crypto: HashMap<ConnectionKey, QuicCrypto>,
    pending_payload_cap_hits: u64,
    last_pending_cap_log: Option<Instant>,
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
    /// Set once the cap is hit without finding a host, so the connection stops re-buffering.
    gave_up: bool,
}

/// Reassembled TLS handshake bytes from QUIC Initial packets of one connection.
struct QuicCrypto {
    data: Vec<u8>,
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

        if packet.protocol == IpProtocol::Tcp && packet.direction == TrafficDirection::Upload {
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
        }

        if let Some(key) = connection_key.clone()
            && let Some(endpoint) = self.attribute_quic(packet, key, now)
        {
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

        let endpoint = raw_ip_endpoint(packet);
        if let Some(key) = packet.connection_key() {
            self.remember_connection(key, endpoint.clone(), now);
        }
        endpoint
    }

    pub fn forget_connections_for_endpoints(&mut self, endpoints: &HashSet<Endpoint>) {
        self.connections
            .retain(|_, entry| !endpoints.contains(&entry.endpoint));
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

    /// Read the SNI from a QUIC client Initial packet.
    ///
    /// Initial packets carry their ClientHello protected with keys derived from the packet's
    /// destination connection ID, so the name is readable without session keys (RFC 9001
    /// section 5.2). A ClientHello can span several Initial packets, so the handshake stream
    /// is reassembled per connection; bytes counted before the name is readable stay on the
    /// IP row, matching the forward-only attribution policy.
    fn attribute_quic(
        &mut self,
        packet: &Packet<'_>,
        key: ConnectionKey,
        now: Instant,
    ) -> Option<Endpoint> {
        if packet.protocol != IpProtocol::Udp || packet.direction != TrafficDirection::Upload {
            return None;
        }

        let chunk = crate::quic::parse_initial_crypto(packet.payload)?;
        let entry = self.quic_crypto.entry(key.clone()).or_insert(QuicCrypto {
            data: Vec::new(),
            seen_at: now,
        });
        entry.seen_at = now;

        let start = usize::try_from(chunk.offset).ok()?;
        if start == 0 {
            entry.data.clear();
        } else if start != entry.data.len() {
            // A gap or a retransmission of bytes already held; wait for the next Initial.
            return None;
        }
        if entry.data.len() + chunk.data.len() > MAX_PENDING_PAYLOAD {
            entry.data.clear();
            return None;
        }
        entry.data.extend_from_slice(&chunk.data);

        let host = parse_client_hello_message(&entry.data)?;
        let endpoint = attributed_endpoint(host, AttributionSource::TlsSni, packet);
        self.quic_crypto.remove(&key);
        self.remember_connection(key, endpoint.clone(), now);
        Some(endpoint)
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
                gave_up: false,
            });
        entry.seen_at = now;
        if entry.gave_up {
            return None;
        }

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
            // Give up on this connection rather than dropping the entry.
            // Dropping it let the next packet start a fresh 8 KB accumulation and repeat
            // that for the life of a long upload, re-scanning the buffer every time; the
            // marker costs nothing and the TTL or the cap still reclaims it.
            entry.gave_up = true;
            entry.payload = Vec::new();
        }

        None
    }

    fn observe_dns(&mut self, packet: &Packet<'_>, now: Instant) {
        if packet.protocol != IpProtocol::Udp
            || packet.direction != TrafficDirection::Download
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
                evict_oldest_entries(
                    &mut self.dns_cache,
                    MAX_DNS_CACHE_ENTRIES.saturating_sub(DNS_CACHE_EVICTION_BATCH),
                    |e| e.seen_at,
                );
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
        self.quic_crypto
            .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= PENDING_TTL);
        self.cap_maps();
        self.maybe_log_pending_cap_hits(now);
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
        evict_oldest_entries(&mut self.dns_cache, MAX_DNS_CACHE_ENTRIES, |e| e.seen_at);
        evict_oldest_entries(&mut self.connections, MAX_CONNECTION_ENTRIES, |e| e.seen_at);
        let pending_excess = self
            .pending_payloads
            .len()
            .saturating_sub(MAX_PENDING_PAYLOAD_ENTRIES);
        if pending_excess > 0 {
            self.pending_payload_cap_hits = self
                .pending_payload_cap_hits
                .saturating_add(pending_excess as u64);
        }
        evict_oldest_entries(
            &mut self.pending_payloads,
            MAX_PENDING_PAYLOAD_ENTRIES,
            |e| e.seen_at,
        );
        evict_oldest_entries(&mut self.quic_crypto, MAX_PENDING_PAYLOAD_ENTRIES, |e| {
            e.seen_at
        });
    }

    fn maybe_log_pending_cap_hits(&mut self, now: Instant) {
        if self.pending_payload_cap_hits == 0 {
            return;
        }
        let due = self
            .last_pending_cap_log
            .is_none_or(|last| now.saturating_duration_since(last) >= PENDING_CAP_LOG_INTERVAL);
        if !due {
            return;
        }
        eprintln!(
            "info: pending-payload cap evicted {} entries since last log",
            self.pending_payload_cap_hits
        );
        self.pending_payload_cap_hits = 0;
        self.last_pending_cap_log = Some(now);
    }
}

pub(crate) fn evict_oldest_entries<K, V>(
    map: &mut HashMap<K, V>,
    target_len: usize,
    seen_at: impl Fn(&V) -> Instant,
) where
    K: Clone + Eq + std::hash::Hash,
{
    if map.len() <= target_len {
        return;
    }
    let excess = map.len() - target_len;
    let mut victims: Vec<(K, Instant)> = map.iter().map(|(k, v)| (k.clone(), seen_at(v))).collect();
    if excess < victims.len() {
        victims.select_nth_unstable_by_key(excess, |(_, t)| *t);
    }
    for (key, _) in victims.iter().take(excess) {
        map.remove(key);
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

pub(crate) fn match_http_method(payload: &[u8]) -> Option<&'static str> {
    [
        ("GET", b"GET ".as_slice()),
        ("POST", b"POST ".as_slice()),
        ("PUT", b"PUT ".as_slice()),
        ("DELETE", b"DELETE ".as_slice()),
        ("HEAD", b"HEAD ".as_slice()),
        ("OPTIONS", b"OPTIONS ".as_slice()),
        ("PATCH", b"PATCH ".as_slice()),
    ]
    .into_iter()
    .find_map(|(method, prefix)| payload.starts_with(prefix).then_some(method))
}

pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    match_http_method(payload)?;

    // Decode only the header block.
    // A POST/PUT/PATCH body shares the first segment often enough, and one non-UTF-8 byte in
    // it used to discard the whole request, losing the Host for the rest of the connection.
    let headers = std::str::from_utf8(http_header_block(payload)).ok()?;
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

/// The bytes up to the blank line that ends an HTTP request head, or all of them when the
/// head is still incomplete.
pub fn http_header_block(payload: &[u8]) -> &[u8] {
    payload
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|end| &payload[..end])
        .unwrap_or(payload)
}

pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    let header = payload.get(..5)?;
    if header[0] != 22 {
        return None;
    }

    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    parse_client_hello_message(payload.get(5..5usize.checked_add(record_len)?)?)
}

/// Read the SNI from a TLS `ClientHello` handshake message, as carried in a TLS record or a QUIC
/// CRYPTO frame.
///
/// QUIC drops the TLS record layer, so its stream starts with the handshake message itself
/// (RFC 9001 section 4.1.1).
fn parse_client_hello_message(crypto: &[u8]) -> Option<String> {
    if crypto.first() != Some(&1) {
        return None;
    }
    let body_len = (usize::from(*crypto.get(1)?) << 16)
        | (usize::from(*crypto.get(2)?) << 8)
        | usize::from(*crypto.get(3)?);

    parse_client_hello_body(crypto.get(4..4usize.checked_add(body_len)?)?)
}

/// Parse a ClientHello body, positioned after the handshake type and length.
fn parse_client_hello_body(body: &[u8]) -> Option<String> {
    let mut offset = 2;
    offset += 32;
    let session_len = usize::from(*body.get(offset)?);
    offset += 1 + session_len;
    let cipher_len = usize::from(u16::from_be_bytes([
        *body.get(offset)?,
        *body.get(offset + 1)?,
    ]));
    offset += 2 + cipher_len;
    let compression_len = usize::from(*body.get(offset)?);
    offset += 1 + compression_len;
    let extensions_len = usize::from(u16::from_be_bytes([
        *body.get(offset)?,
        *body.get(offset + 1)?,
    ]));
    offset += 2;
    let extensions_end = offset.checked_add(extensions_len)?;

    while offset + 4 <= extensions_end && offset + 4 <= body.len() {
        let extension_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
        offset += 4;
        let extension_end = offset.checked_add(extension_len)?;
        if extension_end > body.len() {
            return None;
        }

        if extension_type == 0 {
            return parse_sni_extension(&body[offset..extension_end]);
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
    use std::time::{Duration, Instant};

    #[test]
    fn evict_oldest_entries_drops_only_the_oldest_excess() {
        let mut map: HashMap<u32, Instant> = HashMap::new();
        let base = Instant::now();
        for i in 0..60_000u32 {
            map.insert(i, base + Duration::from_millis(u64::from(i)));
        }
        evict_oldest_entries(&mut map, 50_000, |seen_at| *seen_at);

        assert_eq!(map.len(), 50_000);
        for i in 0..10_000u32 {
            assert!(!map.contains_key(&i), "oldest entry {i} should be evicted");
        }
        for i in 10_000..60_000u32 {
            assert!(map.contains_key(&i), "newer entry {i} should be kept");
        }
    }

    #[test]
    fn prunes_stale_connections_after_ttl() {
        let mut attributor = Attributor::default();
        let start = Instant::now();
        let first = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 34]),
            source_port: Some(49152),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };
        attributor.attribute(&first, start);
        assert_eq!(attributor.connections.len(), 1);

        let second = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 35]),
            source_port: Some(49153),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };
        attributor.attribute(&second, start + CONNECTION_TTL + PRUNE_INTERVAL);
        assert_eq!(attributor.connections.len(), 1);
    }

    #[test]
    fn forget_connections_drops_only_matching_endpoint_entries() {
        let mut attributor = Attributor::default();
        let now = Instant::now();
        let first = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 34]),
            source_port: Some(49152),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };
        let second = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 35]),
            source_port: Some(49153),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };
        let first_endpoint = attributor.attribute(&first, now);
        attributor.attribute(&second, now);
        assert_eq!(attributor.connections.len(), 2);

        attributor.forget_connections_for_endpoints(&HashSet::from([first_endpoint]));
        assert_eq!(attributor.connections.len(), 1);
    }

    #[test]
    fn observe_dns_evicts_a_batch_when_cache_is_full() {
        let mut attributor = Attributor::default();
        let base = Instant::now();
        for i in 0..u32::try_from(MAX_DNS_CACHE_ENTRIES).unwrap() {
            attributor.dns_cache.insert(
                IpAddr::from(Ipv4Addr::from(0x0a00_0000 + i)),
                DnsEntry {
                    hostname: format!("host{i}.example.com"),
                    seen_at: base + Duration::from_micros(u64::from(i)),
                },
            );
        }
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

        attributor.attribute(&dns_packet, base + Duration::from_secs(1));

        assert_eq!(
            attributor.dns_cache.len(),
            MAX_DNS_CACHE_ENTRIES - DNS_CACHE_EVICTION_BATCH + 1
        );
        assert!(
            attributor
                .dns_cache
                .contains_key(&IpAddr::from([93, 184, 216, 34]))
        );
    }

    #[test]
    fn observe_dns_ignores_upload_packets() {
        let mut attributor = Attributor::default();
        let dns_response = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184,
            216, 34,
        ];
        let dns_packet = Packet {
            protocol: IpProtocol::Udp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([1, 1, 1, 1]),
            source_port: Some(53),
            destination_port: Some(50000),
            direction: TrafficDirection::Upload,
            byte_len: dns_response.len() as u64,
            payload: &dns_response,
        };

        attributor.attribute(&dns_packet, Instant::now());

        assert!(attributor.dns_cache.is_empty());
    }

    #[test]
    fn pending_payload_cap_evicts_oldest_and_records_hits() {
        let mut attributor = Attributor::default();
        let base = Instant::now();
        let payload: &[u8] = b"garbage-not-http-or-tls";

        for i in 0..3_000u16 {
            let now = base + Duration::from_micros(u64::from(i) * 10);
            let packet = Packet {
                protocol: IpProtocol::Tcp,
                source: IpAddr::from([192, 168, 1, 10]),
                destination: IpAddr::from([93, 184, 216, 34]),
                source_port: Some(40_000u16.wrapping_add(i)),
                destination_port: Some(443),
                direction: TrafficDirection::Upload,
                byte_len: payload.len() as u64,
                payload,
            };
            attributor.attribute(&packet, now);
        }
        assert_eq!(attributor.pending_payloads.len(), 3_000);
        assert_eq!(attributor.pending_payload_cap_hits, 0);

        // Engage the log throttle so the eviction counter stays observable in this test.
        attributor.last_pending_cap_log = Some(base);
        let trigger_now = base + PRUNE_INTERVAL + Duration::from_millis(1);
        let trigger = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([192, 168, 1, 10]),
            destination: IpAddr::from([93, 184, 216, 35]),
            source_port: Some(50_000),
            destination_port: Some(443),
            direction: TrafficDirection::Upload,
            byte_len: 0,
            payload: b"",
        };
        attributor.attribute(&trigger, trigger_now);

        assert_eq!(
            attributor.pending_payloads.len(),
            MAX_PENDING_PAYLOAD_ENTRIES
        );
        assert_eq!(attributor.pending_payload_cap_hits, 1_000);

        for i in 0..1_000u16 {
            let key = ConnectionKey {
                protocol: IpProtocol::Tcp,
                local_addr: IpAddr::from([192, 168, 1, 10]),
                local_port: 40_000 + i,
                remote_addr: IpAddr::from([93, 184, 216, 34]),
                remote_port: 443,
            };
            assert!(
                !attributor.pending_payloads.contains_key(&key),
                "oldest pending payload {i} should be evicted"
            );
        }
    }

    #[test]
    fn evict_oldest_entries_is_a_noop_when_under_target() {
        let mut map: HashMap<u32, Instant> = HashMap::new();
        let base = Instant::now();
        for i in 0..10u32 {
            map.insert(i, base + Duration::from_millis(u64::from(i)));
        }
        evict_oldest_entries(&mut map, 50, |seen_at| *seen_at);
        assert_eq!(map.len(), 10);
    }

    #[test]
    fn http_host_survives_a_non_utf8_request_body() {
        let mut request =
            b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n".to_vec();
        request.extend_from_slice(&[0xff, 0xfe]);

        assert_eq!(parse_http_host(&request).as_deref(), Some("example.com"));
    }

    #[test]
    fn pending_payload_stops_rebuffering_once_it_gives_up() {
        let mut attributor = Attributor::default();
        let now = Instant::now();
        let chunk = vec![0x41u8; 2 * 1024];
        let packet = tcp_packet(&chunk, TrafficDirection::Upload);
        let key = packet.connection_key().unwrap();

        // Four chunks fill the 8 KB cap without ever yielding a host.
        for _ in 0..4 {
            assert!(
                attributor
                    .attribute_pending_payload(&packet, key.clone(), now)
                    .is_none()
            );
        }
        let entry = attributor.pending_payloads.get(&key).unwrap();
        assert!(
            entry.gave_up,
            "the cap must mark the connection, not drop it"
        );
        assert!(
            entry.payload.is_empty(),
            "the buffer is released on give-up"
        );

        // Further packets must not start a fresh accumulation.
        for _ in 0..4 {
            assert!(
                attributor
                    .attribute_pending_payload(&packet, key.clone(), now)
                    .is_none()
            );
        }
        let entry = attributor.pending_payloads.get(&key).unwrap();
        assert!(entry.gave_up);
        assert!(entry.payload.is_empty());
    }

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

    #[test]
    fn attributes_quic_initial_sni() {
        let client_hello = tls_client_hello("video.example.com");
        let initial = crate::quic::protect_client_initial(1, &[0x83; 8], 0, &client_hello[5..]);
        let mut attributor = Attributor::default();

        let endpoint = attributor.attribute(
            &udp_packet(&initial, TrafficDirection::Upload),
            Instant::now(),
        );

        assert_eq!(endpoint.kind, EndpointKind::Domain);
        assert_eq!(endpoint.name, "video.example.com");
        assert_eq!(endpoint.source, AttributionSource::TlsSni);
        assert_eq!(endpoint.protocol, IpProtocol::Udp);
    }

    #[test]
    fn attributes_quic_sni_split_across_initial_packets() {
        let client_hello = tls_client_hello("split.example.com")[5..].to_vec();
        let split = 16;
        let first = crate::quic::protect_client_initial(1, &[0x11; 8], 0, &client_hello[..split]);
        let second = crate::quic::protect_client_initial(
            1,
            &[0x11; 8],
            split as u64,
            &client_hello[split..],
        );
        let mut attributor = Attributor::default();
        let now = Instant::now();

        let endpoint = attributor.attribute(&udp_packet(&first, TrafficDirection::Upload), now);
        assert_eq!(endpoint.kind, EndpointKind::Ip);

        let endpoint = attributor.attribute(
            &udp_packet(&second, TrafficDirection::Upload),
            now + Duration::from_secs(1),
        );
        assert_eq!(endpoint.kind, EndpointKind::Domain);
        assert_eq!(endpoint.name, "split.example.com");

        let endpoint = attributor.attribute(
            &udp_packet(b"", TrafficDirection::Download),
            now + Duration::from_secs(2),
        );
        assert_eq!(endpoint.kind, EndpointKind::Domain);
        assert_eq!(endpoint.name, "split.example.com");
    }

    #[test]
    fn quic_without_a_readable_sni_stays_on_the_ip_row() {
        let mut attributor = Attributor::default();
        let short_header = [0x40u8, 0x01, 0x02, 0x03];

        let endpoint = attributor.attribute(
            &udp_packet(&short_header, TrafficDirection::Upload),
            Instant::now(),
        );

        assert_eq!(endpoint.kind, EndpointKind::Ip);
        assert_eq!(endpoint.source, AttributionSource::RawIp);
    }

    #[test]
    fn parse_tls_sni_rejects_short_and_truncated_records_without_panicking() {
        assert_eq!(parse_tls_sni(&[22, 3, 1, 0, 0]), None);
        assert_eq!(parse_tls_sni(&[22, 3, 1, 0, 1, 1]), None);
        assert_eq!(parse_tls_sni(&[22, 3, 1, 0, 3, 1, 0, 0]), None);
        assert_eq!(parse_tls_sni(&[22, 3, 1, 0, 4, 1, 0, 0, 50]), None);
    }

    #[test]
    fn parse_tls_sni_ignores_trailing_bytes_past_record_length() {
        let mut record = tls_client_hello("first.example.com");
        let extra = tls_client_hello("second.example.com");
        record.extend_from_slice(&extra);
        assert_eq!(parse_tls_sni(&record).as_deref(), Some("first.example.com"));

        let mut short_record = vec![22, 3, 1, 0, 4, 1, 0, 0, 0];
        short_record.extend_from_slice(&extra[9..]);
        assert_eq!(parse_tls_sni(&short_record), None);
    }

    #[test]
    fn download_packets_cannot_spoof_http_or_tls_attribution() {
        let mut attributor = Attributor::default();
        let now = Instant::now();
        let real_hello = tls_client_hello("real.example.com");
        let initial = tcp_packet(&real_hello, TrafficDirection::Upload);
        assert_eq!(attributor.attribute(&initial, now).name, "real.example.com");

        let spoof_http = tcp_packet(
            b"GET / HTTP/1.1\r\nHost: trusted.example\r\n\r\n",
            TrafficDirection::Download,
        );
        assert_eq!(
            attributor
                .attribute(&spoof_http, now + Duration::from_secs(1))
                .name,
            "real.example.com"
        );

        let spoof_hello = tls_client_hello("spoof.example");
        let spoof_tls = tcp_packet(&spoof_hello, TrafficDirection::Download);
        assert_eq!(
            attributor
                .attribute(&spoof_tls, now + Duration::from_secs(2))
                .name,
            "real.example.com"
        );

        let udp_hello = tls_client_hello("udp.example");
        let udp_spoof = udp_packet(&udp_hello, TrafficDirection::Upload);
        assert_eq!(
            attributor
                .attribute(&udp_spoof, now + Duration::from_secs(3))
                .source,
            AttributionSource::RawIp
        );
    }

    fn udp_packet(payload: &[u8], direction: TrafficDirection) -> Packet<'_> {
        match direction {
            TrafficDirection::Upload => Packet {
                protocol: IpProtocol::Udp,
                source: IpAddr::from([192, 168, 1, 10]),
                destination: IpAddr::from([93, 184, 216, 34]),
                source_port: Some(52000),
                destination_port: Some(443),
                direction,
                byte_len: payload.len() as u64,
                payload,
            },
            TrafficDirection::Download => Packet {
                protocol: IpProtocol::Udp,
                source: IpAddr::from([93, 184, 216, 34]),
                destination: IpAddr::from([192, 168, 1, 10]),
                source_port: Some(443),
                destination_port: Some(52000),
                direction,
                byte_len: payload.len() as u64,
                payload,
            },
        }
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
