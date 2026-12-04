use crate::capture::{LinkLayer, PacketDirection};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpProtocol {
    Tcp,
    Udp,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrafficDirection {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub protocol: IpProtocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone)]
pub struct Packet<'a> {
    pub protocol: IpProtocol,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub direction: TrafficDirection,
    pub byte_len: u64,
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    #[must_use]
    pub fn parse(
        packet: &'a [u8],
        direction: PacketDirection,
        link_layer: LinkLayer,
    ) -> Option<Self> {
        match link_layer {
            LinkLayer::Ethernet => {
                let (ethertype, payload) = ethernet_payload(packet)?;

                match ethertype {
                    0x0800 => parse_ipv4(payload, direction),
                    0x86dd => parse_ipv6(payload, direction),
                    _ => None,
                }
            }
            LinkLayer::RawIp => parse_raw_ip(packet, direction),
        }
    }

    #[must_use]
    pub fn connection_key(&self) -> Option<ConnectionKey> {
        let source_port = self.source_port?;
        let destination_port = self.destination_port?;

        let (local_addr, local_port, remote_addr, remote_port) = match self.direction {
            TrafficDirection::Upload => {
                (self.source, source_port, self.destination, destination_port)
            }
            TrafficDirection::Download => {
                (self.destination, destination_port, self.source, source_port)
            }
        };

        Some(ConnectionKey {
            protocol: self.protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        })
    }

    #[must_use]
    pub fn remote_socket(&self) -> (IpAddr, Option<u16>) {
        match self.direction {
            TrafficDirection::Upload => (self.destination, self.destination_port),
            TrafficDirection::Download => (self.source, self.source_port),
        }
    }
}

fn parse_raw_ip(packet: &[u8], direction: PacketDirection) -> Option<Packet<'_>> {
    match packet.first()? >> 4 {
        4 => parse_ipv4(packet, direction),
        6 => parse_ipv6(packet, direction),
        _ => None,
    }
}

fn ethernet_payload(mut frame: &[u8]) -> Option<(u16, &[u8])> {
    if frame.len() < 14 {
        return None;
    }

    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    frame = &frame[14..];

    while matches!(ethertype, 0x8100 | 0x88a8) {
        if frame.len() < 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[2], frame[3]]);
        frame = &frame[4..];
    }

    Some((ethertype, frame))
}

fn parse_ipv4(packet: &[u8], direction: PacketDirection) -> Option<Packet<'_>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || packet.len() < total_len || total_len < header_len {
        return None;
    }

    // Only the first fragment carries a transport header.
    // In a later fragment those bytes are payload, so parsing them yields invented ports and
    // an endpoint named after them; count the bytes but claim no ports.
    let is_first_fragment = u16::from_be_bytes([packet[6], packet[7]]).trailing_zeros() >= 13;
    let protocol = match packet[9] {
        6 if is_first_fragment => IpProtocol::Tcp,
        17 if is_first_fragment => IpProtocol::Udp,
        other => IpProtocol::Other(other),
    };
    let source = IpAddr::from([packet[12], packet[13], packet[14], packet[15]]);
    let destination = IpAddr::from([packet[16], packet[17], packet[18], packet[19]]);
    let transport = &packet[header_len..total_len];

    build_packet(
        protocol,
        source,
        destination,
        direction,
        total_len as u64,
        transport,
    )
}

fn parse_ipv6(packet: &[u8], direction: PacketDirection) -> Option<Packet<'_>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40 + payload_len;
    if packet.len() < total_len {
        return None;
    }

    let (next_header, transport_offset) = walk_ipv6_extensions(&packet[..total_len]);
    let protocol = match next_header {
        6 => IpProtocol::Tcp,
        17 => IpProtocol::Udp,
        other => IpProtocol::Other(other),
    };
    let mut source = [0; 16];
    source.copy_from_slice(&packet[8..24]);
    let mut destination = [0; 16];
    destination.copy_from_slice(&packet[24..40]);
    let transport = &packet[transport_offset..total_len];

    build_packet(
        protocol,
        IpAddr::from(source),
        IpAddr::from(destination),
        direction,
        total_len as u64,
        transport,
    )
}

// Walk the IPv6 extension header chain to the transport header.
// Without this, any packet carrying hop-by-hop, routing, destination or fragment options
// classifies as `IpProtocol::Other(ext)` and loses its ports and payload.
// Returns the final next-header value and the offset just past the chain; a truncated or
// over-long chain stops the walk and reports the extension type it stopped on, which keeps
// the bytes counted while claiming no ports.
fn walk_ipv6_extensions(packet: &[u8]) -> (u8, usize) {
    const HOP_BY_HOP: u8 = 0;
    const ROUTING: u8 = 43;
    const FRAGMENT: u8 = 44;
    const DESTINATION_OPTIONS: u8 = 60;
    const MOBILITY: u8 = 135;
    const FRAGMENT_HEADER_LEN: usize = 8;
    const MAX_EXTENSION_HEADERS: usize = 8;

    let mut next_header = packet[6];
    let mut offset = 40;

    for _ in 0..MAX_EXTENSION_HEADERS {
        let length = match next_header {
            // A non-first fragment holds payload, not a transport header, so stop here and
            // let it count as `Other` rather than inventing ports out of the payload.
            FRAGMENT => {
                let Some(fragment_offset) = packet.get(offset + 2..offset + 4) else {
                    return (next_header, offset);
                };
                let fragment_offset =
                    u16::from_be_bytes([fragment_offset[0], fragment_offset[1]]) & 0xfff8;
                if fragment_offset != 0 {
                    return (FRAGMENT, offset);
                }
                FRAGMENT_HEADER_LEN
            }
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS | MOBILITY => match packet.get(offset + 1) {
                Some(units) => (usize::from(*units) + 1) * 8,
                None => return (next_header, offset),
            },
            _ => return (next_header, offset),
        };

        let Some(header) = packet.get(offset) else {
            return (next_header, offset);
        };
        let Some(end) = offset
            .checked_add(length)
            .filter(|end| *end <= packet.len())
        else {
            return (next_header, offset);
        };
        next_header = *header;
        offset = end;
    }

    (next_header, offset)
}

fn build_packet(
    protocol: IpProtocol,
    source: IpAddr,
    destination: IpAddr,
    direction: PacketDirection,
    byte_len: u64,
    transport: &[u8],
) -> Option<Packet<'_>> {
    let (source_port, destination_port, payload) = match protocol {
        IpProtocol::Tcp => parse_tcp(transport)?,
        IpProtocol::Udp => parse_udp(transport)?,
        IpProtocol::Other(_) => (None, None, transport),
    };

    Some(Packet {
        protocol,
        source,
        destination,
        source_port,
        destination_port,
        direction: match direction {
            PacketDirection::Incoming => TrafficDirection::Download,
            PacketDirection::Outgoing => TrafficDirection::Upload,
        },
        byte_len,
        payload,
    })
}

fn parse_tcp(segment: &[u8]) -> Option<(Option<u16>, Option<u16>, &[u8])> {
    if segment.len() < 20 {
        return None;
    }

    let source_port = u16::from_be_bytes([segment[0], segment[1]]);
    let destination_port = u16::from_be_bytes([segment[2], segment[3]]);
    let data_offset = usize::from(segment[12] >> 4) * 4;

    if data_offset < 20 || segment.len() < data_offset {
        return None;
    }

    Some((
        Some(source_port),
        Some(destination_port),
        &segment[data_offset..],
    ))
}

fn parse_udp(datagram: &[u8]) -> Option<(Option<u16>, Option<u16>, &[u8])> {
    if datagram.len() < 8 {
        return None;
    }

    let source_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let destination_port = u16::from_be_bytes([datagram[2], datagram[3]]);

    Some((Some(source_port), Some(destination_port), &datagram[8..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_packet() {
        let frame = ipv4_tcp_frame(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let packet = Packet::parse(&frame, PacketDirection::Outgoing, LinkLayer::Ethernet).unwrap();

        assert_eq!(packet.protocol, IpProtocol::Tcp);
        assert_eq!(packet.source_port, Some(12345));
        assert_eq!(packet.destination_port, Some(80));
        assert_eq!(packet.direction, TrafficDirection::Upload);
        assert_eq!(
            packet.payload,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
    }

    #[test]
    fn maps_incoming_packets_to_download() {
        let frame = ipv4_tcp_frame_with_addrs(
            [93, 184, 216, 34],
            443,
            [192, 168, 1, 2],
            12345,
            b"response",
        );
        let packet = Packet::parse(&frame, PacketDirection::Incoming, LinkLayer::Ethernet).unwrap();

        assert_eq!(packet.direction, TrafficDirection::Download);
        assert_eq!(packet.byte_len, 48);
    }

    #[test]
    fn normalizes_connection_key_for_both_directions() {
        let outgoing_frame =
            ipv4_tcp_frame_with_addrs([192, 168, 1, 2], 12345, [93, 184, 216, 34], 443, b"request");
        let incoming_frame = ipv4_tcp_frame_with_addrs(
            [93, 184, 216, 34],
            443,
            [192, 168, 1, 2],
            12345,
            b"response",
        );
        let outgoing = Packet::parse(
            &outgoing_frame,
            PacketDirection::Outgoing,
            LinkLayer::Ethernet,
        )
        .unwrap();
        let incoming = Packet::parse(
            &incoming_frame,
            PacketDirection::Incoming,
            LinkLayer::Ethernet,
        )
        .unwrap();

        assert_eq!(outgoing.connection_key(), incoming.connection_key());
    }

    #[test]
    fn parses_raw_ipv4_tcp_packet_for_tunnel_interfaces() {
        let frame = ipv4_tcp_frame(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let packet =
            Packet::parse(&frame[14..], PacketDirection::Outgoing, LinkLayer::RawIp).unwrap();

        assert_eq!(packet.protocol, IpProtocol::Tcp);
        assert_eq!(packet.source_port, Some(12345));
        assert_eq!(packet.destination_port, Some(80));
        assert_eq!(packet.direction, TrafficDirection::Upload);
    }

    #[test]
    fn parses_raw_ipv6_udp_packet_for_tunnel_interfaces() {
        let mut packet = vec![0; 40 + 8 + 4];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&12u16.to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[39] = 1;
        let udp = &mut packet[40..];
        udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp[8..].copy_from_slice(b"dns?");

        let parsed = Packet::parse(&packet, PacketDirection::Outgoing, LinkLayer::RawIp).unwrap();

        assert_eq!(parsed.protocol, IpProtocol::Udp);
        assert_eq!(parsed.source_port, Some(12345));
        assert_eq!(parsed.destination_port, Some(53));
        assert_eq!(parsed.byte_len, 52);
    }

    #[test]
    fn later_ipv4_fragments_claim_no_ports() {
        let mut frame = ipv4_tcp_frame(b"payload-bytes-not-a-tcp-header-------");
        // Fragment offset 1 (8 bytes in): these bytes are body, not a transport header.
        frame[14 + 6..14 + 8].copy_from_slice(&0x0001u16.to_be_bytes());

        let packet = Packet::parse(&frame, PacketDirection::Outgoing, LinkLayer::Ethernet).unwrap();

        assert_eq!(packet.protocol, IpProtocol::Other(6));
        assert_eq!(packet.source_port, None);
        assert_eq!(packet.destination_port, None);
        // The bytes still count against the remote address.
        assert_eq!(packet.byte_len, 20 + 20 + 37);
    }

    #[test]
    fn first_ipv4_fragment_still_parses_its_transport_header() {
        let mut frame = ipv4_tcp_frame(b"body");
        // More-fragments flag set, offset 0.
        frame[14 + 6..14 + 8].copy_from_slice(&0x2000u16.to_be_bytes());

        let packet = Packet::parse(&frame, PacketDirection::Outgoing, LinkLayer::Ethernet).unwrap();

        assert_eq!(packet.protocol, IpProtocol::Tcp);
        assert_eq!(packet.destination_port, Some(80));
    }

    #[test]
    fn ipv6_extension_headers_are_walked_to_the_transport_header() {
        // Hop-by-hop (8 bytes) then destination options (16 bytes) then TCP.
        let payload = b"hello";
        let ext_len = 8 + 16;
        let mut packet = vec![0; 40 + ext_len + 20 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(
            &u16::try_from(ext_len + 20 + payload.len())
                .unwrap()
                .to_be_bytes(),
        );
        packet[6] = 0; // hop-by-hop
        packet[7] = 64;
        packet[40] = 60; // next: destination options
        packet[41] = 0; // 8 bytes total
        packet[48] = 6; // next: TCP
        packet[49] = 1; // 16 bytes total
        let tcp = &mut packet[40 + ext_len..];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[20..].copy_from_slice(payload);

        let parsed = Packet::parse(&packet, PacketDirection::Outgoing, LinkLayer::RawIp).unwrap();

        assert_eq!(parsed.protocol, IpProtocol::Tcp);
        assert_eq!(parsed.source_port, Some(40000));
        assert_eq!(parsed.destination_port, Some(443));
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn later_ipv6_fragments_claim_no_ports() {
        let mut packet = vec![0; 40 + 8 + 20];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(8u16 + 20).to_be_bytes());
        packet[6] = 44; // fragment header
        packet[7] = 64;
        packet[40] = 6; // next: TCP
        // Fragment offset 8 (64 bytes in) => not the first fragment.
        packet[42..44].copy_from_slice(&0x0040u16.to_be_bytes());

        let parsed = Packet::parse(&packet, PacketDirection::Outgoing, LinkLayer::RawIp).unwrap();

        assert_eq!(parsed.protocol, IpProtocol::Other(44));
        assert_eq!(parsed.source_port, None);
    }

    fn ipv4_tcp_frame(payload: &[u8]) -> Vec<u8> {
        ipv4_tcp_frame_with_addrs([192, 168, 1, 2], 12345, [93, 184, 216, 34], 80, payload)
    }

    fn ipv4_tcp_frame_with_addrs(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_len = 20 + 20 + payload.len();
        let mut frame = vec![0; 14 + ip_len];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&u16::try_from(ip_len).unwrap().to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&source);
        ip[16..20].copy_from_slice(&destination);
        let tcp = &mut ip[20..];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[20..].copy_from_slice(payload);
        frame
    }
}
