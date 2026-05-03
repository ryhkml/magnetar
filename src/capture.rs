use crate::packet::Packet;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const ETH_P_ALL: u16 = 0x0003;
const DEFAULT_BUFFER_SIZE: usize = 65_536;
const ARPHRD_ETHER: u16 = 1;

pub struct Capture {
    fd: OwnedFd,
    buffer: Vec<u8>,
    link_layer: LinkLayer,
}

pub struct CaptureManager {
    mode: CaptureMode,
    capture: Option<Capture>,
    active_interface: Option<String>,
    needs_reopen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureMode {
    Auto,
    Fixed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureStatus {
    Active(String),
    Reconnecting,
    NoInterface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkLayer {
    Ethernet,
    RawIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDirection {
    Incoming,
    Outgoing,
}

impl Capture {
    pub fn open(interface: &str) -> io::Result<Self> {
        let protocol = i32::from(ETH_P_ALL.to_be());
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK,
                protocol,
            )
        };

        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        bind_interface(fd.as_raw_fd(), interface)?;
        let link_layer = link_layer_for_interface(interface)?;

        Ok(Self {
            fd,
            buffer: vec![0; DEFAULT_BUFFER_SIZE],
            link_layer,
        })
    }

    pub fn next_packet(&mut self) -> io::Result<Option<CapturedPacket<'_>>> {
        loop {
            let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
            let mut addr_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let len = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    self.buffer.as_mut_ptr().cast(),
                    self.buffer.len(),
                    0,
                    (&mut addr as *mut libc::sockaddr_ll).cast(),
                    &mut addr_len,
                )
            };

            if len < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(err);
            }

            let Some(direction) = packet_direction(addr.sll_pkttype) else {
                continue;
            };

            return Ok(Some(CapturedPacket {
                packet: &self.buffer[..len as usize],
                direction,
                link_layer: self.link_layer,
            }));
        }
    }

    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

fn packet_direction(packet_type: u8) -> Option<PacketDirection> {
    match packet_type {
        libc::PACKET_HOST => Some(PacketDirection::Incoming),
        libc::PACKET_OUTGOING => Some(PacketDirection::Outgoing),
        _ => None,
    }
}

pub struct CapturedPacket<'a> {
    pub packet: &'a [u8],
    pub direction: PacketDirection,
    pub link_layer: LinkLayer,
}

impl<'a> CapturedPacket<'a> {
    pub fn parse(&self) -> Option<Packet<'a>> {
        Packet::parse(self.packet, self.direction, self.link_layer)
    }
}

impl CaptureManager {
    pub fn new(mode: CaptureMode) -> Self {
        Self {
            mode,
            capture: None,
            active_interface: None,
            needs_reopen: false,
        }
    }

    pub fn refresh(&mut self) -> io::Result<()> {
        let interface = match &self.mode {
            CaptureMode::Auto => default_interface()?,
            CaptureMode::Fixed(interface) => Some(interface.clone()),
        };

        let Some(interface) = interface else {
            self.capture = None;
            self.active_interface = None;
            self.needs_reopen = false;
            return Ok(());
        };

        if self.active_interface.as_deref() == Some(interface.as_str())
            && self.capture.is_some()
            && !self.needs_reopen
        {
            return Ok(());
        }

        match Capture::open(&interface) {
            Ok(capture) => {
                self.capture = Some(capture);
                self.active_interface = Some(interface);
                self.needs_reopen = false;
                Ok(())
            }
            Err(err) if is_recoverable_capture_error(&err) => {
                self.capture = None;
                self.active_interface = Some(interface);
                self.needs_reopen = true;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    pub fn next_packet(&mut self) -> io::Result<Option<CapturedPacket<'_>>> {
        let Some(capture) = self.capture.as_mut() else {
            return Ok(None);
        };

        match capture.next_packet() {
            Ok(packet) => Ok(packet),
            Err(err) if is_recoverable_capture_error(&err) => {
                self.needs_reopen = true;
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    pub fn status(&self) -> CaptureStatus {
        match (&self.capture, &self.active_interface) {
            (Some(_), Some(interface)) if !self.needs_reopen => {
                CaptureStatus::Active(interface.clone())
            }
            (None, Some(_)) => CaptureStatus::Reconnecting,
            (None, None) => CaptureStatus::NoInterface,
            (Some(_), _) => CaptureStatus::Reconnecting,
        }
    }

    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        self.capture.as_ref().map(Capture::raw_fd)
    }
}

pub fn default_interface() -> io::Result<Option<String>> {
    if let Some(interface) = default_route_interface()? {
        return Ok(Some(interface));
    }

    for entry in fs::read_dir("/sys/class/net")?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_usable_interface(&name) {
            return Ok(Some(name));
        }
    }

    Ok(None)
}

pub fn permission_help(binary: &str) -> String {
    format!(
        "packet capture requires Linux network capabilities.\n\
         Install the binary to a root-owned path with restricted execute access, then run:\n\
         sudo setcap cap_net_raw+ep {binary}"
    )
}

fn bind_interface(fd: i32, interface: &str) -> io::Result<()> {
    let interface = CString::new(interface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface contains NUL"))?;
    let ifindex = unsafe { libc::if_nametoindex(interface.as_ptr()) };

    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = ETH_P_ALL.to_be();
    addr.sll_ifindex = ifindex as i32;

    let ret = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_ll).cast(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };

    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn default_route_interface() -> io::Result<Option<String>> {
    let mut candidates = Vec::new();
    candidates.extend(ipv4_default_route_candidates()?);
    candidates.extend(ipv6_default_route_candidates()?);

    candidates.sort_by_key(|candidate| candidate.metric);

    Ok(candidates
        .into_iter()
        .map(|candidate| candidate.interface)
        .find(|interface| is_usable_interface(interface)))
}

fn ipv4_default_route_candidates() -> io::Result<Vec<RouteCandidate>> {
    let Ok(routes) = fs::read_to_string("/proc/net/route") else {
        return Ok(Vec::new());
    };

    Ok(parse_ipv4_default_routes(&routes))
}

fn ipv6_default_route_candidates() -> io::Result<Vec<RouteCandidate>> {
    let Ok(routes) = fs::read_to_string("/proc/net/ipv6_route") else {
        return Ok(Vec::new());
    };

    Ok(parse_ipv6_default_routes(&routes))
}

fn parse_ipv4_default_routes(routes: &str) -> Vec<RouteCandidate> {
    let mut candidates = Vec::new();

    for line in routes.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 8 || fields[1] != "00000000" {
            continue;
        }

        let Ok(flags) = u16::from_str_radix(fields[3], 16) else {
            continue;
        };
        if flags & libc::RTF_UP == 0 {
            continue;
        }

        let metric = fields[6].parse().unwrap_or(u32::MAX);
        candidates.push(RouteCandidate {
            interface: fields[0].to_string(),
            metric,
        });
    }

    candidates
}

fn parse_ipv6_default_routes(routes: &str) -> Vec<RouteCandidate> {
    let mut candidates = Vec::new();

    for line in routes.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 || !fields[0].chars().all(|ch| ch == '0') {
            continue;
        }
        if fields[1] != "00" && fields[1] != "00000000" {
            continue;
        }

        let metric = u32::from_str_radix(fields[6], 16).unwrap_or(u32::MAX);
        candidates.push(RouteCandidate {
            interface: fields[fields.len() - 1].to_string(),
            metric,
        });
    }

    candidates
}

fn is_usable_interface(interface: &str) -> bool {
    if interface == "lo" {
        return false;
    }

    let mut path = std::path::PathBuf::from("/sys/class/net");
    path.push(interface);
    path.push("operstate");

    fs::read_to_string(path)
        .map(|state| matches!(state.trim(), "up" | "unknown"))
        .unwrap_or(false)
}

fn link_layer_for_interface(interface: &str) -> io::Result<LinkLayer> {
    let interface_type = fs::read_to_string(format!("/sys/class/net/{interface}/type"))?;
    let interface_type = interface_type.trim().parse::<u16>().unwrap_or(ARPHRD_ETHER);

    if interface_type == ARPHRD_ETHER {
        Ok(LinkLayer::Ethernet)
    } else {
        Ok(LinkLayer::RawIp)
    }
}

fn is_recoverable_capture_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENODEV | libc::ENETDOWN | libc::ENXIO)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteCandidate {
    interface: String,
    metric: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_route_candidates_parse_default_routes_by_metric() {
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                      wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                      wg0\t00000000\t00000000\t0003\t0\t0\t50\t00000000\t0\t0\t0\n\
                      eth0\t0012A8C0\t00000000\t0001\t0\t0\t10\t00FFFFFF\t0\t0\t0\n";

        let mut candidates = parse_ipv4_default_routes(routes);
        candidates.sort_by_key(|candidate| candidate.metric);

        assert_eq!(candidates[0].interface, "wg0");
        assert_eq!(candidates[1].interface, "wlan0");
        assert_eq!(candidates.len(), 2);
    }

    #[test]
    fn ipv6_route_candidates_parse_default_routes_by_metric() {
        let routes = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000064 00000000 00200200 wg0\n\
                      20010db8000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 00200200 eth0\n";

        let candidates = parse_ipv6_default_routes(routes);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].interface, "wg0");
        assert_eq!(candidates[0].metric, 100);
    }

    #[test]
    fn packet_direction_filters_non_host_ingress() {
        assert_eq!(
            packet_direction(libc::PACKET_HOST),
            Some(PacketDirection::Incoming)
        );
        assert_eq!(
            packet_direction(libc::PACKET_OUTGOING),
            Some(PacketDirection::Outgoing)
        );
        assert_eq!(packet_direction(libc::PACKET_BROADCAST), None);
        assert_eq!(packet_direction(libc::PACKET_MULTICAST), None);
    }
}
