use crate::packet::Packet;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

const ETH_P_ALL: u16 = 0x0003;
// One byte over the largest frame the kernel can hand us: a 65,535-byte IP packet plus an
// Ethernet header (14, or 22 with two VLAN tags).
// `recvfrom` truncates silently, and a truncated packet fails the `packet.len() < total_len`
// check in the parser, so an undersized buffer drops those frames instead of counting them.
const DEFAULT_BUFFER_SIZE: usize = 65_536 + 64;
const ARPHRD_ETHER: u16 = 1;
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(60);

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
    dropped_packets: u32,
    last_drop_log: Option<Instant>,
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
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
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

    fn recv_packet(&mut self) -> io::Result<Option<(usize, PacketDirection)>> {
        loop {
            let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
            let mut addr_len = socklen_of::<libc::sockaddr_ll>();
            let len = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    self.buffer.as_mut_ptr().cast(),
                    self.buffer.len(),
                    0,
                    (&raw mut addr).cast(),
                    &raw mut addr_len,
                )
            };

            let Ok(len) = usize::try_from(len) else {
                match handle_recv_error(io::Error::last_os_error()) {
                    RecvErrorAction::Retry => continue,
                    RecvErrorAction::WouldBlock => return Ok(None),
                    RecvErrorAction::Fatal(err) => return Err(err),
                }
            };

            let Some(direction) = packet_direction(addr.sll_pkttype) else {
                continue;
            };

            return Ok(Some((len, direction)));
        }
    }

    fn packet(&self, len: usize, direction: PacketDirection) -> CapturedPacket<'_> {
        CapturedPacket {
            packet: &self.buffer[..len],
            direction,
            link_layer: self.link_layer,
        }
    }

    #[must_use]
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }

    /// Packets the kernel dropped since the last call, because the receive queue was full.
    ///
    /// Without this a stall in the event loop just makes the numbers quietly low, and "low
    /// because there was little traffic" is indistinguishable from "low because we missed it".
    /// `PACKET_STATISTICS` resets the counters on read, so each call reports one interval.
    fn take_drops(&self) -> u32 {
        let mut stats: libc::tpacket_stats = unsafe { mem::zeroed() };
        let mut len = socklen_of::<libc::tpacket_stats>();
        let ret = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&raw mut stats).cast(),
                &raw mut len,
            )
        };
        if ret < 0 { 0 } else { stats.tp_drops }
    }
}

enum RecvErrorAction {
    Retry,
    WouldBlock,
    Fatal(io::Error),
}

fn handle_recv_error(err: io::Error) -> RecvErrorAction {
    match err.kind() {
        io::ErrorKind::Interrupted => RecvErrorAction::Retry,
        io::ErrorKind::WouldBlock => RecvErrorAction::WouldBlock,
        _ => RecvErrorAction::Fatal(err),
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
    #[must_use]
    pub fn parse(&self) -> Option<Packet<'a>> {
        Packet::parse(self.packet, self.direction, self.link_layer)
    }
}

impl CaptureManager {
    #[must_use]
    pub fn new(mode: CaptureMode) -> Self {
        Self {
            mode,
            capture: None,
            active_interface: None,
            needs_reopen: false,
            dropped_packets: 0,
            last_drop_log: None,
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

        match capture.recv_packet() {
            Ok(Some((len, direction))) => Ok(self
                .capture
                .as_ref()
                .map(|capture| capture.packet(len, direction))),
            Ok(None) => Ok(None),
            Err(err) if is_recoverable_capture_error(&err) => {
                self.mark_recoverable_error();
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn mark_recoverable_error(&mut self) {
        self.capture = None;
        self.needs_reopen = true;
    }

    #[must_use]
    pub fn status(&self) -> CaptureStatus {
        match (&self.capture, &self.active_interface) {
            (Some(_), Some(interface)) if !self.needs_reopen => {
                CaptureStatus::Active(interface.clone())
            }
            (None, Some(_)) | (Some(_), _) => CaptureStatus::Reconnecting,
            (None, None) => CaptureStatus::NoInterface,
        }
    }

    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        self.capture.as_ref().map(Capture::raw_fd)
    }

    /// Log kernel drops, at most once per `DROP_LOG_INTERVAL`, so a busy loop that starves
    /// the capture socket leaves a trace instead of silently undercounting.
    pub fn log_dropped_packets(&mut self, now: Instant) {
        let Some(capture) = self.capture.as_ref() else {
            return;
        };
        self.dropped_packets = self.dropped_packets.saturating_add(capture.take_drops());
        if self.dropped_packets == 0 {
            return;
        }
        if self
            .last_drop_log
            .is_some_and(|last| now.saturating_duration_since(last) < DROP_LOG_INTERVAL)
        {
            return;
        }
        eprintln!(
            "warn: kernel dropped {} captured packets since last report; traffic totals are understated",
            self.dropped_packets
        );
        self.dropped_packets = 0;
        self.last_drop_log = Some(now);
    }
}

pub fn default_interface() -> io::Result<Option<String>> {
    if let Some(interface) = outbound_interface()
        && is_usable_interface(&interface)
    {
        return Ok(Some(interface));
    }

    if let Some(interface) = default_route_interface() {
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

fn outbound_interface() -> Option<String> {
    const PROBE_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const PROBE_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    if let Some(local) = local_addr_for_remote(IpAddr::V4(PROBE_V4))
        && let Some(name) = interface_for_ip(local)
    {
        return Some(name);
    }
    if let Some(local) = local_addr_for_remote(IpAddr::V6(PROBE_V6))
        && let Some(name) = interface_for_ip(local)
    {
        return Some(name);
    }
    None
}

fn local_addr_for_remote(remote: IpAddr) -> Option<IpAddr> {
    let af = match remote {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(af, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }

    let result = (|| -> Option<IpAddr> {
        match remote {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
                sa.sin_family = family_of(libc::AF_INET);
                sa.sin_port = 53u16.to_be();
                sa.sin_addr.s_addr = u32::from_be_bytes(v4.octets()).to_be();
                let len = socklen_of::<libc::sockaddr_in>();
                let ret = unsafe { libc::connect(fd, (&raw const sa).cast(), len) };
                if ret < 0 {
                    return None;
                }
                let mut local: libc::sockaddr_in = unsafe { mem::zeroed() };
                let mut local_len = len;
                let ret =
                    unsafe { libc::getsockname(fd, (&raw mut local).cast(), &raw mut local_len) };
                if ret < 0 {
                    return None;
                }
                let addr = Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr));
                if addr.is_unspecified() || addr.is_loopback() {
                    None
                } else {
                    Some(IpAddr::V4(addr))
                }
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                sa.sin6_family = family_of(libc::AF_INET6);
                sa.sin6_port = 53u16.to_be();
                sa.sin6_addr.s6_addr = v6.octets();
                let len = socklen_of::<libc::sockaddr_in6>();
                let ret = unsafe { libc::connect(fd, (&raw const sa).cast(), len) };
                if ret < 0 {
                    return None;
                }
                let mut local: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                let mut local_len = len;
                let ret =
                    unsafe { libc::getsockname(fd, (&raw mut local).cast(), &raw mut local_len) };
                if ret < 0 {
                    return None;
                }
                let addr = Ipv6Addr::from(local.sin6_addr.s6_addr);
                if addr.is_unspecified() || addr.is_loopback() {
                    None
                } else {
                    Some(IpAddr::V6(addr))
                }
            }
        }
    })();

    unsafe { libc::close(fd) };
    result
}

fn interface_for_ip(target: IpAddr) -> Option<String> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&raw mut ifap) } < 0 || ifap.is_null() {
        return None;
    }

    let mut result = None;
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let addr = match (family, target) {
                (libc::AF_INET, IpAddr::V4(_)) => {
                    let sin: *const libc::sockaddr_in = ifa.ifa_addr.cast();
                    let raw = unsafe { (*sin).sin_addr.s_addr };
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))))
                }
                (libc::AF_INET6, IpAddr::V6(_)) => {
                    let sin6: *const libc::sockaddr_in6 = ifa.ifa_addr.cast();
                    let octets = unsafe { (*sin6).sin6_addr.s6_addr };
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => None,
            };
            if addr == Some(target) {
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                result = Some(name);
                break;
            }
        }
        cur = ifa.ifa_next;
    }

    unsafe { libc::freeifaddrs(ifap) };
    result
}

#[must_use]
pub fn permission_help(binary: &str) -> String {
    format!(
        "packet capture requires Linux network capabilities.\n\
         Install the binary to a root-owned path with restricted execute access, then run:\n\
         sudo setcap cap_net_raw+ep {binary}"
    )
}

fn socklen_of<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(mem::size_of::<T>()).unwrap_or(libc::socklen_t::MAX)
}

fn family_of(family: i32) -> libc::sa_family_t {
    libc::sa_family_t::try_from(family).unwrap_or(libc::sa_family_t::MAX)
}

fn bind_interface(fd: i32, interface: &str) -> io::Result<()> {
    let interface = CString::new(interface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface contains NUL"))?;
    let ifindex = unsafe { libc::if_nametoindex(interface.as_ptr()) };

    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    addr.sll_family = family_of(libc::AF_PACKET);
    addr.sll_protocol = ETH_P_ALL.to_be();
    addr.sll_ifindex = i32::try_from(ifindex)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface index out of range"))?;

    let ret = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast(),
            socklen_of::<libc::sockaddr_ll>(),
        )
    };

    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn default_route_interface() -> Option<String> {
    let mut candidates = Vec::new();
    candidates.extend(ipv4_default_route_candidates());
    candidates.extend(ipv6_default_route_candidates());

    candidates.sort_by_key(|candidate| candidate.metric);

    candidates
        .into_iter()
        .map(|candidate| candidate.interface)
        .find(|interface| is_usable_interface(interface))
}

// Read the route tables through `/proc/self/net`, never `/proc/net`.
// The daemon unit sets `ProcSubset=pid`, which hides every non-PID entry at the root of
// /proc — including the `/proc/net` symlink — so `/proc/net/route` is ENOENT there and this
// whole fallback would silently return no candidates.
// `/proc/self/net` is under a PID directory and stays readable either way.
fn ipv4_default_route_candidates() -> Vec<RouteCandidate> {
    let Ok(routes) = fs::read_to_string("/proc/self/net/route") else {
        return Vec::new();
    };

    parse_ipv4_default_routes(&routes)
}

fn ipv6_default_route_candidates() -> Vec<RouteCandidate> {
    let Ok(routes) = fs::read_to_string("/proc/self/net/ipv6_route") else {
        return Vec::new();
    };

    parse_ipv6_default_routes(&routes)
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

// `/proc/self/net/ipv6_route` columns are:
// dst(0) dst_plen(1) src(2) src_plen(3) nexthop(4) metric(5) refcnt(6) use(7) flags(8) device(9).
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

        let Ok(flags) = u32::from_str_radix(fields[8], 16) else {
            continue;
        };
        // Unreachable and blackhole default routes are listed with RTF_UP clear; the IPv4
        // parser already skips them and the two tables feed one shared candidate list.
        if flags & u32::from(libc::RTF_UP) == 0 {
            continue;
        }

        let metric = u32::from_str_radix(fields[5], 16).unwrap_or(u32::MAX);
        candidates.push(RouteCandidate {
            interface: fields[9].to_string(),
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

    fs::read_to_string(path).is_ok_and(|state| matches!(state.trim(), "up" | "unknown"))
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
    fn recv_error_retries_on_eintr_and_stops_on_would_block() {
        assert!(matches!(
            handle_recv_error(io::Error::from(io::ErrorKind::Interrupted)),
            RecvErrorAction::Retry
        ));
        assert!(matches!(
            handle_recv_error(io::Error::from(io::ErrorKind::WouldBlock)),
            RecvErrorAction::WouldBlock
        ));
        assert!(matches!(
            handle_recv_error(io::Error::from_raw_os_error(libc::ENETDOWN)),
            RecvErrorAction::Fatal(_)
        ));
    }

    #[test]
    fn recoverable_error_drops_capture_handle_so_poll_does_not_spin() {
        let mut manager = CaptureManager::new(CaptureMode::Fixed("eth0".to_string()));
        manager.active_interface = Some("eth0".to_string());
        manager.mark_recoverable_error();

        assert!(manager.raw_fd().is_none());
        assert_eq!(manager.status(), CaptureStatus::Reconnecting);
    }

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
        // Kernel column order: dst plen src src_plen nexthop metric refcnt use flags device.
        // The metric is field 5; field 6 is the reference count, which is unrelated to route
        // priority, so wg0 (metric 0x32 = 50) must win over wlan0 (metric 0x258 = 600) even
        // though wg0 has the lower reference count.
        // The unreachable default on lo has RTF_UP clear and the /40 prefix is not a default
        // route, so neither becomes a candidate.
        let routes = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000032 00000002 00000000 00000003 wg0\n\
                      00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000258 00000009 00000000 00000003 wlan0\n\
                      00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
                      20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001 eth0\n";

        let mut candidates = parse_ipv6_default_routes(routes);
        candidates.sort_by_key(|candidate| candidate.metric);

        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].interface, "wg0");
        assert_eq!(candidates[0].metric, 50);
        assert_eq!(candidates[1].interface, "wlan0");
        assert_eq!(candidates[1].metric, 600);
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

    #[test]
    fn loopback_address_maps_to_lo_interface() {
        let name = interface_for_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(name.as_deref(), Some("lo"));
    }

    #[test]
    fn unmatched_address_returns_none() {
        // TEST-NET-1 (RFC 5737) — guaranteed not assigned to any local interface.
        let name = interface_for_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(name.is_none());
    }

    #[test]
    fn local_addr_probe_handles_unreachable_remote_gracefully() {
        // 0.0.0.0 is unspecified; connect() should either fail or yield a useless local addr.
        // Either way, the helper must not panic and must return Option cleanly.
        let _ = local_addr_for_remote(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
}
