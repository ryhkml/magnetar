# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-06

Initial release of Magnetar, a Linux terminal UI for tracing realtime network usage by domain, IP, and DNS.

### Added

- **Packet Capture & Interface Tracking**
    - Capture Linux traffic via `AF_PACKET` raw sockets with no `libpcap` dependency.
    - Automatically follow the active egress interface, including full-tunnel VPN interfaces such as `wg0` using separate policy-routing tables, without resetting counters or history.
    - Filter capture to `PACKET_HOST` and `PACKET_OUTGOING` so broadcast and multicast traffic do not inflate download totals.
- **Traffic Attribution & Grouping**
    - Attribute flows in priority order across DNS traffic, HTTP `Host`, TLS ClientHello SNI over TCP, QUIC Initial SNI over UDP/443 (versions 1 and 2), pending split HTTP/TLS payloads, cached connections, DNS response cache, and raw IP fallback.
    - Group domain rows under registrable parent domains while keeping individual endpoints visible as indented child rows.
    - Split TCP and UDP counters into separate rows and surface live fallback rows automatically.
- **Terminal UI & Filtering**
    - Display realtime per-endpoint download and upload rates (5-second rolling window), current-month totals, observed flow direction (`in`, `out`, `in/out`), protocol, last seen, and attribution source.
    - Inspect per-row live sanitized metadata previews (`Enter`, capped at 64 events) without persisting raw payloads.
    - Filter rows by endpoint substring search (`/`), watchlist label (`f`), flow direction (`g`), and hidden DNS/IP toggle (`v`), plus sorting by rate, total, or name.
- **Watchlist & CLI**
    - Label traffic as `watched`, `trusted`, or `ignored` using domain, suffix, IP, or CIDR rules from both the TUI (`w`, `t`, `x`, `r`) and the `magnetar watchlist` CLI subcommand.
- **Daemon Mode & IPC**
    - Run Magnetar as a hardened `systemd` daemon (`cap_net_raw=ep`) exposing a restricted Unix socket under `/run/magnetar/` for live TUI viewer attachment.
- **Persistence & Monthly Reports**
    - Persist per-minute traffic buckets in bundled SQLite with 13-month default retention, automatic current-month restore on startup, and atomic monthly Markdown reports (`reports/YYYY-MM.md`) including watchlist summaries.
- **Packaging & Installation**
    - Ship Linux `x86_64` and `aarch64` release archives (`gnu` and `musl`), `.deb` and `.rpm` packages with `systemd` integration, and interactive install/uninstall scripts (`scripts/install.sh`, `scripts/uninstall.sh`).

[Unreleased]: https://github.com/ryhkml/magnetar/compare/0.1.0...HEAD
[0.1.0]: https://github.com/ryhkml/magnetar/releases/tag/0.1.0
