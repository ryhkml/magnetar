# Magnetar

Magnetar is a Linux terminal UI for tracing realtime internet traffic by domain, IP, and DNS. It captures live packets from the active network interface, attributes traffic to human-readable domains where possible, and persists per-minute aggregates to SQLite so you can review historical bandwidth usage per month.

It is intended for developers, sysadmins, and power users who want a lightweight, self-contained alternative to heavier flow-collector stacks. The current release focuses on domain bandwidth; DNS and raw IP rows are tracked but hidden by default.

![Magnetar TUI showing realtime per-domain download and upload bandwidth in a terminal table](screenshot.png)

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick Start](#quick-start)
- [Build](#build)
- [Install With Capabilities](#install-with-capabilities)
- [Run](#run)
- [Run At Boot](#run-at-boot)
- [TUI Controls](#tui-controls)
- [Data And Reports](#data-and-reports)
- [Grouping And Attribution](#grouping-and-attribution)
- [Development](#development)
- [Limitations](#limitations)
- [License](#license)

## Features

- Linux packet capture via `AF_PACKET` raw sockets, no `libpcap` dependency.
- Automatic interface tracking from the Linux default route, including full-tunnel VPN interfaces such as `wg0` when they become the active default route.
- Ingress and egress are filtered to `PACKET_HOST` and `PACKET_OUTGOING` so broadcast and multicast traffic do not inflate download totals.
- Daemon mode for boot-time capture plus a TUI viewer mode for live inspection.
- Realtime table with domain, download rate, upload rate, downloaded total, uploaded total, flow direction, last seen timestamp, and attribution source.
- Per-row live metadata preview without persisting raw payloads.
- Domain grouping with parent rows and indented endpoint detail rows.
- Domain attribution from HTTP `Host`, TLS ClientHello SNI, recent DNS A/AAAA response cache, DNS traffic itself, and raw IP fallback.
- Rolling 5-second rate calculation stored per endpoint instead of per packet.
- SQLite persistence with 1-minute buckets and 13-month default retention.
- Current-month totals are restored from SQLite on startup.
- Monthly Markdown reports are generated automatically for completed months.
- Single Rust binary, no runtime services beyond `systemd` for daemon mode.

## Requirements

- Linux.
- Rust toolchain with Cargo (for building from source).
- Standard userland tools used by the installer: `sudo`, `setcap`, `getcap`, `sha256sum`, `install`, `getent`, and `id`.
- Permission to capture packets, either by running as root or by assigning Linux capabilities to the installed binary (the installer does this for you).

## Quick Start

The fastest path from clone to live tracing:

```bash
# 1. Build and install the daemon
./scripts/install.sh --daemon

# 2. Refresh group membership if the installer added you to the magnetar group
newgrp magnetar

# 3. Launch the TUI (auto-attaches to the daemon)
magnetar
```

Then generate any traffic in another terminal or browser. Domains should appear in the table with live download and upload rates. Press `v` to reveal hidden DNS/IP fallback rows, or `Enter` on a selected row to inspect its live metadata preview.

## Build

```bash
cargo build --release
```

The optimized binary lands in `target/release/magnetar`.

## Install With Capabilities

Install or update Magnetar for user-run tracing:

```bash
./scripts/install.sh
```

Install or update Magnetar as a daemon for boot-time capture:

```bash
./scripts/install.sh --daemon
```

Verify the assigned capabilities:

```bash
getcap /usr/local/bin/magnetar
```

Expected output:

```text
/usr/local/bin/magnetar cap_net_raw=ep
```

If the installer added your user to the `magnetar` group, refresh the shell with `newgrp magnetar` or log out and back in.

## Run

Run the TUI. If the daemon is active, this connects as a viewer; otherwise it captures directly as the current user:

```bash
magnetar
```

`--interface` and `--db` apply to direct capture. When the daemon is active, the TUI reads the daemon snapshot and ignores these flags.

In both user-run and daemon mode, Magnetar follows the active default route. If a full-tunnel VPN becomes the default route, capture moves to the VPN interface on the next interface refresh without resetting counters or history. Magnetar intentionally does not capture every interface at once because doing so can double-count tunnel traffic and the encrypted carrier traffic underneath it.

Run against a specific interface:

```bash
magnetar --interface eth0
```

Use `--interface tun0` or `--interface wg0` when you want to pin tracing to a specific VPN or split-tunnel interface.

Use a custom SQLite database path:

```bash
magnetar --db ./magnetar.db
```

Show CLI help:

```bash
magnetar --help
```

## Run At Boot

Install and start the daemon:

```bash
./scripts/install.sh --daemon
```

The service runs:

```text
/usr/local/bin/magnetar --db /var/lib/magnetar/magnetar.db
```

The unit waits for `network-online.target`, stores history under `/var/lib/magnetar/`, and exposes the viewer socket under `/run/magnetar/`.

Membership in the `magnetar` group grants read access to the live daemon snapshot, including domain/IP history and traffic totals. Treat that group like access to browsing-metadata logs.

Systemd hardening score:

```text
systemd-analyze security --offline=yes systemd/magnetar.service
Overall exposure level for magnetar.service: 1.6 OK
```

Reset daemon history and start from an empty database:

```bash
./scripts/install.sh --daemon --reset
```

Update an existing daemon install after pulling code changes:

```bash
./scripts/install.sh --daemon
```

Fully uninstall Magnetar from the default install locations:

```bash
./scripts/uninstall.sh
```

## TUI Controls

| Key     | Action                             |
| ------- | ---------------------------------- |
| `q`     | Quit                               |
| `Up`    | Move selected row up               |
| `Down`  | Move selected row down             |
| `Enter` | Show selected row metadata preview |
| `d`     | Sort by download rate              |
| `u`     | Sort by upload rate                |
| `D`     | Sort by total downloaded           |
| `U`     | Sort by total uploaded             |
| `n`     | Sort by domain/name                |
| `v`     | Toggle hidden DNS/IP rows          |
| `h`     | Show or hide help                  |
| `i`     | Show or hide source info           |

## Data And Reports

User-mode SQLite path:

```text
$XDG_DATA_HOME/magnetar/magnetar.db
```

If `XDG_DATA_HOME` is not set, it falls back to:

```text
~/.local/share/magnetar/magnetar.db
```

Daemon-mode SQLite path:

```text
/var/lib/magnetar/magnetar.db
```

SQLite data and Markdown reports are not encrypted by Magnetar. Use disk encryption such as LUKS/dm-crypt when the host stores sensitive long-term traffic history or backups.

Monthly reports are written next to the database:

```text
reports/YYYY-MM.md
```

The TUI refreshes once per second. `Down/s` and `Up/s` are computed from the last 5 seconds of live traffic. `Downloaded` and `Uploaded` are current-month totals restored from SQLite plus live traffic from the current session. Values use decimal network units (`kb`, `Mb`, `Gb`).

The `Flow` column marks observed direction for the row:

| Value    | Meaning                  |
| -------- | ------------------------ |
| `in`     | Downloaded-only traffic  |
| `out`    | Uploaded-only traffic    |
| `in/out` | Both directions observed |
| `-`      | No bytes counted yet     |

The metadata preview is live-only and capped to the latest 64 events. It surfaces sanitized packet metadata such as HTTP method and path (without query strings), TLS ClientHello SNI, DNS query or response summaries, and TCP/UDP byte summaries. Raw payloads are never written to SQLite.

The footer shows the capture interface status as `Interface: <name>`, `Interface: reconnecting`, or `Interface: no interface`.

## Grouping And Attribution

Domain rows are grouped by registrable parent. For example, YouTube-related endpoints such as `*.googlevideo.com` and `*.ytimg.com` are displayed under `youtube.com`, while the original endpoints remain visible as indented child rows for detail.

Grouping uses a small built-in public suffix list for common two-level suffixes such as `ac.id`, `co.id`, and `co.uk`. It does not aim to mirror the full Mozilla Public Suffix List.

Attribution is evaluated in this priority order:

1. DNS traffic itself.
2. HTTP `Host` header.
3. TLS ClientHello SNI.
4. Pending split HTTP/TLS payloads.
5. Cached connection attribution.
6. Recent DNS response cache.
7. Raw IP fallback.

DNS cache attribution is best-effort and depends on observing DNS responses before the related traffic. It does not perform DNSSEC or bailiwick validation, so on-path DNS manipulation can mislead attribution. Treat DNS-derived names as observability metadata rather than proof of origin.

## Development

Pre-handoff checks:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Source layout (see `CLAUDE.md` for the full module map):

| Path                        | Responsibility                                 |
| --------------------------- | ---------------------------------------------- |
| `src/main.rs`               | Binary entrypoint                              |
| `src/lib.rs`                | Shared module exports                          |
| `src/cli.rs`                | CLI argument parsing                           |
| `src/capture.rs`            | Linux packet capture and interface tracking    |
| `src/packet.rs`             | Ethernet, IPv4/IPv6, TCP, and UDP parsers      |
| `src/dns.rs`                | Shared DNS query/response parsing helpers      |
| `src/attribution.rs`        | HTTP Host, TLS SNI, DNS, and IP fallback logic |
| `src/app.rs`                | Counters, grouping, sorting, and live state    |
| `src/storage.rs`            | SQLite buckets, monthly reports, retention     |
| `src/ipc.rs`                | Unix-socket snapshot protocol                  |
| `src/ui.rs`                 | Ratatui table, selection, and previews         |
| `src/format.rs`             | Display formatting helpers                     |
| `scripts/install.sh`        | Build, install, daemon setup, reset            |
| `scripts/uninstall.sh`      | Remove binary, daemon, data, user, and group   |
| `systemd/magnetar.service` | Daemon unit template                           |

Tests live beside their implementation in `#[cfg(test)]` modules. Parser changes should use explicit byte fixtures; storage changes should prefer in-memory SQLite.

## Limitations

- Linux only.
- QUIC/HTTP3 payload parsing is not implemented yet, but the recent DNS cache can still attribute some UDP/443 traffic when DNS responses were observed first.
- Split-tunnel VPNs may require `--interface` when the desired VPN interface is not the system default route.
- Process-to-flow mapping is not implemented yet.
- Encrypted ClientHello (ECH) can hide the real TLS SNI.
- DNS cache attribution is best-effort and depends on observing DNS responses before the related traffic.
- Raw IP fallback is used when `HttpHost`, `TlsSni`, and `DnsCache` cannot identify a domain. It is hidden by default.

## License

Magnetar is released under the [MIT License](LICENSE).
