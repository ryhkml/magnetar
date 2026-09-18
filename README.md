# Magnetar

Magnetar is a Linux terminal UI for tracing realtime internet traffic by domain, IP, and DNS. It captures live packets from the active network interface, attributes traffic to human-readable domains where possible, and persists per-minute aggregates to SQLite so you can review historical bandwidth usage per month.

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
- Automatic interface tracking that follows the active egress route, including full-tunnel VPN interfaces such as `wg0` — even when their default route lives in a separate policy-routing table (for example, a `wg-quick` tunnel).
- Ingress and egress are filtered to `PACKET_HOST` and `PACKET_OUTGOING` so broadcast and multicast traffic do not inflate download totals.
- Daemon mode for boot-time capture plus a TUI viewer mode for live inspection.
- Realtime table with endpoint, transport protocol, download rate, upload rate, downloaded total, uploaded total, flow direction, last seen timestamp, and attribution source. TCP and UDP counters stay on separate rows.
- Per-row live metadata preview without persisting raw payloads.
- Domain grouping with parent rows and indented endpoint detail rows.
- Domain attribution from HTTP `Host`, TLS ClientHello SNI, QUIC Initial SNI, recent DNS A/AAAA response cache, DNS traffic itself, and raw IP fallback.
- Advisory watchlist labels for watched, trusted, and ignored traffic, with domain, suffix, IP, and CIDR rules available from the CLI and TUI.
- Watchlist and flow filters for focusing on labeled, unlabeled, inbound, outbound, or bidirectional traffic.
- Rolling 5-second rate calculation stored per endpoint instead of per packet.
- SQLite persistence with 1-minute buckets and 13-month default retention.
- Current-month totals are restored from SQLite on startup.
- Monthly Markdown reports are generated automatically for completed months, including watchlist summaries.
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

Then generate any traffic in another terminal or browser. Domains should appear in the table with live download and upload rates. Press `v` to reveal all hidden DNS/IP fallback rows, or `Enter` on a selected row to inspect its live metadata preview. A hidden row with a live rate is always shown, so in-progress traffic is never invisible.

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
getcap /usr/bin/magnetar
```

Expected output:

```text
/usr/bin/magnetar cap_net_raw=ep
```

If the installer added your user to the `magnetar` group, refresh the shell with `newgrp magnetar` or log out and back in.

## Run

Run the TUI. If the daemon is active, this connects as a viewer; otherwise it captures directly as the current user:

```bash
magnetar
```

`--interface` and `--db` apply to direct capture. When the daemon is active, the TUI reads the daemon snapshot and ignores these flags.

In both user-run and daemon mode, Magnetar detects the active egress interface by probing the outbound route, which honors policy routing, so it also follows full-tunnel VPNs whose default route lives in a separate routing table. When such a VPN takes over the default route, capture moves to the VPN interface on the next interface refresh without resetting counters or history. Magnetar intentionally does not capture every interface at once because doing so can double-count tunnel traffic and the encrypted carrier traffic underneath it.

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
/usr/bin/magnetar --db /var/lib/magnetar/magnetar.db
```

The unit waits for `network-online.target`, stores history under `/var/lib/magnetar/`, and exposes the viewer socket under `/run/magnetar/`.

Membership in the `magnetar` group grants read access to the live daemon snapshot, including domain/IP history and traffic totals. Treat that group like access to browsing-metadata logs.

Systemd hardening score:

```bash
systemd-analyze security --offline=yes packaging/systemd/magnetar.service
```

> Overall exposure level for magnetar.service: 1.9 OK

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
| `/`     | Search endpoints by name           |
| `f`     | Cycle watchlist filter             |
| `g`     | Cycle flow filter                  |
| `w`     | Mark selected row as watched       |
| `t`     | Mark selected row as trusted       |
| `x`     | Mark selected row as ignored       |
| `r`     | Remove selected row watchlist rule |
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

The TUI refreshes once per second. `Down/s` and `Up/s` are computed from the last 5 seconds of live traffic. `Downloaded` and `Uploaded` are current-month totals restored from SQLite plus live traffic from the current session. Values use decimal byte units (`KB`, `MB`, `GB`), so `MB/s` is megabytes per second.

The `Flow` column marks observed direction for the row:

| Value    | Meaning                  |
| -------- | ------------------------ |
| `in`     | Downloaded-only traffic  |
| `out`    | Uploaded-only traffic    |
| `in/out` | Both directions observed |
| `-`      | No bytes counted yet     |

The metadata preview is live-only and capped to the latest 64 events. It surfaces sanitized packet metadata such as HTTP method and path (without query strings), TLS ClientHello SNI, DNS query or response summaries, and TCP/UDP byte summaries. Raw payloads are never written to SQLite.

The footer shows the capture interface status as `Interface: <name>`, `Interface: reconnecting`, or `Interface: no interface`. The right side shows one summary line for the visible rows: overall totals plus the TCP and UDP split. Non-TCP/UDP traffic stays in the overall total.

Press `/` to search endpoints by name. The query is matched case-insensitively as a substring of the full endpoint name, so a partial domain, an IP fragment, or a port number all work; a group remains listed only while one of its children matches. While the input is open the footer shows `Search: <query>`; Enter keeps the filter, Esc clears it. The active query appears as `/(<query>)` next to the watchlist and flow markers, and it composes with both.

## Grouping And Attribution

Domain rows are grouped by registrable parent. For example, YouTube-related endpoints such as `*.googlevideo.com` and `*.ytimg.com` are displayed under `youtube.com`, while the original endpoints remain visible as indented child rows for detail.

Grouping uses a small built-in public suffix list for common two-level suffixes such as `ac.id`, `co.id`, and `co.uk`. It does not aim to mirror the full Mozilla Public Suffix List.

Attribution is evaluated in this priority order:

1. DNS traffic itself.
2. HTTP `Host` header.
3. TLS ClientHello SNI over TCP, or QUIC Initial SNI over UDP/443.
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

## Limitations

- Linux only.
- QUIC Initial packets are decrypted to read the client's SNI (QUIC version 1 and version 2), so UDP/443 flows are attributed to a domain without waiting for DNS. QUIC 1-RTT payloads and HTTP/3 request data remain opaque.
- Split-tunnel VPNs may require `--interface` when the desired VPN interface is not the system default route.
- Process-to-flow mapping is not implemented yet.
- Encrypted ClientHello (ECH) can hide the real TLS SNI.
- DNS cache attribution is best-effort and depends on observing DNS responses before the related traffic.
- Raw IP fallback is used when `HttpHost`, `TlsSni`, and `DnsCache` cannot identify a domain. Idle fallback rows are hidden by default; rows with live traffic are always shown.

## License

Magnetar is released under the [MIT License](LICENSE).
