# Magnetar

Magnetar is a Linux terminal UI for tracing realtime internet traffic by domain, IP, and DNS. It captures packets from the active network interface, attributes them to human-readable domains where possible, and persists per-minute aggregates to SQLite for monthly bandwidth review.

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

- Linux packet capture via `AF_PACKET` raw sockets; no `libpcap` dependency.
- Automatic interface tracking that follows the active egress route, including full-tunnel VPN interfaces such as `wg0` whose default route lives in a separate policy-routing table.
- Ingress and egress filtered to `PACKET_HOST` and `PACKET_OUTGOING`, so broadcast and multicast traffic do not inflate download totals.
- Daemon mode for boot-time capture, plus a TUI viewer mode for live inspection.
- Realtime table with endpoint, protocol, download and upload rates, downloaded and uploaded totals, flow direction, last seen, and attribution source. TCP and UDP counters stay on separate rows.
- Per-row live metadata preview without persisting raw payloads.
- Domain grouping with parent rows and indented endpoint detail rows.
- Attribution from HTTP `Host`, TLS ClientHello SNI, QUIC Initial SNI, DNS response cache, DNS traffic itself, and raw IP fallback.
- Advisory watchlist labels (watched, trusted, ignored) with domain, suffix, IP, and CIDR rules available from the CLI and TUI.
- Watchlist and flow filters, plus `/` search by endpoint name.
- Rolling 5-second rate calculation stored per endpoint instead of per packet.
- SQLite persistence with 1-minute buckets and 13-month default retention; current-month totals are restored on startup.
- Monthly Markdown reports for completed months, including watchlist summaries.
- Single Rust binary; `systemd` is the only runtime service, and only for daemon mode.

## Requirements

- Linux.
- Rust toolchain with Cargo, to build from source.
- Installer userland tools: `sudo`, `setcap`, `getcap`, `sha256sum`, `install`, `getent`, and `id`.
- Permission to capture packets: run as root, or install the binary with Linux capabilities (the installer does this).

## Quick Start

```bash
# 1. Build and install the daemon
./scripts/install.sh --daemon

# 2. Refresh group membership if the installer added you to the magnetar group
newgrp magnetar

# 3. Launch the TUI (auto-attaches to the daemon)
magnetar
```

Generate traffic in another terminal or browser; domains appear with live rates. Press `v` to reveal hidden DNS/IP fallback rows, or `Enter` on a selected row for its live metadata preview. Rows carrying live traffic are always visible.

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

Install or update the boot-time daemon instead:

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

Run the TUI. It attaches to the daemon as a viewer when one is active, otherwise it captures directly as the current user:

```bash
magnetar
```

`--interface` and `--db` apply to direct capture only; with an active daemon the TUI reads the daemon snapshot and ignores both flags.

Run against a specific interface:

```bash
magnetar --interface eth0
```

Use `tun0` or `wg0` to pin tracing to a specific VPN or split-tunnel interface.

Use a custom SQLite database path:

```bash
magnetar --db ./magnetar.db
```

Show CLI help:

```bash
magnetar --help
```

Interface selection probes the outbound route, which honors policy routing, so Magnetar follows full-tunnel VPNs whose default route lives in a separate table; capture moves to the VPN interface on the next refresh without resetting counters or history. It never captures every interface at once, because that would double-count tunnel traffic and the encrypted carrier traffic underneath it.

## Run At Boot

```bash
./scripts/install.sh --daemon
```

The service runs:

```text
/usr/bin/magnetar --db /var/lib/magnetar/magnetar.db
```

The unit waits for `network-online.target`, keeps history under `/var/lib/magnetar/`, and exposes the viewer socket under `/run/magnetar/`. Membership in the `magnetar` group grants read access to the live snapshot — domain/IP history and traffic totals — so treat it like access to browsing-metadata logs.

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

Fully uninstall Magnetar from the default install locations (`--yes` skips the prompt):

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

| Mode   | Database path                                                                                                           |
| ------ | ----------------------------------------------------------------------------------------------------------------------- |
| User   | `$XDG_DATA_HOME/magnetar/magnetar.db`, falling back to `~/.local/share/magnetar/magnetar.db` when the variable is unset |
| Daemon | `/var/lib/magnetar/magnetar.db`                                                                                         |

Monthly reports are written next to the database at `reports/YYYY-MM.md`. Neither the SQLite data nor the reports are encrypted; use disk encryption such as LUKS/dm-crypt when the host stores sensitive long-term traffic history or backups.

The TUI refreshes once per second. `Down/s` and `Up/s` cover the last 5 seconds of live traffic, while `Downloaded` and `Uploaded` are current-month totals restored from SQLite plus the current session. Values use decimal byte units (`KB`, `MB`, `GB`), so `MB/s` is megabytes per second.

The `Flow` column marks observed direction for the row:

| Value    | Meaning                  |
| -------- | ------------------------ |
| `in`     | Downloaded-only traffic  |
| `out`    | Uploaded-only traffic    |
| `in/out` | Both directions observed |
| `-`      | No bytes counted yet     |

The metadata preview is live-only and capped to the latest 64 events; it shows sanitized packet metadata such as HTTP method and path (without query strings), TLS ClientHello SNI, DNS query or response summaries, and TCP/UDP byte summaries. Raw payloads are never written to SQLite.

The footer shows the interface status and, on the right, a one-line totals summary of the visible rows: overall, plus the TCP and UDP split. Non-TCP/UDP traffic stays in the overall total.

Press `/` to filter rows by endpoint name (case-insensitive substring; partial domains, IP fragments, and ports work). A group stays visible while any child matches, and the active query shows as `/(<query>)` and composes with the watchlist and flow filters. Enter keeps it, Esc clears it.

## Grouping And Attribution

Domain rows group by registrable parent — for example, `*.googlevideo.com` and `*.ytimg.com` under `youtube.com` — while the original endpoints remain visible as indented child rows. Grouping uses a small built-in suffix list for common two-level suffixes such as `ac.id`, `co.id`, and `co.uk`; it does not aim to mirror the full Mozilla Public Suffix List.

Attribution is evaluated in this priority order:

1. DNS traffic itself.
2. HTTP `Host` header.
3. TLS ClientHello SNI over TCP, or QUIC Initial SNI over UDP/443.
4. Pending split HTTP/TLS payloads.
5. Cached connection attribution.
6. Recent DNS response cache.
7. Raw IP fallback.

DNS cache attribution is best-effort and needs the DNS response observed before the related traffic. It performs no DNSSEC or bailiwick validation, so on-path DNS manipulation can mislead attribution; treat DNS-derived names as observability metadata rather than proof of origin.

## Development

Pre-handoff checks:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Limitations

- Linux only.
- QUIC Initial packets (versions 1 and 2) are decrypted for the client's SNI; QUIC 1-RTT payloads and HTTP/3 request data stay opaque.
- Split-tunnel VPNs may require `--interface` when the desired VPN interface is not the system default route.
- Process-to-flow mapping is not implemented yet.
- Encrypted ClientHello (ECH) can hide the real TLS SNI.
- DNS cache attribution is best-effort, as described in [Grouping And Attribution](#grouping-and-attribution).
- Raw IP fallback is used when `HttpHost`, `TlsSni`, and `DnsCache` cannot identify a domain. Idle fallback rows are hidden by default; rows with live traffic are always shown.

## License

Magnetar is released under the [MIT License](LICENSE).
