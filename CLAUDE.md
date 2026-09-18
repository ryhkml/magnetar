# Repository Guidelines

## Project Structure & Module Organization

Magnetar is a Linux TUI for tracing realtime network usage by domain, IP, and DNS traffic. Source code lives in `src/`. `src/main.rs` is a thin entrypoint that dispatches into binary-local modules; `src/lib.rs` exposes the shared library modules consumed by the binary and by tests.

- `src/capture.rs`: Linux packet capture and interface tracking.
- `src/packet.rs`: Ethernet, raw IP, IPv4/IPv6, TCP, and UDP parsing.
- `src/quic.rs`: QUIC Initial packet decryption and CRYPTO-frame extraction for SNI.
- `src/attribution.rs`: HTTP Host, TLS SNI (TCP and QUIC), DNS traffic, and IP fallback logic.
- `src/dns.rs`: shared DNS query/response parsing helpers.
- `src/tracker.rs`: counters, grouping, sorting, live metadata, and tracker state.
- `src/watchlist.rs`: watched/trusted/ignored rule validation and matching.
- `src/storage.rs`: SQLite buckets, watchlist rules, monthly reports, restore, and retention.
- `src/ipc.rs`: Unix socket snapshot and watchlist edit protocol for daemon/viewer mode.
- `src/ui.rs`: Ratatui table, selection, help, info, and metadata preview.
- `src/cli.rs` and `src/format.rs`: CLI parsing and display formatting helpers.
- `src/main.rs`: entry point and mode dispatch (`run_daemon` / `run_user_tui` / `run_viewer`).
- `src/runtime.rs` _(binary-local)_: `CaptureRuntime` (capture + storage + tracker), `refresh_capture`, and tick/flush intervals.
- `src/modes.rs` _(binary-local)_: `run_daemon`, `run_user_tui`, `run_viewer`, `ViewerState`, and common UI action handling.
- `src/watchlist_ctl.rs` _(binary-local)_: watchlist edit ops shared by TUI/daemon/IPC and the `watchlist` CLI subcommand.
- `scripts/install.sh`: build, install, daemon setup, and reset flow.
- `scripts/lib/setup.sh`: shared idempotent setup helpers (group, user, capability, systemd unit) sourced by install.sh and future .deb/.rpm maintainer scripts.
- `scripts/uninstall.sh`: removes binary, daemon unit, data, user, and group (`--yes` to skip prompt).
- `packaging/systemd/magnetar.service`: daemon unit template (shared by install.sh and .deb/.rpm packaging).

Tests live beside implementation in `#[cfg(test)]` modules.

**Note on binary-local modules:** `runtime.rs`, `modes.rs`, and `watchlist_ctl.rs` are declared via `mod` in `src/main.rs` only. They are intentionally not exposed in `src/lib.rs` because they orchestrate the binary; the library stays focused on reusable building blocks.

## Build, Test, and Development Commands

```bash
cargo build --release                       # Build the optimized installable binary in target/release/.
cargo test                                  # Run unit tests, including parser, grouping, storage, and metadata tests.
cargo fmt --check                           # Check rustfmt formatting without modifying files.
cargo clippy --all-targets -- -D warnings   # Run Clippy for all targets and fail on warnings.
./scripts/install.sh                        # Build, install/update /usr/bin/magnetar for user-run tracing.
./scripts/install.sh --daemon               # Build, install/update the binary, and enable/start the daemon.
./scripts/install.sh --daemon --reset       # Reset daemon history, reports, and SQLite data before starting fresh.
./scripts/uninstall.sh --yes                # Fully remove the default binary, daemon, data, user, and group.
```

## Coding Style & Naming Conventions

Follow `rustfmt` and Rust idioms. Use `snake_case` for modules, functions, and locals; `UpperCamelCase` for types and enum variants; and `SCREAMING_SNAKE_CASE` for constants. Prefer stdlib-first implementations and only add dependencies when they materially improve correctness, maintainability, or performance. Keep changes surgical and preserve existing module boundaries.

## Toolchain — Stable Rust Only

Magnetar must compile on stable `rustc`. Never introduce code that requires `#![feature(...)]`, `cargo +nightly`, or any unstable language / library feature. `Cargo.toml` uses `edition = "2024"` and does not pin a `rust-version`; if a change relies on a recent stable feature, declare the minimum there.

Common pitfalls:

- **`if let` guards in match arms** (feature gate `if_let_guard`) — nightly-only on `rustc < 1.94`. Rewrite as a plain match guard with a nested `if let` inside the arm body:

  ```rust
  // BAD — fails on stable rustc < 1.94 with E0658
  match key {
      KeyCode::Char(c) if cond && let Some(x) = find(c) => { … }
  }

  // GOOD — works on every supported rustc
  match key {
      KeyCode::Char(c) if cond => {
          if let Some(x) = find(c) { … }
      }
  }
  ```

- `let_chains` in `if`/`while` (`&& let Some(_) = …`) **is** stable as of Rust 1.88 — OK to use.
- Custom `#![feature(...)]` attributes — never.

Verify with `cargo build` (not `cargo +nightly build`) before handoff.

## Engineering Principles

- **DRY**: Reuse helpers in `src/dns.rs` and `src/format.rs` instead of reimplementing parsing or display logic. If the same byte walk appears in `packet.rs` and `attribution.rs`, extract a shared helper rather than copy-paste.
- **KISS (Keep It Simple)**: Prefer stdlib and existing deps (`ratatui`, `rusqlite`, `clap`) over new abstractions. A struct with three fields beats a trait with one impl. Plain functions beat builders for internal call sites.
- **YAGNI (You Aren't Gonna Need It)**: No config flags, feature toggles, or generic parameters for hypothetical backends. `cap_net_admin` and alternative capture engines stay out until a real consumer lands.
- **No Laziness — Find Root Causes**: When a parser test fails, fix the byte-level logic, not the fixture. When the TUI flickers, locate the redraw trigger; don't paper over it by widening `tick_rate`. When SQLite contends, identify the writer; don't just retry.
- **Minimal Impact — Touch Only Needed**: Match the diff to the request. A bug fix in `tracker.rs` shouldn't reformat `ui.rs` or shuffle module boundaries. Don't agonize over every adjacent line either — if a rename, import move, or one-line cleanup is required for the change to compile cleanly, just do it. Surface unrelated issues as follow-ups; don't silently fold them in.

## Testing Guidelines

Add focused unit tests near the changed code. Parser changes should use explicit byte fixtures or input strings. Storage changes should prefer in-memory SQLite. For UI state changes, test the app or row-building layer where possible. Run `cargo test`, `cargo fmt --check`, and `cargo clippy --all-targets -- -D warnings` before handoff.

## Security & Configuration Tips

Packet capture requires Linux capability access. Keep `/usr/bin/magnetar` root-owned, group-restricted, and limited to `cap_net_raw+ep`. Do not grant `cap_net_admin` unless a future backend requires it. Do not persist raw payloads; metadata previews must remain sanitized and live-only.

## Gotchas

- When the daemon socket at `/run/magnetar/` is reachable, the TUI runs in viewer mode and `--interface` / `--db` flags are ignored. Stop the daemon to use direct-capture flags.
- Auto interface detection (`default_interface` in `src/capture.rs`) first probes the active egress interface via a UDP route lookup (`outbound_interface`), then falls back to `default_route_interface`, which reads `/proc/net/route` (main routing table only). The UDP probe is the only path that sees policy-routed interfaces whose default route lives in a separate table (e.g. WireGuard `wg0` brought up by `wg-quick`). Because of this, `packaging/systemd/magnetar.service` must keep `AF_INET AF_INET6` in `RestrictAddressFamilies`; removing them makes the probe fail under the daemon sandbox and the daemon never switches to such interfaces. `IPAddressDeny=any` still blocks all real IP traffic.
- `rusqlite` is built with the `bundled` feature, so no system `libsqlite3` is required and SQLite is statically linked.
- Release builds enable `overflow-checks = true` and `panic = "abort"` (see `Cargo.toml`). Arithmetic overflow panics in release, and panics terminate the process instead of unwinding.
