# Repository Guidelines

## Project Structure & Module Organization

Magnetar is a Linux TUI for tracing realtime network usage by domain, IP, and DNS traffic. Source code lives in `src/`; `src/main.rs` is the binary entrypoint and `src/lib.rs` exposes shared modules.

- `src/capture.rs`: Linux packet capture and interface tracking.
- `src/packet.rs`: Ethernet, raw IP, IPv4/IPv6, TCP, and UDP parsing.
- `src/attribution.rs`: HTTP Host, TLS SNI, DNS traffic, and IP fallback logic.
- `src/dns.rs`: shared DNS query/response parsing helpers.
- `src/app.rs`: counters, grouping, sorting, live metadata, and app state.
- `src/storage.rs`: SQLite buckets, monthly reports, restore, and retention.
- `src/ipc.rs`: Unix socket snapshot protocol for daemon/viewer mode.
- `src/ui.rs`: Ratatui table, selection, help, info, and metadata preview.
- `src/cli.rs` and `src/format.rs`: CLI parsing and display formatting helpers.
- `scripts/install.sh`: build, install, daemon setup, and reset flow.
- `scripts/uninstall.sh`: removes binary, daemon unit, data, user, and group (`--yes` to skip prompt).
- `systemd/magnetar.service`: daemon unit template.

Tests live beside implementation in `#[cfg(test)]` modules.

## Build, Test, and Development Commands

```bash
cargo build --release                       # Build the optimized installable binary in target/release/.
cargo test                                  # Run unit tests, including parser, grouping, storage, and metadata tests.
cargo fmt --check                           # Check rustfmt formatting without modifying files.
cargo clippy --all-targets -- -D warnings   # Run Clippy for all targets and fail on warnings.
./scripts/install.sh                        # Build, install/update /usr/local/bin/magnetar for user-run tracing.
./scripts/install.sh --daemon               # Build, install/update the binary, and enable/start the daemon.
./scripts/install.sh --daemon --reset       # Reset daemon history, reports, and SQLite data before starting fresh.
./scripts/uninstall.sh --yes                # Fully remove the default binary, daemon, data, user, and group.
```

## Coding Style & Naming Conventions

Follow `rustfmt` and Rust idioms. Use `snake_case` for modules, functions, and locals; `UpperCamelCase` for types and enum variants; and `SCREAMING_SNAKE_CASE` for constants. Prefer stdlib-first implementations and only add dependencies when they materially improve correctness, maintainability, or performance. Keep changes surgical and preserve existing module boundaries.

## Testing Guidelines

Add focused unit tests near the changed code. Parser changes should use explicit byte fixtures or input strings. Storage changes should prefer in-memory SQLite. For UI state changes, test the app or row-building layer where possible. Run `cargo test`, `cargo fmt --check`, and `cargo clippy --all-targets -- -D warnings` before handoff.

## Security & Configuration Tips

Packet capture requires Linux capability access. Keep `/usr/local/bin/magnetar` root-owned, group-restricted, and limited to `cap_net_raw+ep`. Do not grant `cap_net_admin` unless a future backend requires it. Do not persist raw payloads; metadata previews must remain sanitized and live-only.

## Gotchas

- When the daemon socket at `/run/magnetar/` is reachable, the TUI runs in viewer mode and `--interface` / `--db` flags are ignored. Stop the daemon to use direct-capture flags.
- `rusqlite` is built with the `bundled` feature, so no system `libsqlite3` is required and SQLite is statically linked.
- Release builds enable `overflow-checks = true` and `panic = "abort"` (see `Cargo.toml`). Arithmetic overflow panics in release, and panics terminate the process instead of unwinding.
