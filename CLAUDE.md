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
cargo clippy --all-targets -- -D warnings -W clippy::pedantic -W unreachable_pub
./scripts/install.sh                        # Build, install/update /usr/bin/magnetar for user-run tracing.
./scripts/install.sh --daemon               # Build, install/update the binary, and enable/start the daemon.
./scripts/install.sh --daemon --reset       # Reset daemon history, reports, and SQLite data before starting fresh.
./scripts/uninstall.sh --yes                # Fully remove the default binary, daemon, data, user, and group.
```

## Coding Style & Naming Conventions

Follow `rustfmt` and Rust idioms. Use `snake_case` for modules, functions, and locals; `UpperCamelCase` for types and enum variants; and `SCREAMING_SNAKE_CASE` for constants (no `G_` prefix on `static` items).

- **Naming**: Omit `get_` prefixes (`fn name()`, not `fn get_name()`). Use `as_` (cheap borrow), `to_` (allocating), and `into_` (consuming) for conversions, and `iter()` / `iter_mut()` / `into_iter()` for iterators.
- **Stdlib First (Deprecated -> Better)**: Prefer stdlib and existing dependencies over new crates; do not add `lazy_static`, `once_cell`, `parking_lot`, `crossbeam`, `thiserror`, or `anyhow` unless a measured need justifies them. Use `std::sync::OnceLock` or `std::sync::LazyLock` for lazy statics, `Atomic*` instead of `Mutex` for shared scalar counters or flags, `Vec` or `VecDeque` instead of `LinkedList`, `as` or `TryFrom` instead of `mem::transmute`, and `?` instead of `try!()`.
- **Types & Call Sites**: Give multi-field values of the same type named fields (a struct, or an enum instead of `Option<Option<T>>`), and use an enum instead of a `bool` parameter when `true`/`false` is not obvious at call sites. Avoid `impl Into<T>` parameters in application code. Bind multi-step iterator chains to a local variable rather than placing them in a `for` header, and prefer a `for` loop over `.for_each()`.
- **No Code Comments**: Keep source files free of comments (`//`, `///`, `//!`, `/* ... */`); express intent through types and names (see NS02 for `expect("reason")` on proved invariants). Only configuration files and shell scripts may carry comments.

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

Every crate change follows **Parse, Don't Validate** and **NO SLOP** (NS01–NS12):

- **Parse, Don't Validate (NS01 — Types carry the meaning)**: Parse untrusted inputs (packet bytes, DNS labels, IPC messages, CLI arguments, SQLite rows) into narrow domain types at the boundary so invalid states are unrepresentable. Pass the parsed type inward instead of re-validating raw strings or byte slices, and keep invariant-bearing fields private rather than exposing mutable state.
- **Never Panic on Input (NS02)**: Release builds enable `overflow-checks = true` and `panic = "abort"`, so any panic kills the daemon or TUI. Never use `unwrap()`, `expect()`, unchecked indexing, raw `&str` byte slicing, or unchecked arithmetic on network bytes, IPC payloads, CLI input, or database rows; use `.get()`, `str::get`, `checked_*`, `saturating_*`, and `std::env::args_os()`. Reserve `unwrap()`/`expect()` for tests and structurally impossible failures, preferring `expect("reason")` outside tests to state the invariant without a comment.
- **Typed Errors, Never Swallowed (NS03)**: Propagate failures through explicit error types and handle `#[must_use]` results. Never discard errors with `let _ =` or fallback defaults where failure loses data or hides corruption (only non-propagatable teardown such as terminal restore in `Drop` may ignore errors).
- **Ownership Is Designed, Not Appeased (NS04)**: Never change code solely to satisfy the borrow checker. Do not add `.clone()`, `.to_vec()`, `.to_owned()`, `Rc`/`Arc`, `RefCell`/`Cell`, `Box`, integer indices replacing references, artificial struct/function splits, extra lifetimes, or `unsafe` just to make code compile; fix the ownership model and data flow instead.
- **Isolate `unsafe` (NS05)**: Keep `unsafe` confined to explicit FFI boundaries (`src/capture.rs`, `src/modes.rs`) with minimal blocks whose invariants are enforced by the surrounding safe API. Keep parsing, tracking, storage, and UI safe Rust.
- **Pure Core, Effects at the Edge (NS06)**: Keep packet parsing, attribution, watchlist matching, grouping, and formatting pure and deterministic; keep sockets, SQLite I/O, filesystem writes, clocks, and terminal I/O at the edges.
- **Performance & Hot Paths**: On per-packet and per-tick paths, borrow (`&str`, `&[T]`, `Cow<'_, str>`) when data passes through unchanged, look up with `HashMap::get_mut` before cloning a key for `.entry()`, use `.bytes()` for ASCII checks, prefer `.iter()`/`.enumerate()` and slice patterns over index loops, chain iterators without an intermediate `collect::<Vec<_>>()`, and use `with_capacity` or fixed-size arrays when sizes are known. Always measure in `--release` before adding optimization complexity such as caches or object pools, prioritizing algorithm and data structure choices first.
- **DRY, KISS, YAGNI, and Structure (NS07–NS10)**: Reuse helpers (`src/dns.rs`, `src/format.rs`, `src/tracker.rs`) before writing new ones. Avoid feature toggles, single-impl traits, and OOP via `Deref`. Split functions only by distinct responsibility, never by line count, and keep diffs surgical while preserving module boundaries.
- **Root Causes (NS11)**: Fix byte-level parser bugs, redraw triggers, and SQLite writers at their source rather than patching tests or papering over symptoms.

## Testing Guidelines & Pre-Handoff Gate (NS12)

Add focused unit tests near the changed code: explicit byte fixtures for parsers, in-memory SQLite for storage, and app/row-layer tests for UI state. Every `#[allow(...)]` or `#[expect(...)]` must state its `reason = "..."`; never add a blanket `#![allow(clippy::pedantic)]`.

End every code change with these checks passing on stable `rustc`:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings -W clippy::pedantic -W unreachable_pub
cargo test
cargo build
```

## Security & Configuration Tips

Packet capture requires Linux capability access. Keep `/usr/bin/magnetar` root-owned, group-restricted, and limited to `cap_net_raw+ep`. Do not grant `cap_net_admin` unless a future backend requires it. Do not persist raw payloads; metadata previews must remain sanitized and live-only.

## Gotchas

- When the daemon socket at `/run/magnetar/` is reachable, the TUI runs in viewer mode and `--interface` / `--db` flags are ignored. Stop the daemon to use direct-capture flags.
- Auto interface detection (`default_interface` in `src/capture.rs`) first probes the active egress interface via a UDP route lookup (`outbound_interface`), then falls back to `default_route_interface`, which reads `/proc/net/route` (main routing table only). The UDP probe is the only path that sees policy-routed interfaces whose default route lives in a separate table (e.g. WireGuard `wg0` brought up by `wg-quick`). Because of this, `packaging/systemd/magnetar.service` must keep `AF_INET AF_INET6` in `RestrictAddressFamilies`; removing them makes the probe fail under the daemon sandbox and the daemon never switches to such interfaces. `IPAddressDeny=any` still blocks all real IP traffic.
- `rusqlite` is built with the `bundled` feature, so no system `libsqlite3` is required and SQLite is statically linked.
- Release builds enable `overflow-checks = true` and `panic = "abort"` (see `Cargo.toml`). Arithmetic overflow panics in release, and panics terminate the process instead of unwinding.
