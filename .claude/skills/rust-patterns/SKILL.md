---
name: rust-patterns
description: Rust implementation, refactoring, review, and performance guidance for this repository (stable toolchain, stdlib-first). Use whenever writing, editing, reviewing, optimizing, benchmarking, or explaining Rust code — functions, modules, macros, traits, impls, generics, match expressions, dependency choices, allocation patterns, hot loops, binary size, monomorphization, or performance tradeoffs — even when the request doesn't say "Rust" but touches .rs files or Cargo.toml. Formatting defers to rustfmt (references/rust-style-guide.md); efficiency, allocation, hot-path, and binary-size guidance lives in references/rust-performance.md.
---

# Rust Patterns

## Core Workflow

1. Read the local Rust code before changing behavior.
2. Use `rustfmt` defaults as the source of formatting truth unless the repository already has an explicit different formatter policy.
3. Apply the Rust Style Guide rules summarized in [references/rust-style-guide.md](references/rust-style-guide.md), sourced from [assets/The Rust Style Guide.pdf](assets/The%20Rust%20Style%20Guide.pdf), for formatting and naming.
4. Apply the optimization workflow summarized in [references/rust-performance.md](references/rust-performance.md) when the task touches performance, allocation, throughput, latency, binary size, or hot paths.
5. Prefer stdlib-first implementations. Reach for `std` APIs, iterators, traits, `Result`, `Option`, ownership, borrowing, and small local functions before adding crates. Route any new or upgraded crate through the Dependency Gate below and explain the choice in the final answer or review.
6. Verify with the project's checks: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and a benchmark/profile run when performance behavior changed.

## Project Constraints

- Stable toolchain only. Never introduce `#![feature(...)]` or nightly-only syntax; CLAUDE.md's Toolchain section lists known pitfalls (e.g. `if let` guards in match arms on `rustc < 1.94`).
- The release profile sets `panic = "abort"` and `overflow-checks = true`. Any panic terminates the whole process — including the daemon — and arithmetic overflow panics in release. Avoid `unwrap()`/`expect()` outside tests and use checked/saturating/wrapping arithmetic on untrusted input such as packet bytes.
- Pair every `unsafe` block with a `// SAFETY:` comment stating the invariant that upholds it.

## Code Guidance

- Trust `rustfmt` for layout. Detailed formatting and naming rules live in [references/rust-style-guide.md](references/rust-style-guide.md); read on demand when a disputed formatting or naming detail appears.
- Preserve grep-friendly function declarations: keep `fn name` visible in the signature.
- Prefer expression-oriented Rust (assign from `if`/`match` instead of declaring then mutating).
- Use `where` clauses for complex generic bounds. Reach for `impl Trait` or `&dyn Trait` at API boundaries when generics would force monomorphization without a measured win — see the binary-size section in `rust-performance.md`.

## Dependency Gate

Before adding or upgrading a crate, answer:

1. Can `std` solve this clearly enough?
2. Is the crate widely used in Rust projects for this problem?
3. Is it actively maintained and documented?
4. Is the license acceptable for the repository?
5. Does it avoid pulling in disproportionate transitive dependencies?

If any answer is weak, prefer a stdlib implementation or ask before adding the crate.
