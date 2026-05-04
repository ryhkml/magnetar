---
name: rust-patterns
description: Rust implementation, refactoring, review, and performance guidance. Formatting defers to rustfmt (per The Rust Style Guide.pdf); efficiency, allocation, hot-path, binary-size, and footprint guidance lives in references/rust-performance.md. Use when Codex writes, edits, reviews, optimizes, benchmarks, or explains Rust code, modules, macros, traits, impls, generics, match expressions, dependency choices, allocation patterns, hot loops, binary size, monomorphization, or performance tradeoffs. Prioritize stdlib-first design, measured optimization, minimal footprint, and cautious dependency selection.
model: opus
---

# Rust Patterns

## Core Workflow

1. Read the local Rust code before changing behavior.
2. Use `rustfmt` defaults as the source of formatting truth unless the repository already has an explicit different formatter policy.
3. Apply the Rust Style Guide rules summarized in [references/rust-style-guide.md](references/rust-style-guide.md), sourced from [assets/The Rust Style Guide.pdf](assets/The%20Rust%20Style%20Guide.pdf), for formatting and naming.
4. Apply the optimization workflow summarized in [references/rust-performance.md](references/rust-performance.md) when the task touches performance, allocation, throughput, latency, binary size, or hot paths.
5. Prefer stdlib-first implementations. Reach for `std` APIs, iterators, traits, `Result`, `Option`, ownership, borrowing, and small local functions before adding crates.
6. Add an external dependency only when `std` would make the implementation materially worse for correctness, security, maintainability, performance, or scope.
7. When a dependency is justified, choose a popular and maintainable crate with active releases, clear ownership, documentation, license compatibility, and broad ecosystem use. Explain the reason in the final answer or code review.
8. Verify with the narrowest relevant checks, usually `cargo fmt --check`, `cargo clippy`, `cargo test`, and a benchmark/profile run when performance behavior changed.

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
