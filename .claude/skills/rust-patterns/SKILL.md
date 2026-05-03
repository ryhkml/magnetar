---
name: rust-patterns
description: Rust implementation, refactoring, review, and performance guidance grounded in The Rust Style Guide.pdf and the referenced Rust optimization guide. Use when Codex writes, edits, reviews, optimizes, benchmarks, or explains Rust code, Rust modules, macros, traits, impls, generics, match expressions, dependency choices, allocation patterns, hot loops, or performance tradeoffs. Prioritize rustfmt-aligned style, stdlib-first design, measured optimization, and cautious dependency selection.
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

## Style Defaults

- Prefer block indentation over visual indentation.
- Use trailing commas in comma-separated lists when the list spans multiple lines.
- Keep blank lines conservative: separate items and statements with zero or one blank line.
- Remove trailing whitespace, including comments and blank lines.
- Sort imports and module declarations according to the style guide's version-sort rules when editing those lists.

## Rust Code Guidance

- Preserve grep-friendly function declarations: keep `fn name` visible in the signature.
- Prefer expression-oriented Rust, for example assigning from `if` expressions instead of declaring then mutating where practical.
- Use `UpperCamelCase` for types and enum variants; use `snake_case` for fields, functions, methods, locals, and macros; use `SCREAMING_SNAKE_CASE` for constants and immutable statics.
- Prefer line comments (`//`, `///`) over block comments. Make comments complete sentences when they stand alone.
- Put doc comments before attributes and prefer outer doc comments except for crate-level or module-level docs.
- Format attributes one per line. Use one combined `derive` attribute unless preserving separate derives is semantically required while editing.
- Prefer named-field structs over tuple structs when the tuple struct grows beyond a few fields or becomes unclear.
- Use `where` clauses for complex generic bounds instead of forcing long generic clauses inline.
- In `match`, avoid leading `|` patterns, use block bodies for multi-statement arms or commented arms, and use trailing commas only for non-block arms.

## Dependency Gate

Before adding or upgrading a crate, answer:

1. Can `std` solve this clearly enough?
2. Is the crate widely used in Rust projects for this problem?
3. Is it actively maintained and documented?
4. Is the license acceptable for the repository?
5. Does it avoid pulling in disproportionate transitive dependencies?

If any answer is weak, prefer a stdlib implementation or ask before adding the crate.
