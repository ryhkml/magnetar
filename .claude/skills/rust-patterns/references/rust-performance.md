# Rust Performance Notes

Compact checklist for optimization, allocation, hot-path, and binary-footprint work. Keep the main skill DRY by putting performance details here instead of repeating them in `SKILL.md`. Read this whenever the task touches performance, allocation, throughput, latency, binary size, or hot paths.

## Optimization Workflow

1. Start with readable, maintainable Rust. Do not trade clarity for speed unless there is a measured reason.
2. Avoid blind optimization. Use a profiler, benchmark, or clearly identified flaw such as excessive cloning, repeated allocation, or an obviously poor algorithm.
3. Optimize cumulative runtime, not just the slowest-looking function. A tiny saving in a hot loop can matter more than a large saving in one-time setup.
4. Improve algorithms before micro-optimizing implementation details. Check complexity on realistic input sizes.
5. Keep correctness tests in place before changing performance-sensitive code, then benchmark before and after.
6. Repeat microbenchmarks and watch variance. Treat tiny wins as suspect unless they survive repeated runs.

## Data Layout and Allocation

- Keep data small and close together so the CPU can use cache effectively.
- Prefer contiguous representations over pointer-heavy ones. For matrices or grids, prefer a flat `Vec<T>` with dimensions, or fixed arrays such as `[[T; N]; M]` when sizes are static, over `Vec<Vec<T>>` unless rows must be independently growable.
- Avoid linked or deeply nested heap structures for large, frequently scanned data.
- Avoid unnecessary `Box<T>` when `T` has a known size. Use `Box` when ownership, recursion, trait objects, or heap placement are genuinely needed.
- Prefer references, generics, `impl Trait`, or enum-based dispatch before boxed trait objects when static dispatch is practical.
- Keep mutation local when possible. Writing local variables is easier for the optimizer than writing through layers of pointers or mutable references.
- Make hot functions pure where practical; pure functions are easier to benchmark and optimize because they avoid indirect reads and writes.

## stdlib-first With Performance

- First try `std` containers and APIs: arrays, slices, `Vec`, `HashMap`, iterators, `Cow`, `Arc`, `Rc`, and borrowing patterns.
- Consider an external crate only after the dependency gate in `SKILL.md`.
- For small, frequently allocated variable-length data, stack-backed crates such as `smallvec` can be appropriate only when profiling shows allocation or cache locality is a real bottleneck and the crate passes the dependency gate.
- Do not add a crate for a local optimization that can be solved clearly with a small stdlib helper.

## Loops and Hot Paths

- Reduce passes over data. Each `collect` iterates and often allocates; favor a single iterator chain over intermediate `Vec`s.
- Prefer slices and iterators so Rust keeps safe code efficient. `Vec::extend_from_slice` uses `memcpy` for `Copy` types; prefer it over per-element `extend`.
- For repeated indexing into a slice, hoist one upfront length assertion (e.g., `assert!(i + N <= s.len())`) so LLVM can remove the inner bounds checks. This is the safe-code first move. Reach for `unsafe` indexing only when (a) bounds-check removal failed in profile, (b) the invariant is proven and locally documented, and (c) a benchmark confirms the win. Recall that a release profile with `overflow-checks = true` and `panic = "abort"` (as in this repo) makes `unsafe` regressions harder to recover from.
- Consider fixed-size chunk processing (`&[[T; N]]`, `chunks_exact`, `chunks_exact_mut`) when the input naturally groups into fixed widths; the exact variants enable better codegen than `chunks`.
- Mark cold/error/slow paths with `#[cold]` so the compiler keeps them out of the hot icache footprint; pair with `#[inline(never)]` on dedicated error builders.
- For atomics in counters or flags, default to `Ordering::Relaxed`; only escalate to `Acquire`/`Release` or `SeqCst` when there is a documented happens-before requirement. `SeqCst` is the most expensive ordering on most architectures.
- Manual loop unrolling is a last resort; use only when a benchmark shows it reduces repeated work.
- Watch integer division by non-constant values; it is often much slower than add or multiply. Restructure algebraically when correctness is preserved.
- Use floating-point math for division, logarithms, or trigonometry only when the precision and range tradeoff is correct for the domain.
- Structure independent computations so the compiler and CPU can exploit instruction-level parallelism and autovectorization.

## Allocation Patterns

- Preallocate when the size is known or estimable: `Vec::with_capacity`, `String::with_capacity`, `HashMap::with_capacity_and_hasher`. A growth from zero to N causes `log2(N)` reallocations and copies.
- Reuse buffers across iterations. `Vec::clear` and `String::clear` retain capacity; pass a `&mut Vec<T>` scratch buffer through the loop instead of allocating per iteration. The same pattern applies to `String` join buffers and serialization scratch space.
- Design parameters for the cheapest call site: take `&str` over `String` and `&[T]` over `Vec<T>` unless the function genuinely takes ownership. When the function may need to allocate sometimes, return `Cow<'_, str>` or take `impl Into<String>` so the caller is not forced to allocate up front.
- `format!` always allocates. In a hot path, `write!` into an existing `String`/`Vec<u8>` or use `push_str` / `push`. Reserve `format!` for the cold construction path.
- Audit `.clone()`, `.to_string()`, and `.to_owned()` along hot paths. Many are added to silence the borrow checker; they often disappear when lifetimes are restructured or a borrow is lifted to the caller.
- For enums where one variant is much larger than the others, the whole enum is sized for the biggest variant. Box the heavy variant (`MyEnum::Big(Box<Heavy>)`) when small variants dominate by frequency. Verify with `std::mem::size_of` and Clippy's `large_enum_variant` lint.
- The default `HashMap` uses SipHash for DoS resistance, which is not free. For trusted inputs and small integer-like keys, `BTreeMap` may win on small N. Switching to a non-stdlib hasher is a dependency decision: route it through the dependency gate in `SKILL.md` and require a benchmark.

## Binary Size and Footprint

- Release-profile knobs that materially shrink binary size, in roughly decreasing impact: `lto = "fat"`, `codegen-units = 1`, `opt-level = "z"` (aggressive size) or `"s"` (size with less perf loss), `strip = "symbols"`, `panic = "abort"`. Combine with measurement; some combinations regress runtime.
- Monomorphization is the largest hidden source of bloat. A generic `fn process<T: Trait>(...)` is compiled per concrete `T`. When the body is large but does not depend on `T` for hot work, split it: a thin generic shim that converts to a non-generic inner function (`fn process_inner(args: &dyn Trait)` or a non-generic helper taking concrete types). One body is emitted; the API stays ergonomic.
- Prefer `&dyn Trait` or `&mut dyn Trait` at module/API boundaries when the call is not in a tight loop. Reserve generics for hot inner functions where the indirection cost would dominate.
- Audit dependency `features` in `Cargo.toml`. Default features often pull in heavy transitive code (TLS backends, regex Unicode tables, async runtimes). Disable defaults with `default-features = false` and re-enable only what is used. The repo already pins `rusqlite` with the `bundled` feature for this reason; apply the same scrutiny to new crates.
- Avoid `#[derive]` you do not use (`Debug`, `Clone`, `serde::Serialize`). Each derive expands to code per type. Add them when first used, not preemptively.
- Watch large `const` arrays and embedded assets: they land in the binary verbatim. Gate optional resources behind features or load at runtime when they are not on the hot path.

## Inlining, LTO, and Release Settings

- Do not add `#[inline(always)]` as a reflex. It can bloat code and hurt instruction-cache behavior.
- Use `#[inline]` sparingly for tiny hot functions, trait-like accessors, or cross-crate functions that commonly receive constant parameters.
- Consider release LTO when cross-crate inlining could matter and the compile-time cost is acceptable. Benchmark the tradeoff.
- Consider `panic = "abort"` only for release profiles where losing unwinding behavior is acceptable and benchmarks show a benefit.

## Review Checklist

- Is the performance problem measured or obvious enough to justify action?
- Did the change reduce algorithmic work, allocation, indirection, copying, or repeated checks?
- Does the code remain readable enough to maintain?
- Are safety invariants preserved without reaching for `unsafe` unnecessarily?
- Are benchmark inputs representative of production usage?
- Did the final answer explain the performance tradeoff and any dependency choice?
