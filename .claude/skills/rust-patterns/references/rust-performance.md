# Rust Performance Notes

Source: <https://gist.githubusercontent.com/jFransham/369a86eff00e5f280ed25121454acec1/raw/1ba7c375757e27b852336f1f59d9b6ac9095592e/Rust%2520Optimization.md>. Use this as a compact checklist for optimization work. Keep the main skill DRY by putting performance details here instead of repeating them in `SKILL.md`.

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

- Reduce passes over data. Remember that each `collect` iterates over the input and often allocates.
- Prefer slices and iterators that let Rust keep safe code efficient.
- For repeated indexing into a slice, consider one upfront length assertion so LLVM can remove repeated bounds checks. Use unsafe indexing only when the invariant is proven, localized, documented, and benchmarked.
- Consider fixed-size chunk processing, such as `&[[T; N]]` or slice chunk APIs, when the input naturally groups into fixed widths.
- Manual loop unrolling is a last resort. Use it only when a benchmark shows it reduces expensive repeated work.
- Watch integer division by non-constant values. It can be much slower than addition or multiplication; use algebraic restructuring when it preserves correctness.
- Use floating-point math for division, logarithms, or trigonometry only when the precision and range tradeoff is correct for the domain.
- Structure independent computations so the compiler and CPU can exploit instruction-level parallelism and autovectorization.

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
