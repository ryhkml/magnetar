# Rust Style Guide Notes

Source: [The Rust Style Guide.pdf](../assets/The%20Rust%20Style%20Guide.pdf). Use these notes as a compact checklist, not as a replacement for reading the PDF when a disputed formatting detail matters.

## Formatting

- Follow the default Rust style. `rustfmt` is the practical default formatter; differences between the guide and `rustfmt` may indicate a bug in either.
- Prefer block indent over visual indent to reduce rightward drift and diff churn.
- Use trailing commas in comma-separated lists followed by a newline.
- Separate items and statements with zero or one blank line.
- Do not leave trailing whitespace.
- When sorting is required, use the guide's version-sort behavior: numeric chunks compare by numeric value, underscore sorts after space and before other characters, and non-lowercase identifiers sort before lowercase unless stated otherwise.

## Comments, Docs, and Attributes

- Prefer `//` line comments over `/* ... */` block comments.
- Put a single space after line comment sigils.
- Prefer comments on their own line. For trailing comments, put one space before the comment.
- Write standalone comments as complete sentences with initial capital and final period.
- Prefer `///` outer doc comments over `/** ... */`; use inner docs only for module-level or crate-level documentation.
- Put doc comments before attributes.
- Put each attribute on its own line. Format attribute argument lists like function calls.
- Use one `derive` attribute; preserve derived-name order when combining derives.

## Items and Imports

- Put `extern crate` statements first and alphabetically sorted when present.
- Put `use` statements and `mod foo;` declarations before other items; imports come before module declarations.
- Version-sort imports and module declarations, except `self` and `super` come first.
- Do not automatically move `#[macro_use]` module declarations because semantics may change.

## Items

- Function order and spacing: `[pub] [unsafe] [extern ["ABI"]] fn name(args) -> Ret { ... }`.
- Avoid comments inside function signatures.
- If a function signature does not fit on one line, break after `(` and before `)`, place each argument on its own block-indented line, and use a trailing comma.
- Put enum variants on separate lines. Small struct variants may stay on one line without a trailing field comma.
- Struct and union fields are indented once and end with trailing commas. Prefer unit structs over empty tuple or braced structs.
- Keep tuple structs on one line when possible. For more than a few fields, prefer a named-field struct.
- Format empty traits and impls on one line; otherwise break after `{` and before `}`.
- Prefer not to line-break trait bounds or impl signatures; use `where` clauses for complex bounds.

## Generics, Where Clauses, and Types

- Prefer one-line generic clauses. If multiline, break after `<` and before `>`, put each parameter on its own block-indented line, and use a trailing comma.
- Use spaces around `=` in associated type bounds.
- Prefer single-letter generic parameter names where appropriate.
- Put each `where` predicate on its own block-indented line and use trailing commas unless the clause ends with a semicolon.
- Keep type aliases on one line when they fit. If they do not, break before `=` and block-indent the right-hand side.
- Avoid line breaks in types. If needed, break at the outermost scope.
- Do not put spaces in ranges: use `0..10`, `x..=y`, and `..x.len()`.

## Expressions and Match

- Prefer Rust's expression-oriented style, such as `let x = if y { 1 } else { 0 };`.
- Keep small expression-context `if else` expressions on one line only when genuinely small.
- Always break after the opening brace and before the closing brace of a `match`.
- Use a trailing comma for a match arm if and only if the arm body is not a block.
- Do not start match arm patterns with `|`.
- Use a block arm for multiple statements, line comments, control-flow bodies, or bodies that do not fit beside the pattern.
- Never break after `=>` without using a block body.

## Names

- Types and enum variants: `UpperCamelCase`.
- Struct fields, functions, methods, local variables, and macros: `snake_case`.
- Constants and immutable statics: `SCREAMING_SNAKE_CASE`.
- For reserved words, use a raw identifier such as `r#crate` or a trailing underscore such as `crate_`; do not misspell the word.
