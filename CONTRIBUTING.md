# Contributing to Lode

Thanks for your interest in Lode. Contributions are welcome for bug fixes, extractors, tests, benchmarks, and documentation.

## Prerequisites

- Rust 1.88 or newer (installed via `rustup`).
- For cross-checking Windows code from Linux:
  ```bash
  rustup target add x86_64-pc-windows-msvc
  ```
- Optional for packaging/testing on Windows:
  - .NET SDK with WiX v5 CLI: `dotnet tool install --global wix --version 5.*`
  - WSL2 with a Linux distro for helper integration tests.

## Development workflow

Lode uses a test-first workflow:

1. Write a failing test describing the desired behavior (compare index changes against a brute-force oracle where relevant).
2. Confirm the test fails for the expected reason.
3. Implement the smallest clean change that makes it pass.
4. Keep `unsafe` code isolated behind narrow interfaces with `// SAFETY:` comments.

## Checks before opening a pull request

Run the same checks enforced by `.github/workflows/ci.yml`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

If developing on Linux, also verify Windows compilation:

```bash
cargo check --target x86_64-pc-windows-msvc --workspace
```

Note: Do not treat Linux or Wine benchmark numbers as Windows performance evidence. Headline benchmarks must come from a documented physical Windows PC.

## Adding a new document extractor

1. Implement the extractor in `crates/lode-extractors/` returning structured spans (`Page`, `Line`, `Sheet!Cell`, `Slide`, or paragraph locations).
2. Keep parsing strictly bounded in time, memory, and decompressed output size, and route untrusted binary formats through `lode-parser-worker`.
3. Add small fixture files (including corrupt, encrypted, and oversized cases) and a fuzz target under `fuzz/` if appropriate.
4. Update `docs/STATUS.md` and `CHANGELOG.md`.
