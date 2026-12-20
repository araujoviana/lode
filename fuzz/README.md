# Fuzz Targets for Lode

Standalone `cargo-fuzz` workspace (kept outside the root workspace so regular
builds and tests run cleanly on stable Rust).

## Targets

- `fuzz_query` — arbitrary UTF-8 strings into `lode_query::parse_query_at` and `build_query_plan`.
- `fuzz_snapshot` — arbitrary bytes into `NameIndex::load_snapshot` (including corrupt/truncated/valid-header inputs).
- `fuzz_segment` — arbitrary bytes written as `manifest.json` / `lookup.bin` / `postings.bin` / `docs.bin` into `ContentIndex::open`.
- `fuzz_text_extractor` — arbitrary bytes into `PlainTextExtractor::extract` (BOM, UTF-16 heuristics, Shift_JIS, Win-1252, binary rejection).

## Usage (requires nightly + `cargo-fuzz`)

```bash
cargo +nightly fuzz run fuzz_query -- -max_total_time=60
cargo +nightly fuzz run fuzz_snapshot -- -max_total_time=60
cargo +nightly fuzz run fuzz_segment -- -max_total_time=60
cargo +nightly fuzz run fuzz_text_extractor -- -max_total_time=60
```
