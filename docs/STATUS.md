# Lode Status

> **Last updated**: 2026-12-20  
> **Selected name**: **Lode** (`lode`)  
> **Development host**: Linux (`rustc 1.100.1` via user-local `rustup`, with `x86_64-pc-windows-msvc` target installed)  
> **Evidence policy**: Linux results are algorithmic/correctness checks only. Headline performance and Windows behavior (MFT/USN/ACL, WSL2 `fanotify`/transport, GUI toolkit & process model) remain **untested on real Windows**.

---

## Done

### Phase 1 — Planning & Linux Algorithmic Prototypes
- [DESIGN.md](DESIGN.md), [PLAN.md](PLAN.md), and [WINDOWS_TESTING.md](WINDOWS_TESTING.md) approved.
- MIT `LICENSE`, `THIRD_PARTY_NOTICES.md` (attributing `microsoft/tgrep` MIT ideas), `.gitignore`, and git repo initialized (`dda54a2`).

### M1 — Platform-Independent Thin End-to-End Slice (`3ad984f`)
- 7 crates, CI workflow (`.github/workflows/ci.yml`), brute-force oracle suite, CLI integration tests, independent review fixes (53/53 passing).

### M2 — Persistence, Live Watching, Exclusions, Diagnostics & Throttling (`ce72b2f`)
- Shared `lode-core` helpers, `mmap` + BLAKE3 snapshots/segments, versioned tombstones, `ExclusionRules`, `NotifyWatcher` (`notify 9.0.1`), throttling, symlink-safe `purge_index_dir`, review fixes (84/84 passing).

### M3 — Segmented LSM Content Index, Full Query Language, Multi-Encoding Extraction, Proptest & Fuzz
- **`lode-core`**: `SizeFilter`, `DateFilter`, Unix parent-directory `fsync` in `atomic_write_file`.
- **`lode-query`**: `OR` operator (`term_groups` mirroring `terms`), `size:` (operators, units, ranges), `date:` / `modified:` (pure-Rust Howard Hinnant civil calendar, relative shortcuts), `REGEX_NEST_LIMIT`, plus 3 × 512 `proptest` soundness checks (zero false negatives across ASCII & Unicode fold edge cases).
- **`lode-extractors`**: Extensible `DocumentExtractor` trait & `ExtractorRegistry`, `PlainTextExtractor` (`encoding_rs`: BOM-first, UTF-16LE/BE heuristic, binary NUL rejection, UTF-8 fast path, conservative Shift_JIS detector avoiding Win-1252 `0xE0..=0xEF` accented-word misreads, Win-1252/Latin-1 fallback), 10 committed encoding fixtures, decoded control-char/NUL density checks for UTF-16.
- **`lode-content-index`**: Bounded-batch `ExternalSegmentBuilder` (`external.rs`, MIT attribution to `microsoft/tgrep`), streaming LSM `compact()` + `should_compact()`, `OR` `term_groups` + `excluded_case_sensitive`, `contains_doc()` preventing phantom tombstones for non-content docs, stateful `proptest` vs `BTreeMap` oracle.
- **`lode-name-index`**: `SizeFilter`, `DateFilter`, `OR` `term_groups`, `excluded_case_sensitive`, non-symlink check before `Mmap::map`.
- **`lode-engine` & `lode-cli`**: Single top-level `lode_commit.json` with versioned `name_<gen>.idx` snapshots and persisted user exclusions; `ExtractorRegistry` multi-encoding integration; bounded `skip_ledger` (`10_000` retained, exact total count); `lode compact` subcommand; 500-case deterministic mutation-fuzz smoke test.
- **`fuzz/`**: Standalone `cargo-fuzz` workspace with `fuzz_query`, `fuzz_snapshot`, `fuzz_segment`, `fuzz_text_extractor`.

### Verification (M3 after review fixes)
- `cargo fmt --all -- --check`: clean
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings
- `cargo test --workspace`: 130 passed, 0 failed (`lode-core` 9, `lode-query` 34 incl. proptest, `lode-extractors` 22 incl. Win-1252 & UTF-16-BOM regressions, `lode-content-index` 16 incl. external sort + compaction + proptest, `lode-name-index` 13, `lode-fallback` 18, `lode-engine` 14 incl. oracle + M2 + M3 + fuzz smoke, `lode-cli` 4 incl. compact/OR/size)
- `cargo check --target x86_64-pc-windows-msvc --workspace`: clean (0 errors, 0 warnings)
- Total `unsafe` blocks across workspace: **2** (both `Mmap::map` with non-symlink regular-file checks, explicit `// SAFETY:` comments, and full BLAKE3 verification before parsing)

---

## Deferred M3 Review Notes (Tracked for M4 / M6 / M10)
- Pin versioned `content/manifest_<gen>.json` inside `lode_commit.json` (closes the crash window between `content/manifest.json` write and `lode_commit.json` write).
- Multi-pass bounded fan-in merge (64–128 spills/pass) in `ExternalSegmentBuilder::finish()` to prevent `EMFILE` past ~1,000 spill files.
- Batch `GlobSet` compilation (`from_rules`) and unexclude / `--no-default-excludes` support.
- `chardetng` evaluation if broader legacy non-UTF-8 encodings are needed; BOM-less CJK UTF-16 detection.
- Extend `fuzz_segment.rs` to fuzz `lookup.bin`, `postings.bin`, `docs.bin`, and `tombstones_*.roar`; extend `lode-name-index` 5,000-file brute-force oracle to cover `term_groups`/`size`/`date`/`excluded_case_sensitive`.
- Earlier M2 items carried forward: Windows `NotifyWatcher` cross-batch `From`/`To` pairing, Windows `C:\` root/case-insensitive rename & lossless `OsStr` serialization, Windows DACL in `ensure_private_dir`, `blake3` SIMD vs `pure` benchmark on physical Windows (M10).

---

## Next
- **M4**: PDF (`pdf_oxide`), DOCX/PPTX (`zip` + `quick-xml`), XLSX (`calamine`), `cache.lz4` extracted-text + location-anchor cache, corrupt/encrypted/zip-bomb/oversized fixtures, and sandboxed `lode-parser-worker` (AppContainer + Job Object behind `ParserSandbox` on Windows; `rlimit`/timeout runner on Linux).
- **M5**: Windows hardware prototype gate ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) — WSL2 `fanotify` → NTFS MFT/USN/ACL → GUI shootout).

## Open Risks (Unresolved Until Real Windows Testing)
- **R1**: Real WSL2 ext4 `fanotify` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK` ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1).
- **R2**: Real NTFS MFT/USN throughput + directory `AccessCheck` ACL cache ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2).
- **R3**: GUI toolkit (`win32-d2d` vs `egui` vs `iced`) & process model ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3).
- **R4–R6**: 10 GB mixed-document corpus behavior, corporate GPO AppContainer fallback, unsigned binary SmartScreen/Defender notices.
