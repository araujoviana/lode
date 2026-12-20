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

### M1 — Platform-Independent Thin End-to-End Slice
- **Workspace crates** (zero `unsafe` across all 7 crates):
  - `crates/lode-core` — shared types, `LodeError`, trigram packing & `TrigramPlan`, narrow OS-abstraction traits (`VolumeSource`, `ChangeStream`, `AclChecker`, `ParserSandbox`, `PowerMonitor`).
  - `crates/lode-query` — plain-text-first query parser (`ext:`, `path:`, `source:`, `regex:`, `case:`, `word:`, phrases, negation, unclosed-quote fallback) + sound `regex-syntax` HIR-to-trigram planner (including Unicode long-s `\u{017F}` / Kelvin sign `\u{212A}` soundness and `nest_limit(64)`).
  - `crates/lode-name-index` — flat SoA arena, delta-varint filename trigram index, parallel `rayon` scan for `<3`-char/regex queries, path-separator normalization (`\` / `/`), ranking, Unicode soundness.
  - `crates/lode-content-index` — multiply-xorshift `TrigramHasher` (MIT attribution to `microsoft/tgrep`), bounds-checked LEB128 delta-varint postings, `And`/`All`/`Or`/`MatchAll` evaluation, UTF-8-safe snippet verifier reserving at least one span per positive term.
  - `crates/lode-fallback` — non-following recursive directory walk (symlink/junction loop guard), full-probe binary detector, and `read_text_bounded` (reparse rejection, early binary probe, TOCTOU size cap).
  - `crates/lode-engine` — coordinates indexing, skip ledger, metadata pre-filtering before disk reads, parallel verification, and brute-force oracle suite.
  - `crates/lode-cli` — `lode search` and `lode status --skipped` with human and `--json` output.
- **CI**: `.github/workflows/ci.yml` configured for `ubuntu-latest` (fmt, clippy, test, Windows cross-check), `windows-latest` (fmt, clippy, test), and `cargo audit` (runs once pushed to GitHub).
- **Independent review fixes applied**: Unicode long-s (`\u{017F}`) case-insensitive soundness in `build_literal_plan`; bounded TOCTOU file reader + early binary probe in `Engine`; negated quoted prefix handling; Windows `/` vs `\` `path:` normalization; multi-term snippet reservation; `u16::try_from` root guard; `union_sorted` capacity; `chars().count()` path penalty; `u32::try_from` line/col; CLI `unique_name_trigrams` display.

### Verification (after review fixes)
- `cargo fmt --all -- --check`: clean
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings
- `cargo test --workspace`: 53 passed, 0 failed (oracle includes long-s, `TooLarge`, `path:` separator normalization; CLI includes missing `--root`)
- `cargo check --target x86_64-pc-windows-msvc --workspace`: clean

---

## Remaining M1 Review Notes (Deferred to M2–M3)
- Shared helper dedup (`write_varint`/`read_varint`/`decode_postings` and `has_whole_word_boundary`) can move into `lode-core` during M2.
- `NameIndex::path_to_id` scoping by `SourceId` and duplicate-root guard in `Engine::index_folder` belong with M2 live overlay / multi-root persistence.
- `excluded_terms` case sensitivity alignment (`--case` propagation) and `regex` `size_limit` / `dfa_size_limit` tightening fit naturally in M3.

---

## Next
- **M2**: Persistence (`mmap` + BLAKE3 atomic snapshots), live `notify` watcher, exclusion rules, `scour`/`lode` skip-ledger enhancements, `lode purge`, and `PowerMonitor` / `yield_flag` throttling.
- **M3**: Segmented LSM content index with bounded external merge sort, compaction, `roaring` tombstones, full query grammar (`size:`, `date:`, `OR`), `encoding_rs`, `proptest`, and `cargo-fuzz` targets.

## Open Risks (Unresolved Until Real Windows Testing)
- **R1**: Real WSL2 ext4 `fanotify` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK` ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1).
- **R2**: Real NTFS MFT/USN throughput + directory `AccessCheck` ACL cache ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2).
- **R3**: GUI toolkit (`win32-d2d` vs `egui` vs `iced`) & process model ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3).
- **R4–R6**: 10 GB mixed-document corpus behavior, corporate GPO AppContainer fallback, unsigned binary SmartScreen/Defender notices.
