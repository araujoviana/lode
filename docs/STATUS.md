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

### M3 — Segmented LSM Content Index, Full Query Language, Multi-Encoding Extraction, Proptest & Fuzz (`e4e88b8`)
- `SizeFilter`/`DateFilter`, `OR` `term_groups`, `encoding_rs` multi-encoding extractor, `ExternalSegmentBuilder`, LSM compaction, single `lode_commit.json`, 4 `cargo-fuzz` targets (130/130 passing).

### M4 — PDF/Office Extractors, LZ4 Text Cache, Sandboxed Parser Worker & Security Hardening
- **`lode-ipc`** (`d22baf4`, hardened in M4 commit): Bounded binary framing `[b"LDIP"][ver][kind][len][payload]` (`MAX_FRAME_BYTES = 256 MiB`, incremental `take()` payload reader with 64 KiB initial cap), compact binary `ParseRequest` + JSON `ParseResponse`.
- **`lode-extractors`** (pure Rust, zero `unsafe`, 10 committed fixtures under `tests/fixtures/docs/`):
  - `zip_guard.rs`: `OLE_MAGIC` encrypted detection, entry count cap (20,000), declared + actual decompressed size enforcement (`entry.take(allowed + 1)`), compression ratio cap, `compressed == 0` guard, shared `total_decompressed` budget, `validate_zip_archive`.
  - `pdf.rs`: `lopdf 0.48` inside `catch_unwind`, `LoadOptions::max_decompressed_size`, `MAX_PDF_PAGES = 10_000`, cumulative remaining budget passed per page, `Corrupt` vs `NoExtractableText` distinction, 1-based `MatchLocation::PdfPage`.
  - `docx.rs`: `zip` + streaming `quick-xml` inside `catch_unwind`, balanced element tag stack (max depth 256), paragraph buffer stack (nested textboxes preserve outer paragraph text), strict deduplicated numeric `header`/`footer` parts, `MatchLocation::Paragraph`.
  - `xlsx.rs`: Streaming `quick-xml` after `validate_zip_archive` inside `catch_unwind` (**`calamine` removed** after M4 security review flagged dense grid OOM on sparse `A1`+`XFD1048576` sheets!), counts *every* `<c>` cell against `MAX_XLSX_CELLS = 500_000`, supports shared strings (`t="s"`, rich-text `<r><t>`, skips `<rPh>`), inline strings, booleans, numbers, skips errors, `MatchLocation::XlsxCell`.
  - `pptx.rs`: Numeric slide + notes ordering (rejecting leading zeros like `slide01.xml`), balanced tag stack, paragraph stack, `MatchLocation::PptxSlide`.
  - `LegacyOfficeExtractor` (`doc`/`xls`/`ppt` → `UnsupportedFormat`), `is_structured_doc_ext()`.
- **`lode-content-index`**: `TextCache` (`cache.rs`, zero `unsafe`) with `lz4_flex::compress_prepend_size`, pre-decompress size OOM guard, atomic `[b"LDC1"]` + trailing BLAKE3 verified before header parsing; `CompiledMatcher::verify_document` resolving `MatchLocation` spans via `partition_point`.
- **`lode-parser-worker`**: Out-of-process worker with Unix self-hardening (`RLIMIT_FSIZE=0`, `RLIMIT_CORE=0`, Linux `PR_SET_NO_NEW_PRIVS` with explicit `libc::c_ulong` args), `catch_unwind`, and `SkipReason::TooLarge` fallback on response encode overflow.
- **`lode-engine` & `lode-cli`**: `sandbox.rs` (`InProcessParserSandbox` + `SubprocessParserSandbox` with `env_clear()`, Windows `SystemRoot` preservation, fail-closed Windows Job Object wrapper, `max_memory_bytes` respawn, symlink-safe sibling worker discovery, non-blocking timeout detach); structured doc routing; versioned `content/cache_<commit_gen>.lz4` pinned in `lode_commit.json`; legacy `content_dir` symlink check; `purge_index_dir` cleanup even without `content/manifest.json`; `ChangeEvent::Rename` exclusion cleanup for both paths; CLI missing-worker warning on `stderr`.
- **`fuzz/`**: Added `fuzz_ipc`, `fuzz_pdf`, `fuzz_docx`, `fuzz_xlsx`, `fuzz_pptx` (9 total targets) + deterministic M4 fuzz smoke test.

### Verification (M4 after security review fixes)
- `cargo fmt --all -- --check`: clean
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings
- `cargo test --workspace`: **175 passed, 0 failed** (`lode-core` 9, `lode-query` 34 incl. proptest, `lode-extractors` 48 = 22 encoding + 26 doc fixtures/regressions, `lode-content-index` 26 incl. cache + verify + proptest, `lode-name-index` 13, `lode-fallback` 18, `lode-ipc` 6, `lode-engine` 17 incl. oracle + M2 + M3 + M4 real worker/timeout/crash/fuzz-smoke, `lode-cli` 4, `lode-parser-worker` 0)
- `cargo check --target x86_64-pc-windows-msvc --workspace`: clean (0 errors, 0 warnings)
- Workspace `unsafe` inventory:
  - Pre-existing (2): `Mmap::map` in `lode-name-index/src/snapshot.rs` and `lode-content-index/src/segment.rs` (non-symlink regular-file checks + BLAKE3 verification + `// SAFETY:`).
  - Added in M4 (all with `// SAFETY:` comments):
    - `lode-parser-worker/src/main.rs` (3 Unix calls): `setrlimit(RLIMIT_FSIZE)`, `setrlimit(RLIMIT_CORE)`, Linux `prctl(PR_SET_NO_NEW_PRIVS)`.
    - `lode-engine/src/sandbox.rs` (`#[cfg(windows)]` `win_job` module, 6 items): `Send for JobGuard`, `CloseHandle`, `CreateJobObjectW`, `mem::zeroed`, `SetInformationJobObject`, `AssignProcessToJobObject`.
    - Zero `unsafe` in `lode-ipc`, `lode-extractors`, `lode-content-index/{cache,verify}`, `lode-engine/src/lib.rs`, `lode-cli`.

---

## Deferred Review Notes (Tracked for M6 / M9 / M10)
- **M4 deferred items**:
  - Linux `seccomp-bpf` / Landlock sandbox + `RLIMIT_AS` tuning (and `PR_SET_PDEATHSIG = SIGKILL` + Unix process-group kill on timeout).
  - Bounded worker pool in `SubprocessParserSandbox` to avoid serializing parallel uncached structured-doc search fallbacks.
  - Windows `CREATE_SUSPENDED` spawn → assign Job Object → resume thread + AppContainer token restriction (verify on physical Windows).
  - Deduplicate `read_regular_bounded` into `lode-core::fs_util` with Unix `O_NOFOLLOW | O_NONBLOCK`.
  - Add `fuzz_text_cache` target in `fuzz/` and streaming `TextCache::load` (currently buffers ~2× file size in RAM).
- **Earlier M2/M3 deferred items**:
  - Pin versioned `content/manifest_<gen>.json` inside `lode_commit.json`.
  - Multi-pass bounded fan-in merge (64–128 spills/pass) in `ExternalSegmentBuilder::finish()`.
  - Batch `GlobSet` compilation (`from_rules`) and unexclude / `--no-default-excludes` support.
  - `chardetng` evaluation if broader legacy encodings are needed; BOM-less CJK UTF-16 detection.
  - Extend `fuzz_segment.rs` to binary segment files; extend `lode-name-index` 5,000-file brute-force oracle to M3 query fields.
  - Windows `NotifyWatcher` cross-batch `From`/`To` pairing, Windows `C:\` root/case-insensitive rename & lossless `OsStr` serialization, Windows DACL in `ensure_private_dir`, `blake3` SIMD vs `pure` benchmark on physical Windows (M10).

---

## Next
- **M5**: Windows hardware prototype gate ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) — WSL2 `fanotify` → NTFS MFT/USN/ACL → GUI shootout) + PowerShell installer/updater (`scripts/install.ps1`).
- **M6–M7**: NTFS service (`lode-ntfs-service` behind `VolumeSource` / `AclChecker`, tested on synthetic byte fixtures & disposable regular-file image on Linux) and native Linux WSL2 helper (`lode-wsl-helper`).

## Open Risks (Unresolved Until Real Windows Testing)
- **R1**: Real WSL2 ext4 `fanotify` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK` ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1).
- **R2**: Real NTFS MFT/USN throughput + directory `AccessCheck` ACL cache ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2).
- **R3**: GUI toolkit (`win32-d2d` vs `egui` vs `iced`) & process model ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3).
- **R4–R6**: 10 GB mixed-document corpus behavior, corporate GPO AppContainer fallback, unsigned binary SmartScreen/Defender notices.
