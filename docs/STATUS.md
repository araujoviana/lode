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
- 7 crates (`lode-core`, `lode-query`, `lode-name-index`, `lode-content-index`, `lode-fallback`, `lode-engine`, `lode-cli`), CI workflow (`.github/workflows/ci.yml`), brute-force oracle suite, CLI integration tests, independent review fixes (53/53 passing).

### M2 — Persistence, Live Watching, Exclusions, Diagnostics & Throttling
- **`lode-core`** (`59f2dac`):
  - Shared `varint.rs` (bounds/overflow-checked LEB128 delta postings, intersect/union), `text.rs` (`has_whole_word_boundary`, regex safety limits), and `fs_util.rs` (`atomic_write_file` via `NamedTempFile::persist`, `ensure_private_dir` with `DirBuilderExt::mode(0o700)` and symlink refusal on Unix).
- **`lode-name-index`**:
  - Switched to shared `lode_core::varint`/`text` helpers and tightened `RegexBuilder` limits.
  - Scoped `path_to_id` by `(SourceId, PathBuf)`; added `RoaringBitmap` tombstones, `upsert_record`, `remove_path` (recursive dir), `rename_path` / `rename_path_detailed` (returning rewritten descendant entries), `set_stale` / `set_source_stale`, `source_doc_ids`.
  - Atomic `LDNM` snapshot (`snapshot.rs`) via `memmap2::Mmap` (1 isolated `unsafe` block with `// SAFETY:`), verifying full BLAKE3 hash, `parent_id` bounds + cycle detection, and `path_to_id` bounds before decoding.
- **`lode-content-index`**:
  - Switched to shared `lode_core::varint`/`text` helpers and tightened `RegexBuilder` limits.
  - Immutable mmap'd segments (`seg_<gen>/{lookup.bin, postings.bin, docs.bin}`), versioned `tombstones_<gen>.roar` written before atomic `manifest.json` commit, `checked_add(1)` generation exhaustion guard, bounded regular-file reads on manifest/tombstones, strict `seg_<u64>` / `tombstones_<u64>.roar` non-symlink orphan cleanup with Windows-safe deferred deletion (attributed to `microsoft/tgrep` MIT).
  - 1 isolated `unsafe` block (`Mmap::map` with `// SAFETY:`, 0-byte `MappedBytes::Empty` guard, full BLAKE3 verification).
- **`lode-fallback`**:
  - `ExclusionRules` (`globset`: `default_desktop()` `ContentOnly` defaults for `.git`, `node_modules`, `target`, `$Recycle.Bin`, `System Volume Information`; backslash normalization; `All` precedence).
  - `walk_folder_with_exclusions` + FIFO/special-file rejection in `read_text_bounded`.
  - `NotifyWatcher` (`notify 9.0.1`, `ChangeStream`) with burst coalescing, batch cap (`4096`), error surfacing, and metadata-only churn suppression.
- **`lode-engine` & `lode-cli`**:
  - `EngineConfig`, `open_or_create`, `save`, duplicate-root reconciliation (preserving content when paused), `apply_changes` (including re-indexing renamed dir descendants), `PowerMonitor` + RAII foreground `yield_flag`, symlink-safe verified `purge_index_dir` (refuses unrelated dirs and symlinks).
  - CLI subcommands: `lode index`, `lode search` (persisted `--index-dir` or ad-hoc `--root`), `lode status --skipped`, `lode purge --yes`.
- **`blake3` cross-check note**: Enabled `features = ["pure"]` so `cargo check --target x86_64-pc-windows-msvc` succeeds from Linux with zero C toolchain dependencies (revisit SIMD benchmark tradeoff in M10).

### Verification (M2 after review fixes)
- `cargo fmt --all -- --check`: clean
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings
- `cargo test --workspace`: 84 passed, 0 failed (`lode-core` 8, `lode-query` 22, `lode-name-index` 11, `lode-content-index` 12, `lode-fallback` 18, `lode-engine` 10 incl. oracle + M2 persistence/live/rename/purge/throttle, `lode-cli` 3)
- `cargo check --target x86_64-pc-windows-msvc --workspace`: clean (0 errors, 0 warnings)
- Total `unsafe` blocks across workspace: **2** (both `Mmap::map` with explicit `// SAFETY:` comments and BLAKE3 verification before parsing)

---

## Deferred M2 Review Notes (Tracked for M3 / M6 / M10)
- Single top-level atomic commit manifest uniting versioned `name_<gen>.idx`, `content/manifest.json`, and `roots` (fixes cross-store split-brain and Windows sharing violation on overwriting mapped `name.idx`) — M3.
- Windows `NotifyWatcher` cross-batch `RenameMode::From` / `To` pairing (without `RenameMode::Both`) or `notify-debouncer-full` — M6/M8 Windows validation.
- Windows `C:\` root parent-path & case-insensitive descendant stripping, plus lossless `OsStr` path serialization — M6.
- Persisting CLI `--exclude` rules into config/index dir, parent-directory `fsync` on Unix, and bounded `skip_ledger` retention — M3.
- `blake3` `pure` vs SIMD cold-start benchmark — M10 (on physical Windows).
- Explicit Windows per-user DACL hardening in `ensure_private_dir` — M6 (with `windows` crate).

---

## Next
- **M3**: Segmented LSM content index (bounded 64 MiB external merge sort, background compaction, single top-level commit manifest), full query grammar (`size:`, `date:`, `OR`, `--case` alignment on exclusions), `lode-extractors` (`encoding_rs`), `proptest`, and `cargo-fuzz` targets.
- **M4**: PDF (`pdf_oxide`), DOCX/PPTX (`zip` + `quick-xml`), XLSX (`calamine`), `cache.lz4`, and sandboxed `lode-parser-worker`.

## Open Risks (Unresolved Until Real Windows Testing)
- **R1**: Real WSL2 ext4 `fanotify` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK` ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1).
- **R2**: Real NTFS MFT/USN throughput + directory `AccessCheck` ACL cache ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2).
- **R3**: GUI toolkit (`win32-d2d` vs `egui` vs `iced`) & process model ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3).
- **R4–R6**: 10 GB mixed-document corpus behavior, corporate GPO AppContainer fallback, unsigned binary SmartScreen/Defender notices.
