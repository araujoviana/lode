# Implementation Plan (Phase 2 Milestones — Linux-First, Windows-Gated)

> **Status**: Approved (2026-12-20) — **Lode** selected; Phase 2 in progress.  
> **Host/target split**: Platform-independent crates (index, query engine, document extraction, CLI, IPC, fallback scanner) and the Linux WSL2 helper are built and tested natively on this Linux machine. Windows-specific code stays behind narrow traits in `lode-core`, is cross-checked for `x86_64-pc-windows-msvc` locally (once a Windows stdlib target is approved/installed), and is compiled and tested on GitHub Actions `windows-latest` runners after push. **Wine and Linux measurements are never treated as evidence for Windows behavior or performance.**  
> **Host safety**: Never mount, read, write, or modify any Windows partition or host block device on this Linux machine. NTFS parser tests use synthetic byte fixtures and/or a disposable regular-file disk image only.  
> **Working discipline**: Test-first (failing test → minimal fix → refactor). Every milestone ends with: (1) tests passing, (2) independent subagent review for correctness, security, and needless complexity, (3) small working git commits, and (4) an updated `docs/STATUS.md`.

---

## Milestone Dependency Graph

```text
M1 (Platform-Independent Thin Slice: workspace + CLI + oracle)   [Linux-built & tested]
 │
 ├──► M2 (Persistence, Live Watching, Exclusions, Diagnostics)   [Linux-built & tested]
 │     │
 │     ├──► M3 (LSM Content Index, Full Query, Encodings, Fuzz)  [Linux-built & tested]
 │     │     │
 │     │     └──► M4 (Extractors + Parser Worker + Cache)        [Linux-tested; Win sandbox cross-checked]
 │     │
 │     └──► M5 (Windows Hardware Prototype Gate via WINDOWS_TESTING.md)  [Real Windows PC]
 │           │  (can start building probes once repo is pushed to GH Actions)
 │           ├──► M6 (NTFS Service + ACL Security)               [Synth/image tests on Linux; GH Win + Real Win]
 │           ├──► M7 (Native WSL2 Helper + Windows Bridge)       [Linux tests + Real Win/WSL2]
 │           └──► M8 (Opt-In Network Folders + Portable Parity)  [Linux + Real Win non-admin]
 │
 ▼ (ONLY after M5 real-Windows measurements lock GUI toolkit & process model)
M9 (Polished Windows GUI & Tray UX)
 │
 ▼
M10 (Benchmarks: 1M names + 10 GB corpus — headline numbers on physical Windows ONLY)
 │
 ▼
M11 (WiX v5 MSI, Portable ZIP, scripts/install.ps1, Clean Uninstall, Release)
```

---

## M1 — Platform-Independent Thin End-to-End Slice (Linux-First)

**Goal**: First working product slice built and tested entirely on Linux — scan one folder, index file names and UTF-8 text contents, and search both from `lode-cli` (with `--json`). No GUI crate required yet.

**Owned crates/files**: `Cargo.toml`, `.github/workflows/ci.yml`, `LICENSE` (MIT), `crates/lode-core`, `crates/lode-query` (v1 literal + basic filters), `crates/lode-name-index` (in-RAM arena + trigram + parallel `<3`-char scan), `crates/lode-content-index` (v1 delta-varint segment), `crates/lode-fallback` (directory walk), `crates/lode-engine`, `crates/lode-cli`, `docs/STATUS.md`.

**Parallelizable subagent slices**:
- Slice A: `lode-core` (types + narrow traits `VolumeSource`, `ChangeStream`, `AclChecker`, `ParserSandbox`, `PowerMonitor`) + `lode-query` v1.
- Slice B: `lode-name-index` + `lode-content-index` v1 (with MIT attribution crediting `microsoft/tgrep` ideas).
- Main agent: `lode-fallback`, `lode-engine`, `lode-cli` (`--json`), CI workflow (`ubuntu-latest` + `windows-latest` jobs).

**Acceptance criteria**:
- `lode-cli` indexes any folder and returns separated **Name** and **Content** matches with line numbers and snippets (`--json` and human output).
- Brute-force oracle test passes with **0 missed files and 0 phantom files** on a generated mixed directory tree.
- Windows target cross-check (`cargo check --target x86_64-pc-windows-msvc --workspace --exclude lode-wsl-helper`, when target is installed) and `ubuntu-latest` tests pass; `windows-latest` CI workflow is committed and ready for first push.

**Tests & verification**:
- Failing oracle test written first, then implementation.
- `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Review gate: independent subagent reviews trait boundaries, unsafe usage, and test coverage.

---

## M2 — Persistence, Live Watching, Exclusions, Diagnostics & Throttling

**Goal**: Indexes survive restarts via atomic `mmap` snapshots, stay live with `notify`, respect exclusion rules, record every skipped file with a reason, and yield to foreground queries & battery power.

**Owned crates/files**: `crates/lode-name-index` (snapshot + BLAKE3 + live overlay), `crates/lode-content-index` (manifest + delta flush), `crates/lode-fallback` (`notify` watcher + symlink/junction cycle guard), `crates/lode-engine` (skip ledger, exclusion matcher, `PowerMonitor` mocks, query `yield_flag`), `crates/lode-cli` (`status`, `purge`).

**Acceptance criteria**:
- Simulated crash *mid-write* leaves the previous valid snapshot intact and searchable on restart.
- Creating, editing, renaming, or deleting a file updates name and content results cleanly via `notify` on Linux (Windows timing verified later on real Windows).
- Symlink/junction loops terminate cleanly without infinite recursion or duplicate entries.
- Excluded folders and skipped files appear with exact `SkipReason` in `lode status --skipped --json`.
- `lode purge` deletes per-user index files cleanly (Windows user-only DACL implementation behind trait, verified on Windows CI / PC).
- Background indexer pauses/yields when `yield_flag` is set or mock battery status is low.

**Tests & verification**:
- Crash-recovery tests, symlink-loop test, live-watcher integration tests, exclusion & skip-ledger unit tests, Windows cross-check.
- `cargo test --workspace` + `clippy -D warnings`.
- Review gate: independent subagent reviews crash-safety, atomic rename ordering, Windows deferred unlink logic, and DACL code.

---

## M3 — Segmented LSM Content Index, Full Query Language & Text Encodings

**Goal**: Complete the LSM delta-varint trigram engine with memory-bounded external merge sort, background compaction, full filter language, regex-to-trigram planner, multi-encoding text extraction, property tests, and fuzz targets.

**Owned crates/files**: `crates/lode-content-index` (external sort, LSM compaction, `roaring` tombstones, optional `next_mask` sidecar toggle), `crates/lode-query` (full grammar: `ext:`, `path:`, `size:`, `date:`, `source:`, `regex:`, `case:`, `word:`, `-term`, `OR`, phrases, HIR decomposition), `crates/lode-extractors` (text/code extractor with `encoding_rs`), `fuzz/`.

**Parallelizable subagent slices**:
- Slice A: `lode-query` full parser + HIR planner + `proptest` soundness suite.
- Slice B: `lode-extractors` multi-encoding text/code extractor + encoding fixture suite (UTF-8, UTF-16LE/BE, Win-1252, Latin-1, Shift_JIS, binary NUL rejection).
- Main agent: `lode-content-index` external sort + LSM compaction + tombstones + `fuzz/` targets (`fuzz_query`, `fuzz_ondisk`).

**Acceptance criteria**:
- Property test proves HIR-to-trigram planner *never* drops a file matched by `regex` over 10,000+ generated patterns/texts.
- External merge sort keeps peak private RAM bounded on a generated multi-hundred-MiB corpus (Linux sanity check ≤150 MiB).
- Compaction merges delta segments without blocking concurrent queries and cleans old segments safely (deferred unlink on Windows).
- All encoding fixtures pass exact match + line-number assertions.
- Fuzz targets compile and run smoke budgets (≥60 s each) with zero panics.

**Tests & verification**:
- `cargo test -p lode-query -p lode-content-index -p lode-extractors`.
- Brute-force parity tests for regex, case-sensitive, whole-word, phrase, and combined filter queries.
- Review gate: independent subagent checks query planner soundness, integer overflow/bounds safety in varint/mmap decoding, and external sort cleanup.

---

## M4 — Document Extractors & Sandboxed Parser Worker

**Goal**: Safely extract searchable text and exact location anchors from untrusted PDF, DOCX, XLSX, and PPTX files inside an isolated worker process, with an `lz4_flex` extracted-text cache.

**Owned crates/files**: `crates/lode-extractors` (`pdf`, `docx`, `xlsx`, `pptx`, zip-bomb guards), `crates/lode-parser-worker`, `crates/lode-core` (`ParserSandbox` impls: Linux `rlimit`/timeout worker + Windows AppContainer / Restricted Token fallback + Job Object), `crates/lode-content-index` (`cache.lz4` + anchor spans), `tests/fixtures/docs/`.

**Parallelizable subagent slices**:
- Slice A: PDF (`pdf_oxide`) + DOCX/PPTX (`zip` + `quick-xml`) + XLSX (`calamine`) extractors + fixtures (valid, multi-page/sheet/slide, corrupt, encrypted, scanned-empty, oversized, zip-bomb).
- Slice B: `lode-parser-worker` binary + framed pipe protocol (`lode-ipc`) + Linux `rlimit`/timeout runner + Windows AppContainer / Restricted Token + Job Object runner (cross-checked for Windows target).
- Main agent: `cache.lz4` integration into `lode-content-index` & `lode-engine`, snippet + location badge formatting (`Page N`, `Sheet!Cell`, `Slide N`), fuzz targets (`fuzz_pdf`, `fuzz_docx`, `fuzz_xlsx`, `fuzz_pptx`).

**Acceptance criteria**:
- Finding planted text in PDF, DOCX, XLSX, and PPTX returns exact `Page`, `Sheet!Cell`, and `Slide` anchors on Linux and `windows-latest` CI.
- Corrupt, truncated, zip-bomb, encrypted, and hang fixtures never crash or hang the main engine; each logs the correct `SkipReason`.
- Windows sandbox breakout negative tests pass on `windows-latest` / real Windows (zero FS read, zero network, zero child spawn, kill-on-parent-exit).
- Adding a dummy extractor in a test takes ≤15 lines via `DocumentExtractor` trait.

**Tests & verification**:
- Fixture tests on Linux + GitHub Actions `windows-latest`; `fuzz_*` smoke runs.
- Review gate: independent subagent performs focused **security review** of AppContainer/Job Object/handle-inheritance/zip-bomb code.

---

## M5 — Windows Hardware Prototype Gate (Riskiest First)

**Goal**: Measure Risks **R1** (WSL2 `fanotify`/transport), **R2** (NTFS MFT/USN/ACL), and **R3** (GUI toolkit & process model) on the user's **real Windows PC** following [WINDOWS_TESTING.md](WINDOWS_TESTING.md). *(Can be built as soon as the repo is pushed to GitHub Actions, in parallel with M2–M4.)*

**Owned files**: `probes/` (`wsl-fanotify-probe`, `win-mft-probe`, `gui-shootout`), `scripts/install.ps1` (bootstrap).

**Parallelizable subagent slices**:
- Slice A: `probes/wsl-fanotify-probe` (Linux binary built here; tests `FAN_MARK_FILESYSTEM` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK`).
- Slice B: `probes/win-mft-probe` (read-only MFT enum + USN live test + top-down directory `AccessCheck` ACL cache; cross-checked & built via GH Actions `windows-latest`).
- Slice C: `probes/gui-shootout` (identical minimal search box + 10K virtualized rows in `win32-d2d`, `egui/eframe`, and `iced`, single-process vs separate-GUI-process).

**Acceptance criteria**:
- User runs Probes 1 → 2 → 3 on real Windows using [WINDOWS_TESTING.md](WINDOWS_TESTING.md) and sends back JSON/console outputs.
- Real Windows numbers recorded in `docs/DESIGN.md`, resolving and locking: (a) WSL2 transport, (b) NTFS ACL cache strategy, (c) GUI toolkit & process model.

**Tests & verification**:
- `wsl-fanotify-probe` builds/passes clippy on Linux; Windows probes build on GitHub Actions `windows-latest`.
- Review gate: independent subagent checks read-only safety of MFT/WSL probes before asking the user to run them on Windows.

---

## M6 — Privileged NTFS Reader Service & ACL Security

**Goal**: Everything-class NTFS name indexing speed and live <1 s updates without running the GUI or parser as admin, and without leaking inaccessible filenames.

**Owned crates/files**: `crates/lode-ntfs-svc` (pure-Rust record/MFT/USN decoders + Windows service host), `crates/lode-ipc` (NTFS protocol), `crates/lode-engine` (NTFS `VolumeSource` adapter + graceful fallback), `fuzz/fuzz_targets/{fuzz_mft,fuzz_usn,fuzz_ipc}.rs`.

**Acceptance criteria**:
- Pure-Rust MFT/USN parsers pass all unit tests & fuzzers on Linux using **synthetic byte fixtures and/or a disposable regular-file NTFS disk image only** (zero access to host Windows partitions).
- On real Windows: MFT enumeration builds a 1M-record index within seconds; incremental USN updates name results in **< 1 s**.
- Hard links appear at every path while deduplicating content indexing; long paths (>260 chars), Unicode, renames, deletions, and journal wrap/reset pass.
- Two-account Windows security test confirms standard users **cannot** see restricted filenames and `USN_REASON_SECURITY_CHANGE` invalidates the ACL cache.
- Stopping the service degrades cleanly to fallback mode with visible status.

**Tests & verification**:
- Linux synthetic/disposable-image tests + fuzzers; Windows cross-check + GitHub Actions `windows-latest` + real Windows elevated integration test.
- Review gate: independent subagent performs focused **security review** of SDDL, impersonation, `AccessCheck` cache, and unsafe Win32 FFI.

---

## M7 — Native WSL2 Helper & Windows Bridge

**Goal**: Fast, live, native indexing inside opted-in WSL2 distros without polling `\\wsl.localhost` and without ever booting a stopped distro.

**Owned crates/files**: `crates/lode-wsl-helper` (Linux binary), `crates/lode-ipc` (WSL protocol), `crates/lode-engine` (WSL ingestion, stale-while-stopped state, passive running check, installer/uninstaller), `fuzz/fuzz_targets/fuzz_wsl_ipc.rs`.

**Parallelizable subagent slices**:
- Slice A: `lode-wsl-helper` (`fanotify` primary + `inotify` fallback, native ext4 walk, cursor persistence, systemd/`wsl.conf` templates) — built & tested natively on Linux.
- Slice B: Windows-side bridge in `lode-engine` (authenticated listener using M5-chosen transport, passive VM check, raw-bytes routing to Windows `parser-worker` for WSL PDF/Office files, stale marking & catch-up).

**Acceptance criteria**:
- Opt-in per distro; stopped distros are **never** started by Lode.
- Edits inside a running WSL2 distro update Windows results in **< 1 s** (verified on real Windows + WSL2).
- Stopping the distro keeps last known results marked `stale`; restarting catches up automatically.
- Uninstaller removes systemd unit, `/etc/wsl.conf` entry, binary, and token file cleanly.
- Unauthenticated connections are rejected immediately.

**Tests & verification**:
- Linux unit/integration tests for `lode-wsl-helper`; real Windows + WSL2 end-to-end tests.
- Review gate: independent subagent reviews Linux privilege dropping, token handling, and IPC bounds validation.

---

## M8 — Opt-In Network Folders & Portable Mode Parity

**Goal**: Complete all remaining non-GUI modes: opt-in UNC network folders and zero-admin portable mode.

**Owned crates/files**: `crates/lode-fallback` (network scheduler + disconnect backoff), `crates/lode-engine` (mode detection: Full vs Portable, capability summary), `crates/lode-cli` (portable flags & network folder commands).

**Acceptance criteria**:
- Network folders are off by default, rescanned on schedule, report `last_updated`, and mark results `offline/stale` gracefully when disconnected without stalling queries.
- Portable build runs on a non-admin Windows account with zero writes outside its folder and reports active mode + limits clearly.

**Tests & verification**:
- Mock/local-share disconnect tests on Linux + Windows CI; portable non-admin verification on real Windows PC.
- Review gate: independent subagent reviews portable path confinement and network timeout handling.

---

## M9 — Windows GUI & Tray UX (Gated on M5 Decision)

**Goal**: Deliver a fast, keyboard-first, pleasant desktop app built in the **M5-winning** toolkit and process model.

**Owned crates/files**: `crates/lode-tray` (tray icon, global hotkey, autostart toggle, split Name/Content virtualized results list, preview pane with match highlights & location badges, dark/light themes, settings, exclusions, diagnostics & skip ledger, index deletion, mode/stale/progress badges).

**Acceptance criteria**:
- Hotkey to usable search box **< 100 ms p95**; cold start to usable name search **< 1 s p95** on physical Windows PC.
- Full keyboard control (arrows, Tab between Name/Content/filters, Enter open, Ctrl+Shift+E reveal in Explorer, Ctrl+C copy path, Esc hide/clear).
- Clear separation of Name vs Content matches, inline preview with highlights and `Line`/`Page`/`Sheet!Cell`/`Slide` badges, dark/light themes.
- Diagnostics panel shows active mode, NTFS service state, WSL distros, network folders (`last_updated`), progress bar, counts, and filterable skip ledger.
- One-click **"Delete All Indexes"** with confirmation; idle CPU ~0% over 5-minute trace.

**Tests & verification**:
- Headless ViewModel unit tests on Linux & Windows CI; real Windows interactive + hotkey latency harness measurement.
- Review gate: independent subagent reviews UX/accessibility basics, UI-thread blocking, and tray lifecycle leaks.

---

## M10 — Benchmarks as a Product Feature

**Goal**: Ship a reproducible, honest benchmark suite that skeptical engineers can run with one command.

**Owned crates/files**: `crates/lode-bench`, `benches/` (Criterion micro-benchmarks), `.github/workflows/bench.yml`, `docs/BENCHMARKS.md`.

**Acceptance criteria**:
- `lode-bench gen` deterministically produces (1) 1M-filename corpus and (2) 10 GB mixed-content corpus (code, prose, CSV, logs, generated PDF/DOCX/XLSX/PPTX, binary noise).
- `lode-bench run` executes cold & warm runs for Full and Portable modes, outputs `results.json` and `REPORT.md` with p50/p95/p99, hardware/OS/versions/settings, indexing time, peak private RAM, index size, and **exact result-set parity checks** against Everything, ripgrep, and tgrep.
- Report explicitly publishes every case where Lode loses.
- **Headline numbers come exclusively from the physical Windows PC** (never Linux or Wine).
- Criterion micro-benchmarks run in CI with noise-tolerant regression alerting.

**Tests & verification**:
- Parity assertions fail the run if any result set disagrees; smoke run in CI; full run executed on real Windows PC and committed to `docs/BENCHMARKS.md`.
- Review gate: independent subagent audits methodology for cache bias, parity fairness, and unsupported claims.

---

## M11 — Packaging, Easy Iteration Updater, Clean Uninstall & Open-Source Release

**Goal**: Ready for daily use and public GitHub portfolio launch.

**Owned files**: `packaging/wix/Package.wxs`, `scripts/install.ps1` (final), `.github/workflows/release.yml`, `README.md` (screenshot/GIF, install steps, honest benchmarks, limitations), `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`.

**Acceptance criteria**:
- `release.yml` produces: (1) WiX v5 MSI installer, (2) Portable ZIP, (3) `SHA256SUMS.txt`.
- Fresh install requires at most **one UAC prompt**; a new user can find a file by name, inside a PDF, inside an Office file, and inside WSL without reading docs.
- `scripts/install.ps1` cleanly upgrades an existing installation (stops service, replaces binaries, restarts service, preserves settings/indexes).
- Uninstall removes Windows service, binaries, autostart entry, WSL helpers, and indexes cleanly.
- README includes screenshot/GIF, install options, honest Windows benchmarks, known limitations, and `microsoft/tgrep` MIT attribution.

**Tests & verification**:
- Full clean Windows PC cycle: install → index → search (name + PDF + Office + WSL + portable) → upgrade via `install.ps1` → uninstall → verify zero leftovers.
- Final independent subagent audit against every item in `<done>`.
- Final report lists anything unfinished, untested, or below target **first**.
