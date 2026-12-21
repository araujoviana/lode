# Design Document (Phase 1 Proposal)

> **Status**: Approved — **Lode** selected on 2026-12-20.  
> **License target**: MIT (all core dependencies checked for MIT / Apache-2.0 / BSD-3-Clause / Unlicense / CC0 compatibility).

---

## 1. Proposed Project Names

| # | Name | CLI | Rationale | Notes / Collision Check |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Scour** | `scour` | Short, crisp action verb describing exhaustive instant search across names, contents, and WSL. Reads naturally in docs ("scour your PC"). | No prominent Rust Windows file-search app found under this name (unlike *Glint*, which is already taken by `shadijhade/glint`). |
| 2 | **Trawl** | `trawl` | Evocative deep-search metaphor across Windows, documents, and WSL2 virtual disks. Crisp 5-letter CLI. | Slightly heavier connotation than "scour", easy to type. |
| 3 | **Lode** *(selected)* | `lode` | Short 4-letter name ("finding the vein" inside files). Distinctive portfolio branding. | **Selected by user on 2026-12-20.** |

This document uses **`Lode`** / `lode` throughout; all crate names (`lode-*`) and install paths will match the selected name `Lode`.

---

## 2. Competitive Landscape (Verified December 2026)

**Verdict: No existing tool combines all three core requirements:**
1. Instant NTFS MFT + USN-journal filename search,
2. Persistent indexed full-text content search (text/code + PDF + DOCX/XLSX/PPTX with location anchors), **and**
3. Live native WSL2 watching without polling `\\wsl.localhost`.

| Tool | NTFS MFT Names | Indexed Contents (incl. PDF/Office) | Live Native WSL2 Watch | Portable No-Admin | License / Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Everything 1.5** | Yes (best-in-class) | Partial (opt-in `content:`, high RAM, no built-in fast PDF/Office anchors) | **No** (folder index polling `\\wsl.localhost`, stale/slow) | Yes (folder scan) | Freeware, closed-source |
| **Glint** (`shadijhade/glint`) | Yes (opt-in MFT service) | **No** (shells out to `ripgrep` on demand, no persistent content index) | **No** | Yes | MIT, Rust + GPUI; full file explorer rather than instant search box |
| **WizFile** | Yes (direct MFT) | **No** (names/paths only) | **No** | Yes | Freeware, closed-source |
| **Windows Search / PowerToys Run / Raycast (Win)** | No (WinSearch DB) | Yes (via slow iFilters) | **No** (ignores `\\wsl.localhost`) | No | Built-in / proprietary |
| **Fluent Search** | Via Everything backend | Via WinSearch / Everything | **No** (inherits backend limits) | Partial | Proprietary |
| **AnyTXT** | No (crawler) | Yes (PDF, Office, text) | **No** (manual/scheduled over `\\wsl.localhost`) | No | Proprietary / freemium |
| **DocFetcher** | No | Yes (Lucene) | **No** (slow UNC crawl, broken live watch) | Yes | EPL (Java) |
| **Recoll** | No | Yes (Xapian, strong Linux tool) | Only if run standalone inside WSL2 (no Windows MFT) | No | GPL |
| **microsoft/tgrep** | No (repo-scoped paths) | Text/code only (no PDF/Office, no unified OS search) | Linux/macOS/Win per-repo only | Yes | MIT, Rust |
| **Lode (this design)** | **Yes** | **Yes** (trigrams + cached PDF/Office extracted text) | **Yes** (Linux helper streaming events) | **Yes** | **MIT, Rust** |

**What differentiates Lode:**
- Unified sub-10 ms name search *and* sub-100 ms indexed content search across text, code, PDF, DOCX, XLSX, and PPTX from one box.
- Native Linux helper inside opted-in WSL2 distros pushing events instead of traversing 9P (`\\wsl.localhost`).
- Transparent security boundary (per-user ACL filtering on MFT names; zero-capability sandboxed document parser process) and reproducible benchmark suite as a first-class feature.

---

## 3. Phase 1 Prototype Evidence & Open Risks

> [!IMPORTANT]
> **Cross-Platform Evidence Policy:** This repository is developed on a **Linux host** targeting a **Windows desktop app**. All measurements in §3.1–§3.3 below (and we will **not** use Wine) are **algorithmic and data-format sanity checks only — never evidence for Windows behavior or performance.** NTFS MFT/USN throughput, directory `AccessCheck` latency, WSL2 `fanotify`/transport integration, and GUI toolkit choice / process model remain **unresolved open risks** until measured on real Windows hardware via [WINDOWS_TESTING.md](WINDOWS_TESTING.md).

All runnable Linux prototypes were executed on **2026-12-20** in an isolated scratch directory on:
- **Host**: Linux `shagohod` `7.3.7-2-cachyos` x86_64
- **CPU**: 12th Gen Intel Core i5-12450H
- **RAM**: 31 GiB
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`
- **Raw log**: `scratch/prototype-results.md`

### 3.1 Prototype (a): Linux `fanotify` / `inotify` & Stock WSL2 Kernel Config

**Probe results (this host, `uid=1000`, unprivileged):**
- `fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME, O_RDONLY | O_CLOEXEC)` → **succeeded** (`fd=9, errno=0`).
- `fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, ..., AT_FDCWD, "/")` → **failed with `EPERM`** (`errno=1`), confirming `CAP_SYS_ADMIN` (root) is strictly required for filesystem-wide watching.
- `fanotify_mark(fd, FAN_MARK_ADD, ..., AT_FDCWD, "/tmp")` (inode mark) → **succeeded** (`rc=0`).
- Host `inotify` limits: `max_user_watches=524288`, `max_user_instances=1024`, `max_queued_events=16384`.

**Stock WSL2 kernel configs verified directly from `microsoft/WSL2-Linux-Kernel`** (`arch/x86/configs/config-wsl` on both `linux-msft-wsl-6.6.y` and `linux-msft-wsl-6.18.y`):
- `CONFIG_FANOTIFY=y`, `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`
- `CONFIG_FHANDLE=y`, `CONFIG_EXPORTFS=y`, `CONFIG_EXPORTFS_BLOCK_OPS=y`
- `CONFIG_INOTIFY_USER=y`
- `CONFIG_VSOCKETS=y`, `CONFIG_HYPERV_VSOCKETS=y`

**Design implication:** Stock WSL2 kernels compile in everything needed for `fanotify` + `FAN_MARK_FILESYSTEM` + `open_by_handle_at` + Hyper-V sockets. The WSL helper should install as a small root-owned systemd service (using `CAP_SYS_ADMIN` only, dropping other capabilities) for `FAN_MARK_FILESYSTEM`, with an automatic `inotify` fallback for distros without systemd or where the user declines root installation.

### 3.2 Prototype (c): `microsoft/tgrep 1.3.3` vs Custom Delta-Varint Trigram Index

**Corpus**: 20,000 synthetic mixed files (`.rs`, `.ts`, `.md`, `.csv`), **160.6 MiB** total, deterministic seed `20261220`. Planted hits verified identically across `ripgrep`, `tgrep`, brute force, and both prototypes:
- `rare_literal` (`needle_rare_99412`): **3** files
- `medium_literal` (`handle_invoice_batch`): **146** files
- `common_literal` (`return result`): **4,436** files
- `regex` (`fn\s+process_[a-z]+_\d+`): **49** files

| Implementation | Build Time | Peak RSS | Index Size (% of 160.6 MiB) | `rare` p95 | `medium` p95 | `common` p95 | `regex` p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ripgrep 16.0.0` (no index, 10 runs) | — | — | 0 MiB (0%) | 32.13 ms | 38.00 ms | 51.47 ms | 46.86 ms |
| `microsoft/tgrep 1.3.3` (direct CLI, 20 runs)\* | **2.67 s** | **119.2 MiB** | 191.90 MiB (**119.5%**) | 10.18 ms | 14.92 ms | 75.99 ms *(loses to rg)* | 11.14 ms |
| `proto-trigram` delta-varint (no masks, 20 runs) | 3.63 s | 543.5 MiB\*\* | **32.20 MiB (20.1%)** | **0.50 ms** | **5.89 ms** | **15.77 ms** | **1.29 ms** |
| `proto-trigram` delta-varint + 2B masks (20 runs) | 3.97 s | 542.6 MiB\*\* | 91.40 MiB (**56.9%**) | **0.49 ms** | **2.90 ms** | **10.93 ms** | **0.81 ms** |

*\*Note on fairness: `tgrep` direct CLI timings include fresh process spawn + `mmap` open (~3–5 ms) and stdout printing; `proto-trigram` ran in-process. `tgrep`'s index breakdown: `index.bin` **184.07 MiB** (fixed 6-byte `PostingEntry`), `filestamps.json` 7.19 MiB, `files.bin` 0.46 MiB, `lookup.bin` 0.18 MiB.*  
*\*\*`proto-trigram` held all 20k per-doc trigram vectors in RAM without spilling; production `lode-content-index` will use bounded 64 MiB batch external merge sort to match `tgrep`'s ~119 MiB peak RSS.*

**Key findings:**
1. **`tgrep`'s on-disk footprint is 119.5% of corpus** (6.0× larger than delta-varint without masks) because every posting is a fixed 6 bytes (`u32 doc_id + u8 loc_mask + u8 next_mask`) plus JSON `filestamps.json`. On a 10 GB corpus that projects to ~12 GB of index.
2. **Masks vs no masks**: Adding 2 fixed mask bytes per posting inflates delta-varint postings **2.84×** (29.78 MiB → 88.98 MiB) because delta-varint `DocId`s average ~1.01 bytes. Without masks, all 4 queries stayed at 0.50–15.77 ms p95; *with* masks, `medium_literal` candidates dropped **7.5×** (3,673 → 490) and latency dropped ~2×. **Decision**: default to compact **delta-varint postings without per-posting masks** (~20% of corpus; ~2 GB projected for 10 GB), and keep an **optional `next_mask` sidecar plane** (or adaptive mask for high-frequency trigrams) behind a benchmark flag for M9 10 GB testing.
3. **Incremental delta flush**: Writing a 100-file immutable delta segment took **14.69 ms** (`206.2 KiB`), ideal for low-latency background indexing without rewriting the base index.
4. **Structural gaps preventing direct `tgrep-core` dependency**:
   - Not on crates.io; depends on local vendored `vendor/ignore` and git-pinned `rusqlite`.
   - Index format is tightly coupled to a single repo root + raw files on disk (`files.bin` + `filestamps.json`); cannot store extracted PDF/Office text with page/cell/slide anchors or share `DocId`s with the NTFS MFT `name-index`.
   - **Decision**: Build our own `crates/lode-content-index`, reusing and attributing `microsoft/tgrep`'s MIT-licensed ideas (multiply-xorshift `TrigramHasher`, `regex-syntax` HIR `QueryPlan` decomposition, 64 MiB bounded batch external merge sort, and Windows-safe deferred unlink of mmapped generations).

### 3.3 1,000,000-Filename Index Prototype (`proto-nameindex`)

**Dataset**: 1,000,000 deterministic records (100,000 directories + 900,000 files), realistic extensions, Unicode stems (`relatório`, `café`, `résumé`, `日本語`, `документ`, `über`).

- **Build time**: **959.0 ms** (first run 1,239.1 ms)
- **Memory**: Heap est. **61.1 MiB**, RSS delta **72.7 MiB** (2,001 unique filename trigrams)
- **Snapshot write**: **97.7 ms** (size: **61.1 MiB**)
- **Cold `mmap` open** (header + arena bounds ready): **0.042 ms**
- **Live single-insert + query visibility**: **0.59 ms** (`591.7 us`)

| Query (50 warm runs, 100% parity vs brute force) | Hits | p50 | p95 | p99 | Target (< 10 ms p95) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| `2char_substr_rs` (single-threaded initial) | 60,779 | 39.49 ms | 50.65 ms | 55.73 ms | ❌ Missed |
| `2char_substr_rs` (**8-chunk parallel slab scan**) | 60,779 | **5.35 ms** | **5.85 ms** | **6.08 ms** | ✅ Pass |
| `6char_budget` (trigram filter) | 28,547 | **1.45 ms** | **1.91 ms** | **2.00 ms** | ✅ Pass |
| `ext_pdf_invoice` (ext + trigram) | 1,629 | **0.45 ms** | **0.48 ms** | **0.49 ms** | ✅ Pass |
| `rare_exact` | 1 | **0.54 ms** | **0.56 ms** | **0.58 ms** | ✅ Pass |
| `regex_report` (`^report_202[4-6].*\.xlsx$`) | 18 | **0.56 ms** | **0.57 ms** | **0.59 ms** | ✅ Pass |

**Design lesson learned:** Single-threaded linear scans over 1M filenames miss the 10 ms target on 1–2 char queries. Scanning the contiguous `names_lower` arena in parallel (`rayon`) brings even 60K-hit 2-char queries down to **5.85 ms p95**.

### 3.4 Open Risks Register (Requires Windows Hardware Testing)

| ID | Risk | Why Untested on Linux | Mitigation / Validation Gate |
| :-: | :--- | :--- | :--- |
| **R1** | Real WSL2 ext4 `fanotify` (`FAN_MARK_FILESYSTEM` + `FAN_REPORT_DFID_NAME` + `open_by_handle_at`) + `CAP_SYS_ADMIN` deployment + host-guest IPC across NAT and mirrored networking | Cannot run WSL2 Hyper-V VM on Linux host | **Unresolved.** Validate first in **M5** on real Windows PC ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1); test loopback TCP (256-bit token) vs `AF_VSOCK`; keep `inotify` fallback ready. |
| **R2** | Real NTFS `FSCTL_ENUM_USN_DATA` / `FSCTL_READ_USN_JOURNAL` throughput + parent-directory `AccessCheck` ACL cache latency + hard-link / journal-wrap edge cases | Requires real NTFS volume + elevated service | **Unresolved.** Validate in **M5** on real Windows PC ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2); measure raw MFT enumeration speed (files/sec), ACL cache hit rate, and USN latency. |
| **R3** | GUI toolkit selection (`Win32 + Direct2D/DirectWrite` vs `egui/eframe` vs `iced`) and process model (single tray process vs separate GUI process) | Requires real DWM, Win32 hotkey, and Windows private working set measurements | **Unresolved.** Build minimal identical search window + 10K-row virtualized list in **M5** and measure cold start, hotkey-to-usable p95, input latency, and idle private working set on real Windows ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3). (`slint` excluded due to GPLv3/commercial dual license vs MIT goal.) |
| **R4** | 10 GB mixed-content corpus behavior (cold NVMe/HDD seeks, PDF/Office extraction throughput, index size ratio with real binary-heavy documents) | Prototype corpus was 160.6 MiB synthetic text on Linux | Re-measure on **physical Windows** in **M10** with full 10 GB corpus generator including generated PDF/DOCX/XLSX/PPTX files; tune adaptive `next_mask` sidecar only if measurements demand it. |
| **R5** | Corporate GPO blocking AppContainer profile creation on locked-down work PCs | Windows GPO environment | Document and test automatic fallback from zero-capability AppContainer to Restricted Token + Low Integrity + Job Object (warning shown in diagnostics). |
| **R6** | Windows Defender / SmartScreen false positives on unsigned binaries & local service | Release signing cost | Publish SHA-256 checksums, reproducible GitHub Actions builds, and document Defender exclusions/unsigned build notice transparently until signed. |
| **R7** | Local Linux host lacks Windows Rust stdlib / cross-toolchain | Arch host `/usr` `rustc 1.100.1` has only `x86_64-unknown-linux-gnu` and `wasm32-*` (no `rustup`, no `mingw-w64-gcc`) | Local `cargo check --target x86_64-pc-windows-msvc` requires user-approved install of a Windows target stdlib (e.g., user-local `rustup`). Full Windows compilation and tests run on GitHub Actions `windows-latest` runners once pushed. |

---

## 4. System Architecture & Workspace Crate Map

```text
                        ┌──────────────────────────────────────────────┐
                        │           Tray App (Normal User)             │
                        │  lode-tray (GUI window* + tray + hotkey)    │
                        │  ┌────────────────────────────────────────┐  │
                        │  │           lode-engine                 │  │
                        │  │  • Query coordinator & ranker          │  │
                        │  │  • lode-name-index (mmap + live)      │  │
                        │  │  • lode-content-index (LSM trigrams)  │  │
                        │  │  • Extracted-text cache (lz4_flex)     │  │
                        │  │  • Skip ledger & diagnostics           │  │
                        │  │  • Battery / foreground throttler      │  │
                        │  └─────────┬──────────┬──────────┬────────┘  │
                        └────────────┼──────────┼──────────┼───────────┘
                                     │          │          │
        ┌────────────────────────────┘          │          └──────────────────────────┐
        │ Named Pipe (ACL-filtered,             │ Anonymous Pipes (zero FS access)    │ Authenticated Loopback TCP
        │ ImpersonateNamedPipeClient)           │ AppContainer + Job Object           │ (or AF_VSOCK per M0)
        ▼                                       ▼                                     ▼
┌──────────────────────┐              ┌──────────────────────┐              ┌──────────────────────┐
│   lode-ntfs-svc     │              │ lode-parser-worker  │              │   lode-wsl-helper   │
│  (LocalSystem, min)  │              │ (Low/AppContainer)   │              │  (Linux inside WSL2) │
│  • MFT enum (FSCTL)  │              │ • PDF (pdf_oxide)    │              │  • fanotify/inotify  │
│  • USN journal read  │              │ • DOCX/PPTX (xml)    │              │  • Native ext4 scan  │
│  • AccessCheck cache │              │ • XLSX (calamine)    │              │  • Streams metadata  │
│  • NO file contents  │              │ • Timeout + mem cap  │              │    & text batches    │
│  • NO queries/parse  │              │ • Kill on crash/hang │              │  • Never boots VM    │
└──────────────────────┘              └──────────────────────┘              └──────────────────────┘

  Fallback (Portable / FAT32 / exFAT / ReFS / Network):   lode-fallback (parallel walk + notify)
  Scriptable CLI & benchmark harness:                     lode-cli (uses lode-engine, --json)
```

*\*Process model (in-process GUI window vs separate GUI binary talking to tray over Named Pipe) is decided by M0 measurements.*

### Workspace Crates

| Crate | Platform | Responsibility |
| :--- | :---: | :--- |
| `crates/lode-core` | Any | Core data types (`DocId`, `SourceKind`, `FileMeta`, `LocationAnchor`, `SkipReason`), error types, narrow OS-abstraction traits (`VolumeSource`, `ChangeStream`, `AclChecker`, `ParserSandbox`, `PowerMonitor`), per-user path & permission helpers. |
| `crates/lode-query` | Any | Query parser, filter AST (`ext:`, `path:`, `size:`, `date:`, `source:`, `regex:`, `case:`, `word:`, `-neg`), plain-text fallback, `regex-syntax` HIR → trigram `QueryPlan`. |
| `crates/lode-name-index` | Any | Flat arena, parent-tree path reconstruction, filename trigram filter, parallel `<3`-char slab scan, live overlay, versioned `mmap` snapshot with BLAKE3 checksum. |
| `crates/lode-content-index` | Any | Segmented LSM delta-varint trigram index, bounded-batch external merge sort, background compaction, tombstone tracking, `lz4_flex`-compressed extracted-text + location-anchor cache. |
| `crates/lode-extractors` | Any | `DocumentExtractor` trait & registry; plain-text/code (`encoding_rs`), PDF (`pdf_oxide`), DOCX (`zip` + `quick-xml`), XLSX (`calamine`), PPTX (`zip` + `quick-xml`), zip-bomb guards. |
| `crates/lode-ipc` | Any | Length-prefixed binary framing (`postcard`/custom header with version + strict size limits), auth handshake, protocol types for NTFS service, parser worker, and WSL helper. |
| `crates/lode-fallback` | Any | Parallel directory walker (`jwalk`/custom work-stealing) + `notify` watcher + scheduled network rescan driver + junction/symlink cycle guard. |
| `crates/lode-engine` | Any | Orchestrates indexes, background indexing queue, parser sandbox pool, WSL ingestion, throttling, skip ledger, unified query execution & ranking, diagnostics snapshot. |
| `crates/lode-cli` | Any | CLI binary (`lode search`, `lode index`, `lode status`, `lode bench`, `lode purge`) with human and `--json` output. |
| `crates/lode-parser-worker` | Any (sandboxed on Win) | Minimal binary invoked per batch/file; reads bytes from stdin pipe, emits extracted text + anchors to stdout pipe, zero FS/network access. |
| `crates/lode-ntfs-svc` | Windows | Minimal Windows Service (`LocalSystem`) serving `FSCTL_ENUM_USN_DATA` + `FSCTL_READ_USN_JOURNAL` filtered by caller token's directory ACL cache. |
| `crates/lode-wsl-helper` | Linux | Static/lean Linux binary deployed into opted-in WSL2 distros; scans ext4 natively, watches via `fanotify` (or `inotify`), pushes changes to Windows tray app. |
| `crates/lode-tray` | Windows (+ dev Linux build if `egui`/`iced`) | System tray icon, global hotkey, autostart registry entry, single-instance lock, search window, settings, diagnostics & exclusions UI. |
| `crates/lode-bench` | Any | Deterministic 1M-name & 10 GB mixed-content corpus generator, benchmark runner, parity verifier (vs Everything, ripgrep, tgrep), JSON + Markdown report generator. |

### Narrow OS-Abstraction Traits (in `lode-core`)

```rust
pub trait VolumeSource: Send {
    fn snapshot(&mut self, sink: &mut dyn FnMut(VolumeRecord) -> Result<()>) -> Result<Checkpoint>;
    fn changes_since(&mut self, cp: &Checkpoint, sink: &mut dyn FnMut(ChangeEvent) -> Result<()>) -> Result<CatchUpResult>;
}

pub trait ChangeStream: Send {
    fn next_batch(&mut self, out: &mut Vec<ChangeEvent>, timeout: Duration) -> Result<()>;
}

pub trait AclChecker: Send + Sync {
    fn can_list_dir(&self, dir_path: &str) -> Result<bool>;
    fn can_read_file(&self, file_path: &str) -> Result<bool>;
}

pub trait ParserSandbox: Send + Sync {
    fn extract(&self, ext: &str, bytes: &[u8], limits: &ParserLimits) -> Result<ExtractedDocument, SkipReason>;
}

pub trait PowerMonitor: Send + Sync {
    fn status(&self) -> PowerStatus; // Ac | Battery { percent } | Saver
}
```

Core crates (`core`, `query`, `name-index`, `content-index`, `extractors`, `engine`, `cli`, `ipc`, `fallback`) compile and run full test suites natively on **Linux** and **Windows** (`lode-wsl-helper` on Linux). All Windows-specific implementations (`lode-ntfs-svc`, Windows `ParserSandbox`, Windows `AclChecker`/`PowerMonitor`, Windows GUI/tray) stay strictly behind the narrow traits above so we can build and verify the core engine on Linux, cross-check compilation for `x86_64-pc-windows-msvc` locally (once a Windows stdlib target is installed) before pushing, and run Windows compilation and automated tests on GitHub Actions `windows-latest` runners.

---

## 5. Core Data Structures & Persistence

### 5.1 Name Index (`lode-name-index`)
- **Structure-of-Arrays flat arena** keyed by dense `DocId(u32)` (up to 4B records; `u32::MAX` sentinel):
  - `names_lower: Vec<u8>` (contiguous UTF-8 lowercase slab for cache-friendly SIMD scanning)
  - `names_orig: Vec<u8>` (original case for display/path output)
  - `parent_id: Vec<u32>` (points to parent directory `DocId`, forming zero-pointer tree)
  - `name_offset: Vec<u32>`, `name_len: Vec<u16>` (separate offsets for orig/lower when byte lengths differ due to Unicode case folding)
  - `ext_id: Vec<u16>` (interned lowercase extension table)
  - `size: Vec<u64>`, `mtime: Vec<i64>` (100ns Unix-epoch ticks)
  - `flags: Vec<u16>` (`is_dir`, `is_deleted`, `source: Win|Wsl|Net`, `is_stale`, `is_hardlink_alias`, `is_reparse`)
  - **Filename trigram index**: `u32` packed trigram → delta-varint sorted `Vec<u32>` `DocId`s (for ≥3-char queries).
  - **Short-query path**: 1–2 char queries execute a `rayon`-parallel `memchr::memmem` scan over `names_lower` (measured 5.85 ms p95 on 1M records).
- **Hard links**: Keyed by `(volume_id, frn, parent_frn, name_hash)` internally so every hard-link path appears as its own name entry while sharing a single `content_id` to avoid indexing duplicate content.
- **Junctions & symlinks**: Reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) are indexed as directory entries with `is_reparse=true` and **not** descended into during fallback walks (preventing infinite loops and duplicate entries).
- **Long paths**: All Windows filesystem operations normalize through `\\?\` / `\\?\UNC\` extended-length prefixes to avoid the 260-char `MAX_PATH` limit.
- **Unicode case folding**: Full Unicode `.to_lowercase()` stored alongside original bytes; ASCII fast-path skips allocation when `is_ascii()`.
- **Live overlay**: Incoming USN / `notify` / WSL mutations write to a small mutex-guarded overlay (new inserts, renames, tombstones) that merges seamlessly at query time (<1 ms visibility). Compacts into a new snapshot after configurable mutation count or idle window.
- **Persistence**: Atomic snapshot written to `name.idx.tmp` → `fsync` → BLAKE3 trailer checksum → atomic rename (`MoveFileExW` / `rename`). Checkpoints (`volume_id`, `journal_id`, `next_usn`, `wsl_cursor`) are stored in the same header so crash recovery is all-or-nothing.

### 5.2 Content Trigram Index (`lode-content-index`)
- **Attribution**: Inspired by `microsoft/tgrep` (MIT License, copyright Microsoft / Shengyu Fu) for four specific ideas:
  1. Multiply-xorshift `TrigramHasher` for packed 24-bit trigrams.
  2. `regex-syntax` HIR → `QueryPlan` (`And` / `All` / `Or` / `MatchAll`) decomposition.
  3. Bounded 64 MiB extraction batches + external spill merge sort to cap peak RAM during initial indexing.
  4. Windows-safe deferred deletion of unmapped old generation directories (avoiding NTFS stranded-file issues on active `mmap` handles).
- **Key improvements over `tgrep-core`**:
  1. **Delta-varint postings** (no fixed 6-byte entries): measured **20.1% of corpus** (vs `tgrep`'s 119.5%). Optional `next_mask` sidecar plane reserved as a measurable M9 toggle.
  2. **Unified `DocId` space** aligned with `lode-name-index` so `ext:`, `path:`, `size:`, `date:`, `source:` filters prune content candidates in RAM *before* touching disk.
  3. **LSM immutable segments**:
     - Base segment `L0` + small delta segments flushed every N files or 15 s (measured 14.69 ms for 100 files).
     - Tombstone bitset (`roaring`) marks deleted/modified `DocId`s across older segments.
     - Background leveled compaction merges small segments once threshold is reached, swapping the `Arc<SegmentList>` atomically.
  4. **Extracted-text + location-anchor cache (`cache.lz4`)**:
     - Plain text/code files are verified directly against disk at query time (checking `mtime` + `size` for staleness).
     - PDF/DOCX/XLSX/PPTX files store their `lz4_flex`-compressed extracted UTF-8 text plus compact `(byte_offset, Anchor)` spans (`Page(u32)`, `SheetCell { sheet_id, row, col }`, `Slide(u32)`) so content verification and snippet previews stay instantaneous (<100 ms) without re-parsing untrusted PDFs/Office zips on every keystroke!
  5. **Crash safety**: Immutable segment directories committed via atomic `manifest.json.tmp` → `fsync` → atomic rename, containing per-segment BLAKE3 hashes. Corrupt or incomplete temp segments are quarantined and re-indexed cleanly on startup.

### 5.3 Startup Catch-Up & Journal Wrap/Reset
1. Load `name.idx` via `mmap` (<1 ms) + validate header/checksum → **name search immediately usable** (<1 s cold start target).
2. Load latest valid `content` manifest → **content search immediately usable**.
3. For each NTFS volume, pass `(journal_id, next_usn)` to `lode-ntfs-svc`:
   - Journal valid & covers gap → replay delta records into live overlay (typically <1 s).
   - `ERROR_JOURNAL_ENTRY_DELETED` / `journal_id` mismatch / journal disabled → mark volume `Rescanning`, keep serving last snapshot visibly labeled *"Updating…"*, run fresh `FSCTL_ENUM_USN_DATA`, atomically swap snapshot, queue modified/new files for content re-indexing.
4. For portable/fallback roots, perform a fast `mtime`/`size` reconciliation walk in the background.

---

## 6. Query Language, Filtering & Ranking

**Plain-text first (zero syntax required):**
- Typing `quarterly report` matches files whose name contains both `quarterly` and `report` (order-independent) **and** files whose content contains both terms (phrase/proximity boosted).
- Results are **strictly separated** in both GUI and CLI JSON output:
  - **Name Matches** (instant, updated on every keystroke)
  - **Content Matches** (trigram-narrowed + verified, streamed with match snippet + location badge: `Line 42`, `Page 7`, `Q3!C14`, `Slide 5`)

**Optional filter syntax** (all combinable, whitespace = AND, `OR` = OR, `-` = NOT, `"..."` = exact phrase):

| Filter | Example | Meaning |
| :--- | :--- | :--- |
| `ext:` | `ext:pdf` or `ext:rs,ts` | Exact lowercase extension(s) |
| `path:` | `path:C:\Work` or `path:src/` | Case-insensitive path substring (glob supported) |
| `size:` | `size:>10mb`, `size:1kb..500kb` | File size comparison/range (`b,kb,mb,gb`, binary & SI) |
| `date:` / `modified:` | `date:>2026-01-01`, `date:today`, `date:7d` | Modification time filter |
| `source:` | `source:win`, `source:wsl`, `source:net` | Filter by source kind (also accepts `wsl:Ubuntu`) |
| `regex:` | `regex:fn\s+process_\d+` | Regex match (decomposed to trigrams when possible) |
| `case:` | `case:FooBar` or global toggle | Case-sensitive match |
| `word:` | `word:index` or global toggle | Whole-word boundary (`\b`) match |
| `-term` | `invoice -draft` | Exclude matches |

**Ranking:**
- *Name matches*: exact filename > prefix > word-boundary > substring > path-only; tie-break by shorter path, non-stale source, recent `mtime`.
- *Content matches*: exact phrase > all terms close together > match count (capped) > filename also matches > recent `mtime`. Stale (stopped WSL / disconnected network) results carry a subtle `stale` badge and never masquerade as live.

---

## 7. Security Model

### 7.1 Privileged NTFS Reader (`lode-ntfs-svc`)
- Runs as `LocalSystem` with **one job only**: enumerate MFT records and read USN journal entries. Zero document parsing, zero file-content reads, zero query handling, zero network sockets.
- **Pipe ACL**: Named pipe `\\.\pipe\lode-ntfs-v1` created with explicit SDDL allowing only `LocalSystem` (`SY`) and local interactive/authenticated users (`IU`, rejecting anonymous/network logons `AN`/`NU`). `PIPE_REJECT_REMOTE_CLIENTS` enabled.
- **Caller-scoped visibility (no leaking inaccessible filenames)**:
  - On connect, the service calls `ImpersonateNamedPipeClient` and obtains the caller's access token.
  - Because checking `AccessCheck` on 1M individual files would be slow, the service caches **directory ACL decisions top-down** per connected client session:
    - Evaluates `FILE_LIST_DIRECTORY` (`0x01`) + `FILE_TRAVERSE` (`0x20`) on each directory using `GetNamedSecurityInfoW` / `AccessCheck` (respecting `SeChangeNotifyPrivilege` semantics conservatively — if a user cannot list a directory, **prune the entire subtree** by default unless an explicit opt-in allows traverse-only).
    - Invalidates affected directory cache entries immediately on `USN_REASON_SECURITY_CHANGE`.
    - Files with explicit ACLs different from parent are checked if flagged or before returning in query results (`acl_check_file` guard on content indexing too — the tray app runs as the normal user, so it can *never* read contents it lacks permission for).
- **Safe failure**: If the service is stopped, missing, or rejects a connection, the engine transparently degrades to fallback scanning and shows the active mode.

### 7.2 Sandboxed Untrusted Document Parser (`lode-parser-worker`)
PDFs, DOCX, XLSX, and PPTX are treated as hostile input.
- Every parse runs inside `lode-parser-worker.exe`, spawned by the normal-user tray app with:
  1. **Zero-capability Windows AppContainer** (`CreateAppContainerProfile` with empty capabilities array, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY`). Zero filesystem, registry, or network access.
     - *GPO Fallback (Risk R5)*: If corporate policy blocks AppContainer, fall back to a **Restricted Token + Low Integrity Level** (`S-1-16-4096`) with all unnecessary privileges stripped. Diagnostics clearly report which sandbox tier is active.
  2. **Windows Job Object**: `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = `1` (cannot spawn children), `JOB_OBJECT_LIMIT_PROCESS_MEMORY` = `256 MiB`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`.
  3. **Minimal handle inheritance**: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` passing only stdin/stdout anonymous pipes. Sanitized empty environment block.
  4. **Hard resource limits**:
     - Max input file size (default 64 MiB for PDF, 32 MiB for Office; configurable).
     - Max decompressed ZIP entry size (64 MiB) & total decompressed bytes (128 MiB) & max compression ratio (**100:1**) to stop zip bombs.
     - Wall-clock timeout: **10 s per file** (hard terminate + record `SkipReason::ParserTimeout`, never retry until `mtime`/`size` changes).
     - Worker pool recycled cleanly if a worker crashes (`SkipReason::ParserCrash`) — the main app never crashes.

### 7.3 Privacy & Index Storage
- Indexes live per user under `%LOCALAPPDATA%\<App>\indexes\` (portable mode: `<exe_dir>\data\indexes\`).
- Created with an explicit DACL granting full control **only** to the current user SID and `SYSTEM` (removing inherited group access).
- One-click **"Delete All Indexes"** button in UI + `lode purge` CLI command (securely stops workers, unmaps, removes directory).
- **Zero telemetry. Zero update-check phone-homes. Zero outbound network traffic.** (Updating is user-initiated via `scripts/install.ps1` or downloading a release.)

---

## 8. Document Extractors & Extensibility

Every format implements a clean trait in `lode-extractors`:

```rust
pub trait DocumentExtractor: Send + Sync {
    fn id(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn extract(&self, input: &[u8], limits: &ParserLimits) -> Result<ExtractedDocument, SkipReason>;
}
```

Adding a new format requires implementing `DocumentExtractor` and registering one line in `ExtractorRegistry::default()`.

| Format | Extensions | Library (License) | Location Anchor | Key Guards / Notes |
| :--- | :--- | :--- | :--- | :--- |
| Plain text & code | `.rs`, `.ts`, `.js`, `.py`, `.go`, `.c`, `.cpp`, `.h`, `.cs`, `.java`, `.md`, `.txt`, `.json`, `.toml`, `.yaml`, `.csv`, `.log`, `.xml`, `.html`, `.sql`, `.ps1`, `.sh`, … | `encoding_rs` (Apache-2.0/MIT + BSD-3) | `Line(u32)` | BOM + UTF-8 fast path + heuristic Windows-1252 / Latin-1 / UTF-16LE/BE / Shift_JIS detection; NUL-byte binary rejection. |
| PDF | `.pdf` | `pdf_oxide` (MIT/Apache-2.0) | `Page(u32)` | Pure Rust; encrypted PDFs → `SkipReason::Encrypted`; image-only/scanned PDFs with <10 chars/page → `SkipReason::NoExtractableText` (OCR out of scope for v1). |
| Word | `.docx` | `zip` (MIT) + `quick-xml` (MIT) | `Paragraph(u32)` / `Page` if explicit `<w:lastRenderedPageBreak/>` | Extracts body, headers, footers, footnotes, tables. Zip-bomb limits enforced. |
| Excel | `.xlsx` | `calamine` (MIT) | `SheetCell { sheet, cell }` (e.g. `Q3!C14`) | Extracts sheet names + cell values; caps total cells parsed per sheet. |
| PowerPoint | `.pptx` | `zip` (MIT) + `quick-xml` (MIT) | `Slide(u32)` | Extracts slide text + speaker notes (`notesSlides/`). Zip-bomb limits enforced. |

Legacy binary `.doc`, `.xls`, `.ppt` and OCR are explicitly out of scope for v1 and logged with `SkipReason::UnsupportedFormat` (never silently dropped).

---

## 9. WSL2 Integration

1. **Opt-in per distro**: Disabled by default. User enables specific distros in Settings (e.g., `Ubuntu`).
2. **Never starts a stopped distro**:
   - Passive detection checks whether `vmmemWSL` exists and enumerates running distros via `wsl.exe --list --running` *only* while the WSL2 VM is already live (never invoking `wsl.exe -d <distro>` to probe!).
   - When a distro stops, its last known index stays searchable with a clear **`WSL stopped (may be stale)`** badge.
3. **Push-on-boot helper (`lode-wsl-helper`)**:
   - Small Linux binary installed into `/usr/local/lib/lode/lode-wsl-helper` inside opted-in distros.
   - **Primary watcher**: `fanotify` (`FAN_MARK_FILESYSTEM` + `FAN_REPORT_DFID_NAME` + `open_by_handle_at`) run via a minimal root systemd unit (`AmbientCapabilities=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH`, `NoNewPrivileges=yes`, read-only filesystem except state file) — verified supported by stock WSL2 6.6 & 6.18 kernels in §3.1.
   - **Fallback watcher**: `/etc/wsl.conf` `[boot]` command or unprivileged `inotify` for distros without systemd or where the user declines root setup (logs `inotify` watch-limit warnings cleanly if exceeded).
4. **Transport (validated in M0)**:
   - Primary candidate: loopback TCP on a dynamic local port with a **256-bit per-user random shared token** (stored in user-only Windows dir and Linux `0600` file) and mutual handshake; handles WSL2 mirrored networking seamlessly.
   - Secondary candidate evaluated in M0: `AF_VSOCK` (`CONFIG_HYPERV_VSOCKETS=y`) for NAT-mode setups where localhost forwarding may differ.
5. **Native ext4 reads & catch-up**:
   - `lode-wsl-helper` performs the initial scan and reads text file bytes natively on `ext4`, streaming compressed batches to Windows (zero `\\wsl.localhost` traversal).
   - For PDF/Office files inside WSL, raw bytes (capped by size limits) are streamed to Windows and parsed inside the **Windows sandboxed `lode-parser-worker`** — never parsed as root inside Linux.
   - Maintains a monotonic sequence cursor + `mtime`/inode map so on distro restart it reconciles missed changes quickly without a full re-index when unchanged.
   - Opening/revealing a WSL result translates `/home/u/foo` → `\\wsl.localhost\<Distro>\home\u\foo`.
6. **Clean uninstall**: Removing a distro in Settings (or uninstalling Lode) removes the systemd unit, `/etc/wsl.conf` hook (if present), helper binary, token file, and distro index data.

---

## 10. Portable Mode, Network Folders, Throttling & Diagnostics

- **Portable mode**: Single folder/ZIP running with normal user rights — no service, no admin prompt, no registry autostart, no MSI. Stores config and indexes in `<exe_dir>\data\`. Uses `lode-fallback` (parallel scan + `notify`) for Windows volumes. Header status badge clearly displays **`Portable Mode — Folder Scan (no MFT service)`** and explains slower initial indexing and WSL helper limits.
- **Network folders**: Opt-in UNC paths (`\\server\share\dir`). Never scanned automatically. Configurable rescan interval (default 4 hours) with visible **`Last updated: 14 min ago`** timestamp and **`Offline — cached results`** badge if disconnected (backoff retry without hanging the UI or query path).
- **Power & foreground throttling**:
  - Background indexing threads run at `THREAD_MODE_BACKGROUND_BEGIN` / `BelowNormal` priority on Windows (`nice` on Linux).
  - Active query execution sets an atomic `yield_flag` that pauses background extraction batches and compaction so keystroke latency stays crisp.
  - `GetSystemPowerStatus`: on battery < 30% or Battery Saver active, pause heavy content extraction automatically (name updates via lightweight USN stay active); user can override manually.
- **Exclusions & Skip Ledger**:
  - Sensible defaults (excluded from *content* indexing, still name-searchable unless user excludes completely): `.git/`, `node_modules/`, `target/`, `bin/`, `obj/`, `$Recycle.Bin/`, `System Volume Information/`, build caches.
  - Every skipped file or failed parse records `(doc_id, SkipReason, detail_opt)` in a compact diagnostics ledger viewable and filterable in the GUI and via `lode status --skipped`:
    - `ExcludedByRule`, `BinaryFile`, `Encrypted`, `NoExtractableText`, `UnsupportedFormat`, `TooLarge`, `PermissionDenied`, `ParserTimeout`, `ParserCrash`, `Corrupt`, `IoError`.

---

## 11. GUI Toolkit & Process Model Decision Plan

`slint` is **excluded** because its dual GPLv3 / commercial licensing conflicts with our clean MIT portfolio goal. Remaining candidates to benchmark identically in **M0 on Windows**:

| Candidate | Pros | Risks / Tradeoffs |
| :--- | :--- | :--- |
| **`windows` (Win32 + Direct2D / DirectWrite)** | Fastest possible startup (< 50 ms), lowest idle RAM (~5–15 MB), native DPI/IME/accessibility/font rendering, smallest binary. | Most verbose UI code; manual layout & custom dark/light theme painting. |
| **`egui` (`eframe` 0.38)** | Pure Rust, MIT/Apache-2.0, fast iteration, ~30–60 MB idle RAM, easy virtualized list + settings/diagnostics UI, compiles on Linux too for dev/testing. | Slightly slower cold wake than raw Win32; custom look rather than native Win11 controls. |
| **`iced` 0.14** | Pure Rust, MIT, clean Elm architecture, cross-platform. | Heavier baseline `wgpu` RAM (~60–100+ MB); slower shader init on first paint. |

*(GPUI 0.3 is not prioritized for M0 due to its documented 70–170+ MB Windows idle footprint and lazy D3D11 resource release on hidden tray windows, though it can be added if the user asks.)*

**Process model comparison (measured in M0 on Windows):**
- **Option A — Single tray process**: Holds `lode-engine`, tray icon, global hotkey, and hides/shows the search window (`SW_HIDE`/`SW_SHOW`). Lowest IPC overhead, near-instant hotkey wake; GPU context kept alive only if renderer doesn't trim aggressively.
- **Option B — Tray/daemon + separate short-lived GUI process**: Tray keeps engine warm with near-0 GUI RAM when hidden; hotkey spawns GUI binary connecting over Named Pipe. Better idle RAM if GPU toolkit leaks/retains buffers, potentially slower hotkey-to-usable p95.

**Selection rule (M0)**: Pick the toolkit + process model that comfortably hits **hotkey-to-usable < 100 ms p95**, **cold start < 1 s p95**, and lowest idle private working set without sacrificing maintainability for Settings/Diagnostics/Preview panes.

**M9 Decision (2026-12-20, updated to GPUI 0.3)**: After building the initial classic Win32 widget UI, the user requested a modern GPU-accelerated interface instead of classic Win32 controls and chose **GPUI (`gpui 0.3` + `gpui_platform_windows 0.3`, DirectX 11 + DirectWrite + Windows 11 Mica backdrop)** in a single tray process, paired with a lean Win32 message-only host thread (`win_shell.rs`) for the system tray icon, global hotkey, single-instance mutex, HKCU Run autostart, and Explorer/Shell launch. `gpui`'s `windows-manifest` feature is intentionally disabled so Linux CI can cross-check `x86_64-pc-windows-msvc` without `embed-resource`. Real-Windows hotkey latency, cold-start time, idle private RAM, Mica rendering, DPI/IME/accessibility behavior, and tray lifecycle remain **open risks to measure on real Windows** before claiming headline targets.

---

## 12. Performance Targets, Benchmarks, Testing & Packaging

### 12.1 Target Metrics (1M filenames + separate 10 GB mixed-content corpus)

> Headline performance numbers come **only** from a documented physical Windows machine. Linux prototype numbers below are algorithmic checks only and are **not** evidence of Windows speed or behavior.

| Metric | Target | Status After Phase 1 |
| :--- | :---: | :--- |
| Hotkey to usable search box (tray running) | < 100 ms p95 | **Open risk (R3)** — pending M5/M9 real Windows measurement |
| Cold start to usable name search (saved index) | < 1 s p95 | Linux algorithmic check only (mmap open 0.042 ms) — **Windows untested** |
| Name query, engine side | < 10 ms p95 | Linux algorithmic check only (0.48–5.85 ms p95, 1M proto) — **Windows untested** |
| Indexed content query, first results | < 100 ms p95 | Linux algorithmic check only (0.49–15.77 ms p95, 160.6 MiB proto) — **Windows untested** |
| File change (NTFS / running WSL) to updated name results | < 1 s | Linux algorithmic check only (insert+query 0.59 ms) — **Windows NTFS/WSL untested (R1, R2)** |
| Idle CPU / RAM / index size | ~0% CPU, measured & reported | Linux algorithmic check only (name 61.1 MiB/1M; content 20.1% of corpus) — **Windows untested** |

### 12.2 Benchmarks as a Product Feature
- Deterministic corpus generator (`lode-bench gen`) creates:
  1. 1,000,000 filenames (Windows + WSL-style hierarchy, Unicode, deep paths, hard links).
  2. 10 GB mixed-content corpus (source code, markdown, CSV, logs, generated PDFs, DOCX, XLSX, PPTX, plus binary/corrupt noise).
- Single command (`lode-bench run`) outputs `results.json` and `REPORT.md` documenting:
  - Hardware, OS build, `rustc` version, tool versions, corpus hash, settings.
  - **p50 / p95 / p99**, **cold vs warm** separately, **full vs portable** separately.
  - **Indexing time, peak private RAM, and on-disk index size** alongside query times.
  - Equivalent queries & **exact result-set parity check** against **Everything**, **ripgrep**, and **tgrep**.
  - **Honest publication** of every query class where Lode loses.
- CI runs Criterion micro-benchmarks on hot paths (`trigram_extract`, `varint_intersect`, `name_query`, `query_parse`) with noise-tolerant regression thresholds; headline numbers come **only** from a documented physical Windows machine.

### 12.3 Testing Discipline
- **Test-first** (red → green → refactor) on every milestone.
- **Brute-force oracle**: Core correctness suite compares index results directly against an unindexed walk + linear scan on generated data (0 missed files, 0 phantom files).
- **Property tests (`proptest`)**: Query parser round-trips, HIR-to-trigram soundness (never drops a matching doc!), delta-varint encoding, name-index mutation sequences vs reference `HashMap`.
- **Fuzz targets (`cargo-fuzz`)**: Query parser, MFT/USN binary parsers, IPC frame decoder, PDF/DOCX/XLSX/PPTX extractors.
- **Fixtures**: Small committed fixtures for every format & encoding (UTF-8, UTF-16LE/BE, Windows-1252, Latin-1, Shift_JIS), plus corrupt, password-encrypted, zero-byte, zip-bomb, and oversized files.
- **Edge cases**: Renames, deletions, hard links, junctions/symlink loops, `\\?\` long paths (>260 chars), Unicode names (NFC/NFD/CJK/emoji), USN journal wrap/reset, crash mid-snapshot write, service unavailable, network disconnect, WSL distro shutdown mid-stream.
- **Host partition safety & disposable NTFS images**: On this Linux machine, **never mount, read, write, or modify any Windows partition or host block device**. All NTFS/MFT/USN parser tests on Linux run exclusively against deterministic synthetic byte fixtures (`USN_RECORD_V2`/`V3` buffers) and/or a **disposable regular-file NTFS disk image** stored in a temp directory (parsed directly as a file, never loop-mounted onto the host), plus fuzz targets.
- **CI & cross-checking**:
  - Locally (Linux): build & test all platform-independent crates + `lode-wsl-helper`, and run `cargo check --target x86_64-pc-windows-msvc --workspace --exclude lode-wsl-helper` (requires Windows stdlib target; see Risk R7) before pushing.
  - GitHub Actions: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo audit` / `cargo deny` on **`windows-latest`** (Windows workspace + service/sandbox tests) and **`ubuntu-latest`** (core crates + `lode-wsl-helper`).

### 12.4 Packaging & Fast Iteration on the Windows Test PC
- **Installer**: **WiX v5 MSI** (`perMachine`) installing `lode-tray.exe`, `lode-cli.exe`, `lode-parser-worker.exe`, `lode-ntfs-svc.exe` (registered with `ServiceInstall`/`ServiceControl` for clean upgrade/stop/start/uninstall), bundled `lode-wsl-helper` Linux binary, and optional login autostart toggle. **At most one UAC prompt.**
- **Portable**: `lode-portable-x86_64-windows.zip` (normal user, zero admin/service/registry writes).
- **Fast iteration updater**: `scripts/install.ps1` supporting:
  - `.\install.ps1` — downloads latest GitHub Release MSI (or `-Portable`), verifies `SHA256SUMS.txt`, runs silent upgrade `/qn /norestart` (stopping & restarting service cleanly).
  - `.\install.ps1 -PreRelease` — grabs newest CI/pre-release build for rapid testing.
  - `.\install.ps1 -LocalPath .\lode.msi` — installs/upgrades a locally downloaded artifact with checksum verification.
- **Clean uninstall**: MSI removes service, binaries, autostart key, and triggers cleanup of opted-in WSL helpers + per-user index prompt (or full removal via `--purge`).

---

## 13. Approved Decisions (2026-12-20)

1. **Project name**: **Lode** (`lode`).
2. **Design & plan approval**: Approved as documented here, in [PLAN.md](PLAN.md), and in [WINDOWS_TESTING.md](WINDOWS_TESTING.md) (including custom delta-varint `lode-content-index` with MIT attribution to `microsoft/tgrep`).
3. **Local Windows cross-check toolchain**: Approved — user-local `rustup` with `x86_64-pc-windows-msvc` stdlib target installed (no system packages modified).
4. **Phase 2 started**: Beginning with **M1** (platform-independent thin end-to-end slice built and tested on Linux).
