# Architecture Overview

Lode splits indexing, document parsing, NTFS metadata access, WSL2 watching, and UI rendering across focused crates and narrow process boundaries.

## Process and privilege boundaries

```text
+-------------------------------------------------------------------+
| lode-tray.exe (normal user, GPUI 0.3 DX11 + win_shell.rs)         |
| - Search UI, tray icon, global hotkey (Alt+Space), settings       |
| - Owns lode-engine (name index, content index, query executor)    |
+-------+-------------------------+-------------------------+-------+
        | Named pipe (SDDL)       | Stdin/stdout framed IPC | TCP (authenticated)
        | \\.\pipe\lode-ntfs-v1   | Job Object / rlimits    | loopback
        v                         v                         v
+---------------------+  +-----------------------+  +-----------------------+
| lode-ntfs-svc.exe   |  | lode-parser-worker.exe|  | lode-wsl-helper       |
| (SYSTEM service)    |  | (low-privilege child) |  | (inside WSL2 distro)  |
| - Service: LodeNtfsSvc | - PDF / DOCX / XLSX / |  | - Native fanotify /   |
| - Reads MFT & USN   |  |   PPTX extraction     |  |   inotify watcher     |
| - AccessCheck ACL   |  | - Time/RAM/size caps  |  | - Streams live deltas |
| - Never opens files |  | - Crash-isolated      |  | - Never wakes stopped |
+---------------------+  +-----------------------+  +-----------------------+
```

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| `lode-core` | Shared data types, errors, exclusion rules, symlink-safe atomic file utilities. |
| `lode-query` | Query parser (plain text, phrases, negation, `OR` groups, `ext:`, `path:`, `size:`, `date:`, `source:`, regex/case/word). |
| `lode-name-index` | In-memory + `mmap`/BLAKE3 snapshot file-name index with trigram acceleration and live upsert/rename/delete. |
| `lode-content-index` | Segmented LSM trigram index, external spill builder, compaction, LZ4 cached extracted text, snippet verification. |
| `lode-extractors` | Encoding-aware plain text extractor (`encoding_rs`) plus pure-Rust PDF (`lopdf`), DOCX, XLSX, and PPTX (`zip` + `quick-xml`). |
| `lode-fallback` | Parallel folder walker, `notify` watcher, and timeout-bounded opt-in network folder rescan scheduler. |
| `lode-ipc` | Bounded framed wire protocols for NTFS service, parser worker, and WSL2 helper. |
| `lode-parser-worker` | Isolated subprocess for untrusted PDF/Office extraction with `catch_unwind` and platform hardening. |
| `lode-ntfs-svc` | Pure-Rust MFT/USN decoders, subtree ACL cache, and Windows service host (`LodeNtfsSvc`). |
| `lode-wsl-helper` | Linux binary for native WSL2 walking, `fanotify`/`inotify` watching, cursor persistence, and systemd templates. |
| `lode-engine` | Orchestrates indexes, persistence (`lode_commit.json`), throttling, mode detection (`Full` vs `Portable`), NTFS/WSL/network adapters. |
| `lode-tray` | Windows desktop GUI (`gpui` + `gpui_platform_windows` D3D11 + Mica) and lean Win32 shell (`win_shell.rs`), plus headless ViewModel/worker. |
| `lode-cli` | Headless CLI (`lode.exe`) sharing `lode-engine`, with JSON output for scripting and benchmarks. |
| `lode-bench` | Deterministic corpus generator, cold/warm benchmark runner, parity checker, and Markdown/JSON report generator. |

## Persistence and crash safety

- Index data lives in `%LOCALAPPDATA%\Lode\indexes` in Full mode, or `<portable_root>\data\indexes` when `.lode-portable` sits next to `lode-tray.exe`.
- Writes use temp-file + fsync + atomic rename, pinned by a single `lode_commit.json` commit manifest.
- Name snapshots and content segments carry BLAKE3 checksums and are memory-mapped read-only. Orphaned files left by a crash are ignored on load and cleaned up on compaction.
- Extracted text is cached in `cache_<gen>.lz4` with decompression-size guards so queries never block on `\\wsl.localhost` or offline network shares.

## Further reading

- [DESIGN.md](DESIGN.md) for trade-offs, alternatives, and decision history
- [PLAN.md](PLAN.md) for milestone breakdown and acceptance criteria
- [BENCHMARKS.md](BENCHMARKS.md) for benchmark methodology and pending Windows results
- [WINDOWS_TESTING.md](WINDOWS_TESTING.md) for hardware validation commands
