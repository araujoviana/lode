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

### M4 — PDF/Office Extractors, LZ4 Text Cache, Sandboxed Parser Worker & Security Hardening (`fc32b25`)
- Pure-Rust PDF (`lopdf 0.48`), DOCX/XLSX/PPTX (`zip` + streaming `quick-xml`, **`calamine` removed** after sparse-grid OOM review finding), `LegacyOfficeExtractor`, `lode-ipc` (256 MiB bounded incremental reader), `TextCache` (`cache_<gen>.lz4` pinned in `lode_commit.json`), `lode-parser-worker` (Unix self-hardening + `catch_unwind`), `SubprocessParserSandbox` (fail-closed Windows Job Object), 9 `cargo-fuzz` targets (175/175 passing).

### M5 — Windows Hardware Prototype Gate (`probes/`, `scripts/install.ps1`, `.github/workflows/probes.yml`)
- Built as standalone workspaces (`probes/Cargo.toml` and `probes/gui-shootout/Cargo.toml`) so root `lode` remains lean and unaffected.
- **`probes/wsl-fanotify-probe`**: Exact `WINDOWS_TESTING.md` flags (`--mode unpriv|fanotify`, `--test-dir`, `--transport none|tcp|vsock|both`), checks `inotify` sysctl limits, `fanotify_init(FAN_REPORT_DFID_NAME)`, `FAN_MARK_FILESYSTEM`, `open_by_handle_at`, loopback TCP & `AF_VSOCK` ping latency (with 2 s `SO_RCVTIMEO`/`SO_SNDTIMEO`), atomic `tempdir_in` + `create_new` cleanup under `sudo`, `bytes_returned` guard, zero `unsafe` in `File::from(fd)`. Live Linux `--mode unpriv` verified (`fanotify_init: ok`, `FAN_MARK_FILESYSTEM: EPERM` unpriv, `inotify_watch: ok`).
- **`probes/win-transport-bench`**: Loopback `127.0.0.1` 8-byte TCP echo server (10 s read/write timeouts, bounded 100-entry connection history with aggregate totals, atomic JSON report) + `AF_HYPERV` socket-creation probe on Windows.
- **`probes/win-mft-probe`**: Strictly read-only `CreateFileW` (`GENERIC_READ` only, `FILE_SHARE_READ|WRITE|DELETE`), pure-Rust bounds-checked `USN_RECORD_V2`/`V3` decoder (`parser.rs`, self-parenting root + cycle/depth guards, `DirAclCache`), `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA` (storing directories only in `frn_map` to cap RAM), `AccessCheck` sample, `bytes_returned` bounds checks, and safe `--live-test-dir` atomic unique subdir + `create_new` + exact-file drop guard (never `remove_dir_all` on caller dir).
- **`probes/gui-shootout/`**: `gui-win32-d2d` (Win32 `WC_LISTVIEWW` `LVS_OWNERDATA`, re-entrant-aliasing-safe `wnd_proc`), `gui-egui` (`eframe 0.36`), `gui-iced` (`iced 0.14`), uniform 10K-row `--auto-bench` JSON contract, and `gui-shootout.ps1`.
- **`scripts/install.ps1`**: Strict PS 5.1+/7+ installer & updater with SHA-256 enforcement, single-UAC-prompt elevated stop→`msiexec`→start with `try`/`finally` restart, and same-volume portable extraction without wiping pre-existing user data.
- **`.github/workflows/probes.yml`**: `permissions: contents: read`, builds Linux + Windows probes and bundles exact `C:\lode-probes\` layout + NUL-safe `SHA256SUMS.txt` into `lode-probes` artifact zip.

### M9 — Windows GUI & Tray UX (`crates/lode-tray`, upgraded to GPUI 0.3)
- **Decision**: Upgraded from classic Win32 controls to **GPUI 0.3 (`gpui` + `gpui_platform_windows`, DirectX 11 + DirectWrite + Windows 11 Mica backdrop)** paired with a lean Win32 message-only shell (`src/win_shell.rs`) for the tray icon, global hotkey, single-instance mutex, HKCU Run autostart, DWM dark mode, and Explorer/Shell launch. All state/logic remains isolated in platform-independent `config.rs`, `format.rs`, `viewmodel.rs`, and `worker.rs`.
- **Platform-independent core**:
  - `config.rs`: `ThemeMode` (`Dark`/`Light`), `HotkeySpec` (`Alt+Space` default), `TraySettings`, symlink-safe & portable-confined `SettingsStore` (atomic writes, strict non-`NotFound` metadata error propagation).
  - `format.rs`: `format_size`, pure-Rust UTC `format_timestamp_ms`, `format_location_badge` (`Line`, `Page`, `Sheet!Cell`, `Slide`, `¶`), `format_source_badge`, UTF-8-safe `PreviewModel`.
  - `viewmodel.rs`: `TrayViewModel` with stale `seq` rejection, `QueryFilterBar` (`regex`/`case`/`word`/`source`/`ext`), two-stage `Escape`, `Tab`/`BackTab` cycling, keyboard actions (`Enter`/`Reveal`/`CopyPath`), `DiagnosticsModel` with filterable skip ledger, mandatory two-step delete-all-indexes confirmation, and `apply_progress` error-clearing semantics.
  - `worker.rs`: `EngineWorker` owning `Engine` on a background thread with `Search` coalescing, async `SaveSettings`, `wake_callback` zero-polling wake, `yield_flag`-preempted `Shutdown` (preserving queued `SaveSettings`), mmap-safe `PurgeAllIndexes` (drops `Engine` before purge while preserving custom exclusions), `CachedWslProbe` (single `wsl.exe` invocation per refresh), and Windows `Full`-mode NTFS pipe probing.
- **GPUI frontend (`src/gpui_app/`) & Win32 shell (`src/win_shell.rs`)**:
  - `gpui_app/theme.rs`: Obsidian Dark & crisp Light palettes with Mica translucency, indigo accent, amber match-highlight tint, and distinct source/location badge colors.
  - `gpui_app/search_input.rs`: Custom single-line `EntityInputHandler` input with caret, selection, IME hooks, `ctrl-a`/`ctrl-v`/`ctrl-c`/`ctrl-x`, and placeholder.
  - `gpui_app/mod.rs`: Draggable transparent titlebar, mode badge, active indexing pill, rounded elevated command bar, filter chips (`Regex`, `Case`, `Word`, `Source`), split virtualized `uniform_list` panes (Name & Content matches separated), match-highlighted `StyledText` preview pane, inline Diagnostics drawer with two-step `Delete All Indexes` confirmation, and reactive zero-polling `async_channel` event bridges.
  - `win_shell.rs`: Single-instance `CreateMutexW` (portable-scoped), `HWND_MESSAGE` tray icon + context menu (`Start at Login` disabled & rejected in Portable mode), `RegisterHotKey` (`Alt+Space`), `HKCU\...\Run\Lode` autostart toggle (Full mode only), `DwmSetWindowAttribute` dark mode, validated `%SystemRoot%\explorer.exe /select` & `ShellExecuteW("open")`, and `raw-window-handle` HWND extraction.
  - `gpui`'s `windows-manifest` feature is disabled so Linux CI cross-checks `x86_64-pc-windows-msvc` without `embed-resource`.
- **Untested on real Windows**: Interactive GPUI rendering, Windows 11 Mica translucency, Dark/Light DWM framing, DirectX 11 initialization, high-DPI scaling, IME/accessibility, global hotkey latency (<100 ms p95), cold-start time (<1 s p95), idle CPU/RAM over 5 minutes, `prompt_for_paths` folder picker, tray modal lifecycle, and `explorer.exe`/`ShellExecuteW` behavior on real paths/WSL shares.

### M10 — Reproducible Benchmarks (`crates/lode-bench`, Criterion, CI, Docs)
- **`crates/lode-bench/`**:
  - `corpus.rs`: Deterministic `SplitMix64` generator with `Smoke` (1K names / 4 MiB), `Medium` (100K / 512 MiB), and `Full` (1M / 10 GiB) presets, sharded directories (≤1,000 files/dir), Unicode names, valid minimal PDF 1.4 / DOCX / XLSX / PPTX documents with known needles, binary/corrupt noise, and loop-safe BLAKE3 metadata + 256-byte prefix hash (`corpus_manifest.json`).
  - `stats.rs`: nearest-rank `p50`/`p95`/`p99` `LatencyStats`, non-following `dir_size_bytes`, and `EnvironmentInfo::detect` (`headline_eligible = cfg!(windows) && physical_windows` — never `true` on Linux/CI).
  - `competitors.rs`: `rg` (ripgrep) runner with `--glob` exclusions for non-text/Office files, 1 unmeasured warmup, subprocess-spawn disclosure, and exact relative-path parity checker; probe-only availability checks for `tgrep` and `es.exe` (Everything CLI).
  - `runner.rs` & `report.rs`: Full vs Portable separate runs, cold engine reopen vs warm runs (1 unmeasured warmup), cross-mode parity enforcement under `strict_parity`, `results.json` + `REPORT.md` with mandatory `NON-HEADLINE RUN` banner, `BLAKE3 Prefix-256 Hash` label, explicit **Where Lode Loses** section (always listing unavailable/probe-only competitors).
  - `benches/hot_paths.rs`: Criterion micro-benchmarks (`query_parse`, `varint_intersect`, `name_query_10k`, `content_trigram_candidates`).
- **Workflow & docs**: `.github/workflows/bench.yml` (smoke + Criterion regression check, non-headline artifact) and `docs/BENCHMARKS.md` (exact reproduction steps, methodology caveats, honest *pending physical Windows PC* headline table).
- **Verification (M10 after independent methodology review fixes)**: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` **275 passed, 0 failed** (`lode-bench`: 12/12 re-verified after fixes), `cargo check --target x86_64-pc-windows-msvc --workspace` clean, `cargo clippy --target x86_64-pc-windows-msvc -p lode-bench -- -D warnings` clean, `cargo bench -p lode-bench --bench hot_paths -- --test` clean.
- **Untested / pending for real Windows headline run**: Physical Windows PC execution of `--preset full`, wiring `Full` mode benchmark to `StreamNtfsSource` when `lode-ntfs-svc` is running, and full execution/parity adapters for `es.exe` (Everything) and `tgrep`.
- **Deferred from M10 review**: Negative `strict_parity` failure unit test, multi-shard (>1,000 files) corpus test, `BenchLoss` end-to-end test, combined `cold_open + cold_query` metric, and purging `full_*` scratch indexes before `portable_*` on 10 GiB runs.

### M8 — Opt-In Network Folders & Portable Mode Parity
- **`crates/lode-fallback/src/network.rs`**: `NetworkFolderConfig`, `NetworkFolderState`, deterministic `NetworkRescanScheduler` (exponential backoff, clamping on `add_folder` & `from_states`), `NetworkPathProbe`, `MockNetworkProbe`, `FsNetworkProbe` (timeout-bounded with per-path dedup + `MAX_INFLIGHT_NETWORK_PROBES=8` cap to avoid unbounded detached threads on hung mounts), `is_unc_path`, and `walk_network_folder` (`SourceKind::Network`).
- **`crates/lode-core/src/fs_util.rs`**: Added Windows `FILE_ATTRIBUTE_REPARSE_POINT` check to `ensure_private_dir` so junctions/symlinks are refused on Windows too.
- **`crates/lode-engine/src/mode.rs`**: `OperatingMode`, `ModeCapabilities`, `default_user_index_dir`, `detect_operating_mode` (symlink-safe `.lode-portable` check), and `validate_portable_path` (rejects empty paths, `..`, intermediate/leaf symlinks, and escapes outside `portable_root`).
- **`crates/lode-engine/src/network.rs` & `lib.rs`**:
  - `Engine::{add_network_folder, remove_network_folder, network_folders, rescan_network_folder, rescan_due_network_folders}` with stable `SourceId` indices, cached plain-text & structured doc extraction, directory IO-failure/empty-walk offline protection (preserving prior cached docs), and pause-aware `last_updated_ms`/`stale` handling.
  - `Engine::search` non-stalling guard: returns `None` on `text_cache` miss for ALL `SourceKind::Wsl | SourceKind::Network` docs (even before marked stale).
  - Portable confinement enforced in `open_or_create`, `compact`, and `save` (including `content/` subdir) and rejecting `OperatingMode::Portable` with `portable_root: None`; `symlink_metadata` check on `lode_commit.json`.
  - Backward-compatible `#[serde(default)] network_folders` in `CommitManifest` (`COMMIT_MANIFEST_VERSION = 1`).
- **`crates/lode-cli/src/main.rs`**: Global `--portable` / `--portable-dir` flags, optional `--index-dir` in portable mode across `index`/`search`/`status`/`compact`/`purge`/`network`, mode/limitations/network display in `status`, and `lode network {add,remove,rescan,list}` with `--json`.
- **Integration tests**: `crates/lode-engine/tests/m8_network_and_portable.rs` (2 tests) + `cli_portable_mode_and_network_commands` in `crates/lode-cli/tests/cli_integration.rs`.
- **Verification (M8 after independent security review fixes)**: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` **263 passed, 0 failed**, `cargo check --target x86_64-pc-windows-msvc --workspace` clean, `cargo clippy --target x86_64-pc-windows-msvc -p lode-core -p lode-fallback -p lode-engine -p lode-cli -- -D warnings` clean.
- **Untested on real Windows**: Real UNC SMB shares disconnecting/reconnecting, non-admin portable run from a USB/folder with zero writes outside it, and Windows directory junction handling in `mode.rs` / `ensure_private_dir`.
- **Deferred from M8 review**: Skipping re-extraction of unchanged `(size, mtime_ms)` files on scheduled network rescans; `--probe-timeout-ms` CLI flag & skipping no-op `save()` on `network remove`/`rescan`; `is_stale`/`source_kind` badges in non-JSON `lode search` output; checking `mode.rs` for `FILE_ATTRIBUTE_REPARSE_POINT` on Windows.

### M7 — Native WSL2 Helper (`lode-wsl-helper`) & Windows Bridge
- **`crates/lode-ipc/src/wsl.rs`**: Framed WSL wire protocol (`MSG_WSL_HELLO=20`, `MSG_WSL_AUTH_RESULT=21`, `MSG_WSL_HELPER_MSG=22`, `MSG_WSL_BRIDGE_CMD=23`, `MSG_WSL_RAW_DOC=24`), strict size/count caps, `constant_time_eq`, `validate_distro_name`, `validate_linux_path` (rejecting `.`/`..` traversal & control chars), `validate_token`, and zero-base64 binary `WslRawDocument` framing.
- **`crates/lode-wsl-helper/`** (Linux binary + non-Linux stub so `x86_64-pc-windows-msvc` stays green):
  - `cursor.rs`: atomic cursor persistence with symlink rejection and bounded load.
  - `privilege.rs`: `read_token_file` (`O_NOFOLLOW | O_NONBLOCK` on Linux, `fstat` `0600` & root-owner check, symlink rejection) and `drop_privileges(uid, gid)` (rejects `0`, calls `setgroups`/`setresgid`/`setresuid`, verifies `getresuid`/`getresgid`).
  - `walker.rs`: native parallel walk, symlink non-descent, virtual mount excludes, `ExclusionRules`, Unix `inode`/`dev`.
  - `watcher.rs`: pure-Rust bounds-checked `parse_fanotify_buffer`, `FanotifyWatcher` (handles `FAN_Q_OVERFLOW` → `RescanRequired` and coalesced delete+upsert masks), `InotifyWatcher` (`notify 9`), and `WslWatcher` auto-fallback.
  - `client.rs`: `run_session` / `run_tcp_session` (with `ReaderThreadGuard` shutdown+join), `WslRawDocument` fallback when JSON-escaped text exceeds `MAX_WSL_BATCH_BYTES`, and root/exclusion/traversal confinement on `RequestFileBytes`.
  - `templates.rs`: hardened systemd unit generator (required `--root`, `%` escaping, `ExecStart=` prefix rejection, `user` validation, `ReadWritePaths=`), idempotent `wsl.conf` add/remove (handling inline `#` comments & rejecting newlines), and strict POSIX uninstall script.
- **`crates/lode-engine/src/wsl.rs` & `lib.rs`**:
  - `wsl_root_path`, `wsl_display_path`, `map_wsl_display_path` (skipping valid Linux filenames with `\` without aborting the session).
  - Passive `WslDistroProbe` (`MockWslProbe` + Windows `PassiveWslProbe` running `wsl.exe --list --running --quiet` only, never booting stopped distros) + UTF-16LE/UTF-8 decoder.
  - `WslBridgeServer` (case-insensitive distro auth preserving display name, dummy constant-time compare for unknown distros, generic `"unauthorized"` rejection, `WslTcpListener` handshake/idle read timeouts, stale marking on unexpected disconnect).
  - Critical `Engine::search` guard: returns `None` on `text_cache` miss for `SourceKind::Wsl` so queries never touch `\\wsl.localhost`.
- **Integration & fuzz**: `crates/lode-engine/tests/m7_wsl_integration.rs` (2 loopback TCP tests incl. auth rejection, text + PDF sandbox forwarding, renames/deletes, stale-while-stopped lifecycle) and `fuzz/fuzz_targets/fuzz_wsl_ipc.rs`.
- **Verification (M7 after independent security review fixes)**: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` **246 passed, 0 failed**, `cargo check --target x86_64-pc-windows-msvc --workspace` clean, `cargo clippy --target x86_64-pc-windows-msvc -p lode-ipc -p lode-engine -p lode-wsl-helper -- -D warnings` clean (minor manifest advisory: `clap` unused on non-Linux target in `lode-wsl-helper`).
- **Untested on real Windows / WSL2**: Real `wsl.exe --list --running --quiet`, real `fanotify` as root inside WSL2, TCP vs `AF_VSOCK` transport choice, and `< 1 s` live edit latency across a real WSL2 VM.
- **Deferred from M7 review**: `InotifyWatcher` applying `DEFAULT_VIRTUAL_EXCLUDES` when watching `/`; pre-auth/post-auth separate `max_bytes` cap in `run_session_loop` (`MSG_WSL_HELPER_MSG` 8 MiB vs `MSG_WSL_RAW_DOC` 64 MiB); end-to-end test for full-duplex `RequestRescan`/`RequestFileBytes` and `fuzz_wsl_ipc` exercising framed `authenticate_stream`.

### M6 — Privileged NTFS Reader Service & Engine Adapter
- **`crates/lode-ipc/src/ntfs.rs`**: Framed wire protocol (`MSG_NTFS_REQUEST=10`, `MSG_NTFS_RESPONSE=11`, `\\.\pipe\lode-ntfs-v1`, `MAX_NTFS_REQUEST_BYTES=16 KiB`, `MAX_NTFS_BATCH_RECORDS=16_384`, decimal-string `u128_serde` FRNs).
- **`crates/lode-ntfs-svc/`**:
  - Pure-Rust (0 `unsafe`): `mft.rs` (boot sector, 512-byte USA stride fixup for 4Kn compatibility, MFT record parser preserving hard links & ignoring DOS-only aliases, `continue` past non-`FILE` slots, `read_ntfs_image_file` rejecting symlinks/devices, `build_synthetic_ntfs_image`), `usn.rs` (`USN_RECORD_V2`/`V3` decoder, `UsnTracker` with FRN 0 rejected as root), `acl.rs` (`SubtreeAclFilter<A>` fail-closed top-down cache + boundary-safe invalidation), `server.rs` (`serve_connection`, `SERVER_BATCH_SIZE=4_096`, `SERVER_BATCH_MAX_BYTES=4 MiB`, `MAX_NTFS_REQUEST_BYTES` enforcement, rename-boundary ACL invalidation & `RescanRequired` on restricted-to-visible dir moves).
  - Windows-only `win_service.rs`: SDDL `D:(A;;GA;;;SY)(A;;GRGW;;;IU)`, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` persistent pipe handle preventing squatting gaps, overlapped `ConnectNamedPipe`/`ReadFile`/`WriteFile` with manual-reset stop event + `CancelIoEx` for interruptible SCM stop, `ImpersonationGuard` + abort-on-failed-`RevertToSelf`, `Arc<OwnedHandle>` in `WinTokenAclChecker`, 8-byte aligned `Vec<u64>` `PRIVILEGE_SET` buffer, `WinNtfsBackend` caching `DirFrnMap` across `snapshot`/`changes_since` (returns `RescanRequired` after service restart). Confirmed zero file-content reads (`can_read_file` always returns `Ok(false)`).
- **`crates/lode-engine/`**: `src/ntfs.rs` (`StreamNtfsSource`, `connect_ntfs_pipe`, `VolumeIndexSummary`, `CatchUpOutcome`, `is_service_unavailable_error`), `Engine::{index_volume, catch_up_volume, index_volume_or_fallback, apply_changes_with_acl}` with `volume_key` root normalization, `SourceId` rewrite on catch-up, and case-insensitive descendant re-check on `SecurityChanged`.
- **Integration & fuzz**: `crates/lode-engine/tests/m6_ntfs_integration.rs` (6 tests incl. disposable regular-file NTFS image, hard links, Unicode, >260-char path, reparse junction, incremental USN, journal wrap rescan, two-account ACL + revocation, fallback, fuzz-smoke, and M6 review regressions); added `fuzz_mft.rs`, `fuzz_usn.rs`, and extended `fuzz_ipc.rs`.
- **Verification (M6 after independent security review fixes)**: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` **207 passed, 0 failed**, `cargo check --target x86_64-pc-windows-msvc --workspace` clean, `cargo clippy --target x86_64-pc-windows-msvc -p lode-ntfs-svc -p lode-engine -- -D warnings` clean.
- **Untested on real Windows**: Live SCM service install/stop, named-pipe SDDL/impersonation, `AccessCheck` on real ACLs, and `FSCTL_*_USN_*` IOCTLs on a real NTFS volume.
- **Deferred from M6 review**: `GetNamedSecurityInfoW` follows directory reparse points (prefer `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `GetSecurityInfo` during live Windows validation); streaming pass-through of `WinNtfsBackend::snapshot` files and `Engine::index_volume` records to further reduce peak RAM on multi-million-file volumes; `SecurityChanged` + `Delete` directory-level `is_dir` wire metadata.

### Verification (M5 after read-only safety review fixes)
- Root `lode` workspace untouched: `cargo test --workspace` **175 passed, 0 failed**.
- `probes/Cargo.toml`: `fmt --check` clean, `clippy --all-targets -- -D warnings` clean, `cargo test` **13 passed, 0 failed** (`win-mft-probe` 6, `win-transport-bench` 4, `wsl-fanotify-probe` 3), `x86_64-pc-windows-msvc` check & clippy `-D warnings` clean for `win-transport-bench` & `win-mft-probe`.
- `probes/gui-shootout/Cargo.toml`: `fmt --check` clean, `clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` **21 passed, 0 failed** (7 per crate), `x86_64-pc-windows-msvc` check clean for all 3 GUI crates (`gui-win32-d2d`, `gui-egui`, `gui-iced`).
- `.github/workflows/probes.yml`: YAML validated cleanly.
- **Untested on real Windows**: Running `win-mft-probe.exe`, `win-transport-bench.exe`, `wsl-fanotify-probe` inside WSL2, `gui-shootout.ps1`, and `scripts/install.ps1` (`pwsh` is not installed on this Linux host).

### Remaining Verification Notes (from M5 safety review)
- `win-transport-bench` probes `AF_HYPERV` socket creation only (does not bind/listen yet — noted in `docs/WINDOWS_TESTING.md`).
- `gui-win32-d2d` currently uses `WC_LISTVIEWW` + GDI rather than Direct2D/DirectWrite; `gui-egui`/`gui-iced` hotkey trials currently hide/show in the same tick and will be refined when real-Windows numbers are collected.
- `scripts/install.ps1` and `gui-shootout.ps1` should be syntax/run-checked on real Windows (`pwsh`/PowerShell 5.1) before release.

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
- **M11 — Packaging & Open-Source Release (built, pending real-Windows install/uninstall test)**:
  - `packaging/wix/Package.wxs` (WiX v5 MSI installing `lode-tray.exe`, `lode-ntfs-svc.exe` as `LodeNtfsSvc`, `lode-parser-worker.exe`, `lode.exe`, `wsl/lode-wsl-helper`, `uninstall.ps1`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, Start Menu shortcut).
  - `scripts/install.ps1` aligned to `araujoviana/lode`, `LodeNtfsSvc`, `%LOCALAPPDATA%\Lode`, dotfile-safe Portable copy (`.lode-portable`), and `lode-tray` stop before MSI upgrade.
  - `scripts/uninstall.ps1` (stops `lode-tray`, removes `HKCU\...\Run\Lode`, cleans `lode-wsl-helper` from running WSL2 distros by default, uninstalls MSI/`LodeNtfsSvc`, deletes `%LOCALAPPDATA%\Lode` unless `-KeepData`).
  - `.github/workflows/release.yml` (builds `lode-wsl-helper`, WiX v5 MSI, Portable ZIP with `.lode-portable`, `SHA256SUMS.txt`; publishes GitHub Release only on `v*` tags).
  - Docs: `README.md`, `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`.
- **Untested on real Windows**: Full install → index → search (name + PDF + Office + WSL + portable) → upgrade via `install.ps1` → uninstall via `uninstall.ps1` cycle, interactive GPUI rendering/Mica/latency/RAM, screenshots/GIF, and headline physical-PC benchmarks.
- **Parallel user action**: Download the `Release` workflow dry-run artifact (or cut a `v0.1.0-alpha.1` tag) and run [WINDOWS_TESTING.md](WINDOWS_TESTING.md) on the real Windows PC to resolve R1–R3.

## Open Risks (Unresolved Until Real Windows Testing)
- **R1**: Real WSL2 ext4 `fanotify` + `open_by_handle_at` + loopback TCP vs `AF_VSOCK` ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 1).
- **R2**: Real NTFS MFT/USN throughput + directory `AccessCheck` ACL cache ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 2).
- **R3**: GUI toolkit (`win32-d2d` vs `egui` vs `iced`) & process model ([WINDOWS_TESTING.md](WINDOWS_TESTING.md) Prototype 3).
- **R4–R6**: 10 GB mixed-document corpus behavior, corporate GPO AppContainer fallback, unsigned binary SmartScreen/Defender notices.
