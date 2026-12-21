# Changelog

All notable changes to Lode are documented in this file.

## Unreleased (0.1.0)

Initial pre-release implementation across milestones M1 to M11. Real-Windows hardware validation, interactive GPUI visual QA, and headline physical-PC benchmarks remain pending.

### Added
- **Desktop GUI & Tray (`lode-tray`)**: GPU-accelerated GPUI 0.3 frontend (DirectX 11, DirectWrite, Windows 11 Mica backdrop) with Obsidian Dark and Light themes, custom IME-aware `SearchInput`, virtualized split Name and Content lists, match-highlighted preview pane with location badges, filter chips (`Regex`, `Case`, `Word`, `Source`), inline Diagnostics drawer with skip ledger and two-step index deletion, plus a lean Win32 shell (`win_shell.rs`) for tray icon, `Alt+Space` global hotkey, single-instance mutex, HKCU Run autostart (Full mode only), and Explorer reveal.
- **Core Engine (`lode-core`, `lode-query`, `lode-name-index`, `lode-content-index`, `lode-engine`)**: Unified query parser (`ext:`, `path:`, `size:`, `date:`, `source:`, `OR` groups, phrases, negation, regex, case, whole-word), `mmap`/BLAKE3 name snapshots, segmented LSM trigram content index with external spill builder and compaction, LZ4 extracted text cache, atomic `lode_commit.json` manifests, exclusion rules, throttling, and Portable mode confinement (`.lode-portable`).
- **Document Extraction & Sandboxing (`lode-extractors`, `lode-ipc`, `lode-parser-worker`)**: Encoding-aware text/code extractor plus pure-Rust PDF, DOCX, XLSX, and PPTX extractors with exact location spans, isolated in a bounded low-privilege subprocess worker.
- **Privileged NTFS Service (`lode-ntfs-svc`)**: Read-only MFT and USN journal reader service (`LodeNtfsSvc`) with SDDL-restricted named pipe (`\\.\pipe\lode-ntfs-v1`), caller token impersonation, `AccessCheck` subtree ACL cache, and graceful fallback when unavailable.
- **WSL2 Helper (`lode-wsl-helper`)**: Native Linux binary with `fanotify`/`inotify` watching, cursor persistence, privilege drop, systemd/wsl.conf templates, and passive Windows distro probing that never wakes stopped distros.
- **Opt-In Network Folders (`lode-fallback`)**: Timeout-bounded UNC/network folder probe and scheduled rescanning with offline/stale preservation.
- **CLI & Benchmarks (`lode-cli`, `lode-bench`)**: Headless CLI with JSON output, deterministic corpus generator, cold/warm benchmark runner, ripgrep parity checks, Criterion micro-benchmarks, and Markdown/JSON reports.
- **Packaging & Release (M11)**: WiX v5 MSI installer (`packaging/wix/Package.wxs`), Portable ZIP with `.lode-portable`, `scripts/install.ps1` updater with SHA-256 verification and single-UAC upgrade, `scripts/uninstall.ps1` clean uninstaller, `.github/workflows/release.yml`, and open-source docs (`README.md`, `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, `SECURITY.md`).
