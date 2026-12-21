# Lode

Fast Windows desktop search for file names, file contents, and live WSL2 files from one search box. Written in Rust.

Everything (voidtools) is great for file names, but it does not index file contents by default and can only scan WSL2 folders on a schedule. Lode combines NTFS Master File Table indexing, an on-disk trigram content index, and a native Linux helper inside WSL2 so name, content, and Linux results stay fast and current.

## Status

Lode is ready for early Windows testing. The core engine, GPU-accelerated desktop app, installer, and release workflow are built and pass automated CI on Linux and Windows runners:

- Desktop GUI and tray app (`lode-tray`) built with GPUI 0.3 (DirectX 11, DirectWrite, Windows 11 Mica backdrop)
- NTFS MFT/USN reader service (`lode-ntfs-svc`) with per-user ACL filtering
- Persistent trigram content index with sandboxed PDF, DOCX, XLSX, and PPTX extraction
- Native WSL2 helper (`lode-wsl-helper`) that streams changes without waking stopped distros
- Portable mode (no admin rights required) and opt-in network folders
- WiX v5 MSI installer, Portable ZIP, SHA-256 updater (`scripts/install.ps1`), and clean uninstaller (`scripts/uninstall.ps1`)
- Reproducible benchmark harness (`lode-bench`)

Still pending on a physical Windows PC: interactive GPUI visual verification and screenshots, real-Windows MSI install/upgrade/uninstall testing, live NTFS MFT/USN and WSL2 measurements, and headline hardware benchmarks. See [docs/STATUS.md](docs/STATUS.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Features

- **Unified search**: instant file name matches and indexed content matches in one query, separated clearly in the UI, with a match-highlighted preview pane.
- **Flexible filters**: extension, path, size, date, source (Windows, WSL, or network), regex, case sensitivity, and whole words. Plain text works without learning syntax.
- **Document contents**: searches plain text and code (UTF-8, UTF-16, and common legacy encodings), plus PDF, DOCX, XLSX, and PPTX with match locations (line, page, sheet and cell, or slide).
- **Live WSL2 results**: a small Linux binary watches opted-in distros natively instead of polling `\\wsl.localhost`. Stopped distros keep their last known results marked as possibly stale and are never booted just to index.
- **Portable and private**: runs without administrator rights using a parallel folder scanner. Untrusted PDF and Office files are parsed in a separate low-privilege worker. Indexes stay local per user under `%LOCALAPPDATA%\Lode` (or `data\` in Portable mode), with no telemetry or network uploads.

## Install, upgrade, and uninstall

Releases are built by [.github/workflows/release.yml](.github/workflows/release.yml) and include an MSI installer, a Portable ZIP, and `SHA256SUMS.txt`. Once a release tag is published, you can install or upgrade with PowerShell:

```powershell
# Full MSI install or upgrade (single UAC prompt, preserves %LOCALAPPDATA%\Lode)
irm https://raw.githubusercontent.com/araujoviana/lode/main/scripts/install.ps1 | iex
```

To use local files or flags, download [scripts/install.ps1](scripts/install.ps1) and run it directly:

```powershell
# Install or upgrade the latest pre-release
.\install.ps1 -PreRelease

# Install Portable mode (no admin rights, no service, no Registry changes)
.\install.ps1 -Portable -InstallDir "$env:LOCALAPPDATA\Lode\portable"

# Install a local build with sidecar SHA256SUMS.txt
.\install.ps1 -LocalPath .\lode-0.1.0-x86_64-pc-windows-msvc.msi

# Uninstall (removes tray process, autostart, WSL helpers in running distros, MSI, LodeNtfsSvc, and indexes)
.\uninstall.ps1
```

Pass `-KeepData` to `uninstall.ps1` if you want to keep `%LOCALAPPDATA%\Lode`. Pass `-IncludeStoppedWsl` only if you want it to start stopped WSL2 distros to remove the helper.

## Known limitations

- Legacy binary Office formats (`.doc`, `.xls`, `.ppt`) and OCR for scanned PDFs are out of scope for v1.
- Release binaries are currently unsigned, so Windows SmartScreen or Defender may show an unknown-publisher prompt.
- Portable mode uses parallel folder scanning instead of the NTFS MFT/USN service, disables Start at Login, and does not run the WSL2 helper setup.
- Real-Windows benchmark numbers have not been collected yet; CI runs are smoke checks only.

## Building from source

Requires Rust 1.88 or newer.

```bash
git clone https://github.com/araujoviana/lode.git
cd lode
cargo test --workspace
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the crate layout and privilege boundaries, [CONTRIBUTING.md](CONTRIBUTING.md) for development conventions, [SECURITY.md](SECURITY.md) for the threat model, [CHANGELOG.md](CHANGELOG.md) for changes, and [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md) for Windows test commands.

## License

MIT. See [LICENSE](LICENSE). The trigram index design takes inspiration from [microsoft/tgrep](https://github.com/microsoft/tgrep) (MIT); see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
