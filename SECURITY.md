# Security Policy

## Security design

Lode indexes private files and parses untrusted documents, so its architecture isolates privilege and untrusted input:

- **Minimal privileged reader (`LodeNtfsSvc`)**: The Windows service only reads NTFS MFT records and the USN change journal. It never opens file contents, parses documents, or answers search queries. Its named pipe (`\\.\pipe\lode-ntfs-v1`) rejects remote clients (`PIPE_REJECT_REMOTE_CLIENTS`), uses a restrictive SDDL (`D:(A;;GA;;;SY)(A;;GRGW;;;IU)`), and impersonates the caller to evaluate `AccessCheck` permissions before streaming records.
- **Sandboxed document parsing (`lode-parser-worker`)**: PDF, DOCX, XLSX, and PPTX files are treated as untrusted input and extracted in a separate low-privilege child process with bounded IPC sizes, timeouts, decompression limits, and memory/process restrictions (Job Object on Windows, rlimits on Unix). A malformed file cannot take down the tray app.
- **Local-only private indexes**: Indexes are stored per user (`%LOCALAPPDATA%\Lode\indexes` in Full mode, or `data\indexes` in Portable mode) using symlink/reparse-point checks. Lode collects zero telemetry and performs no network uploads. Users can delete all indexes from the Diagnostics drawer or via `lode purge`.
- **Verified installs and clean uninstall**: `scripts/install.ps1` verifies SHA-256 checksums against `SHA256SUMS.txt` before installing or upgrading and refuses `-SkipChecksum` for remote downloads. `scripts/uninstall.ps1` removes the tray process, autostart entry, WSL2 helpers, MSI/service, and local indexes (unless `-KeepData` is passed).
- **WSL2 helper hardening**: Helper connections require a secret token checked in constant time, reject path traversal and virtual mounts, and never start stopped distros.

## Supported versions

Lode is currently in pre-release (`0.1.x`). Security fixes land on `main` and in the latest pre-release.

## Reporting a vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories on `https://github.com/araujoviana/lode/security/advisories/new`. Include a short description, reproduction steps, affected version or commit, and potential impact. We will acknowledge reports as quickly as possible and coordinate a fix before public disclosure.
