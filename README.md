# Lode

Fast Windows desktop search for file names, file contents, and live WSL2 files from one search box. Written in Rust.

Everything (voidtools) is great for file names, but it does not index file contents by default and can only scan WSL2 folders on a schedule. Lode combines NTFS Master File Table indexing, an on-disk trigram content index, and a native Linux helper inside WSL2 so name, content, and Linux results stay fast and current.

## Status

Lode is under active development. The core engine is built and tested:

- NTFS MFT/USN reader service (`lode-ntfs-svc`) with per-user ACL filtering
- Persistent trigram content index with sandboxed PDF, DOCX, XLSX, and PPTX extraction
- Native WSL2 helper (`lode-wsl-helper`) that streams changes without waking stopped distros
- Portable mode (no admin rights required) and opt-in network folders
- Reproducible benchmark harness (`lode-bench`)

Still in progress: the Windows desktop GUI (`lode-tray`), MSI installer, and real-Windows hardware benchmarks. See [docs/STATUS.md](docs/STATUS.md) for details.

## Features

- **Unified search**: instant file name matches and indexed content matches in one query, with filters for extension, path, size, date, source, regex, case sensitivity, and whole words.
- **Document contents**: searches plain text and code (UTF-8, UTF-16, and common legacy encodings), plus PDF, DOCX, XLSX, and PPTX with match locations (line, page, sheet and cell, or slide).
- **Live WSL2 results**: a small Linux binary watches opted-in distros natively instead of polling `\\wsl.localhost`. Stopped distros keep their last known results marked as possibly stale and are never booted just to index.
- **Portable and private**: runs without administrator rights using a parallel folder scanner. Untrusted PDF and Office files are parsed in a separate low-privilege worker. Indexes stay local per user, with no telemetry or network uploads.

## Testing on Windows

Hardware prototypes and Windows test instructions are in [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md). Prebuilt probe binaries are available from the `Probes` workflow artifacts in GitHub Actions.

## Building from source

Requires Rust 1.88 or newer.

```bash
git clone https://github.com/araujoviana/lode.git
cd lode
cargo test --workspace
```

For architecture decisions and open risks, see [docs/DESIGN.md](docs/DESIGN.md) and [docs/PLAN.md](docs/PLAN.md). Benchmark methodology is documented in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## License

MIT. See [LICENSE](LICENSE). The trigram index design takes inspiration from [microsoft/tgrep](https://github.com/microsoft/tgrep) (MIT); see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
