# Lode Benchmarks

> **Status**: **Pending physical Windows PC execution.** No headline performance numbers are published yet. Linux/CI runs verify determinism, parity, and report generation only and are **never** evidence of Windows speed or behavior.

---

## Reproducing Headline Numbers (One Command Each)

On a documented physical Windows PC (with Everything CLI `es.exe`, `rg` / ripgrep, and optionally `tgrep` on `PATH`):

```powershell
# 1. Generate the deterministic 1M-name + 10 GiB mixed-content corpus
cargo run --release -p lode-bench -- gen --out C:\lode-bench\corpus --preset full

# 2. Run Full and Portable benchmarks with cold/warm runs, parity checks, and competitors
cargo run --release -p lode-bench -- run `
  --corpus C:\lode-bench\corpus `
  --out C:\lode-bench\report `
  --work-dir C:\lode-bench\work `
  --cold-runs 3 `
  --warm-runs 10 `
  --competitors `
  --physical-windows
```

Outputs written to `C:\lode-bench\report\`:
- `results.json` — machine-readable run metadata, percentiles (`p50`, `p95`, `p99`), index times, index sizes, parity results, and losses.
- `REPORT.md` — human-readable Markdown report with a mandatory `NON-HEADLINE RUN` banner unless executed on Windows with `--physical-windows`.

For a quick local sanity check:

```sh
cargo run --release -p lode-bench -- gen --out target/bench-smoke/corpus --preset smoke
cargo run --release -p lode-bench -- run --corpus target/bench-smoke/corpus --out target/bench-smoke/out
```

---

## Methodology

- **Separate corpora**:
  - `names/`: 1,000,000 files sharded across subdirectories (≤1,000 files/dir) with varied extensions, Unicode names, and guaranteed needle files.
  - `content/`: 10 GiB mixed content (`.rs`, `.ts`, `.py`, `.md`, `.csv`, `.log`), valid generated `.pdf`, `.docx`, `.xlsx`, and `.pptx` documents with known needles, binary `.bin` noise, and a corrupt `.pdf`.
- **Modes measured separately**:
  - **Full mode** (currently exercises `index_folder` fallback scanner; real-Windows NTFS service benchmark wiring is tracked for post-M5/M9 execution).
  - **Portable mode** (`detect_operating_mode(..., true, false)`, zero writes outside the portable folder, fallback scanner).
  - Cross-mode parity is enforced: under `--strict-parity` (default), `Full` and `Portable` must return identical hit sets.
- **Cold vs Warm**:
  - **Cold** runs drop and reopen a fresh `Engine::open_or_create` from disk before each query. (Caveat: `index_folder` + `save` runs earlier in the same process and warms the OS page cache; true OS page-cache eviction requires elevated tools or reboot on Windows.)
  - **Warm** runs perform 1 unmeasured warmup iteration, then reuse the open `Engine` across iterations.
- **Exact parity checks & competitor status**:
  - Every query checks Lode's result set against expected needles.
  - **`rg` (ripgrep)**: actively timed (1 unmeasured warmup; includes CLI subprocess spawn overhead, unlike Lode's in-process `warm` timings) and parity-checked on text/code queries (`rare_term`, `or_query`, `regex_query`) with `--glob` exclusions for `.bin`/`.pdf`/`.docx`/`.xlsx`/`.pptx`.
  - **`es.exe` (Everything) & `tgrep`**: currently **probe-only** (availability & version detection); full execution/parity adapters will be wired before publishing headline Windows comparisons.
  - Corpus integrity uses a deterministic **BLAKE3 metadata + 256-byte prefix hash**.
  - `--preset full` (1M files + 10 GiB content) requires substantial free RAM and disk space (~20–30+ GiB free disk for corpus + scratch indexes).
  - Any parity mismatch fails the run unless `--no-strict-parity` is passed.
- **Honest losses**:
  - Every query where a timed competitor's `p95` beats Lode's `p95` is explicitly listed under **Where Lode Loses** alongside the ratio, plus any unavailable/probe-only competitors.

---

## Headline Targets vs Measured (Physical Windows PC)

| Metric | Target | Full (Windows) | Portable (Windows) | Status |
| :--- | :---: | :---: | :---: | :--- |
| Hotkey to usable search box (tray running) | < 100 ms p95 | *pending* | *pending* | Open risk (R3) |
| Cold start to usable name search (saved index) | < 1 s p95 | *pending* | *pending* | Untested on Windows |
| Name query, engine side (1M files) | < 10 ms p95 | *pending* | *pending* | Untested on Windows |
| Indexed content query, first results (10 GiB) | < 100 ms p95 | *pending* | *pending* | Untested on Windows |
| NTFS / running WSL change to updated name results | < 1 s | *pending* | N/A | Open risks (R1, R2) |
| Idle CPU / RAM / index size | ~0% CPU | *pending* | *pending* | Untested on Windows |

---

## Micro-Benchmarks

Criterion micro-benchmarks live in `crates/lode-bench/benches/hot_paths.rs` (`query_parse`, `varint_intersect`, `name_query_10k`, `content_trigram_candidates`):

```sh
cargo bench -p lode-bench --bench hot_paths
```
