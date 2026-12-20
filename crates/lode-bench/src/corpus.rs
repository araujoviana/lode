//! Deterministic synthetic corpus generator and manifest loader.

use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use lode_core::{LodeError, Result};
use serde::{Deserialize, Serialize};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

pub const DEFAULT_SEED: u64 = 0x4C4F_4445_2026_0001;
const SHARD_SIZE: usize = 1_000;
const HASH_PREFIX_BYTES: usize = 256;

const NAME_EXTS: &[&str] = &[
    "rs", "ts", "py", "md", "txt", "pdf", "docx", "xlsx", "pptx", "log", "csv",
];
const CONTENT_TEXT_EXTS: &[&str] = &["rs", "ts", "py", "md", "csv", "log"];
const FILLER_WORDS: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "gamma", "hazel", "ivory", "jasper",
    "kernel", "lantern", "meadow", "nebula", "oracle", "photon", "quartz", "ripple", "summit",
    "timber", "umbra", "vector", "willow", "xenon", "yonder", "zenith",
];

/// Deterministic SplitMix64 PRNG.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }
}

/// Corpus size preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusPreset {
    Smoke,
    Medium,
    Full,
}

impl CorpusPreset {
    pub fn default_names_count(self) -> usize {
        match self {
            Self::Smoke => 1_000,
            Self::Medium => 100_000,
            Self::Full => 1_000_000,
        }
    }

    pub fn default_content_mib(self) -> u64 {
        match self {
            Self::Smoke => 4,
            Self::Medium => 512,
            Self::Full => 10_240,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Medium => "medium",
            Self::Full => "full",
        }
    }
}

/// Specification for generating a synthetic benchmark corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusSpec {
    pub preset: CorpusPreset,
    pub seed: u64,
    pub names_count_override: Option<usize>,
    pub content_mib_override: Option<u64>,
}

impl Default for CorpusSpec {
    fn default() -> Self {
        Self {
            preset: CorpusPreset::Smoke,
            seed: DEFAULT_SEED,
            names_count_override: None,
            content_mib_override: None,
        }
    }
}

impl CorpusSpec {
    pub fn effective_names_count(&self) -> usize {
        self.names_count_override
            .unwrap_or_else(|| self.preset.default_names_count())
    }

    pub fn effective_content_bytes(&self) -> u64 {
        let mib = self
            .content_mib_override
            .unwrap_or_else(|| self.preset.default_content_mib());
        mib.saturating_mul(1024 * 1024)
    }
}

/// Manifest written to `<out>/corpus_manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusManifest {
    pub preset: String,
    pub seed: u64,
    pub names_files: usize,
    pub content_files: usize,
    pub content_bytes: u64,
    pub corpus_hash: String,
}

/// Generates a deterministic synthetic corpus under `out_dir`.
pub fn generate_corpus(out_dir: &Path, spec: &CorpusSpec) -> Result<CorpusManifest> {
    let names_dir = out_dir.join("names");
    let content_dir = out_dir.join("content");

    if names_dir.exists() {
        fs::remove_dir_all(&names_dir)?;
    }
    if content_dir.exists() {
        fs::remove_dir_all(&content_dir)?;
    }
    fs::create_dir_all(&names_dir)?;
    fs::create_dir_all(&content_dir)?;

    let mut rng = SplitMix64::new(spec.seed);

    let names_files = generate_names(&names_dir, spec.effective_names_count(), &mut rng)?;
    let (content_files, content_bytes) =
        generate_content(&content_dir, spec.effective_content_bytes(), &mut rng)?;

    let corpus_hash = compute_corpus_hash(out_dir)?;

    let manifest = CorpusManifest {
        preset: spec.preset.as_str().to_string(),
        seed: spec.seed,
        names_files,
        content_files,
        content_bytes,
        corpus_hash,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| LodeError::Other(format!("failed to serialize corpus manifest: {e}")))?;
    fs::write(out_dir.join("corpus_manifest.json"), manifest_bytes)?;

    Ok(manifest)
}

/// Loads `corpus_manifest.json` from `corpus_dir`.
pub fn load_corpus_manifest(corpus_dir: &Path) -> Result<CorpusManifest> {
    let path = corpus_dir.join("corpus_manifest.json");
    let bytes = fs::read(&path)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| LodeError::Other(format!("failed to parse {}: {e}", path.display())))
}

fn generate_names(names_dir: &Path, count: usize, rng: &mut SplitMix64) -> Result<usize> {
    let guaranteed = [
        "lode_needle_exact.rs",
        "quarterly_report_2026.pdf",
        "café_résumé.md",
        "仕様書.txt",
    ];

    let mut created = 0usize;
    let mut current_shard = usize::MAX;
    let mut shard_dir = PathBuf::new();

    let ensure_shard = |idx: usize, cur: &mut usize, dir: &mut PathBuf| -> Result<()> {
        let shard = idx / SHARD_SIZE;
        if shard != *cur {
            *cur = shard;
            *dir = names_dir.join(format!("d{shard:03}"));
            fs::create_dir_all(&*dir)?;
        }
        Ok(())
    };

    for &needle_name in &guaranteed {
        if created >= count {
            break;
        }
        ensure_shard(created, &mut current_shard, &mut shard_dir)?;
        File::create(shard_dir.join(needle_name))?;
        created += 1;
    }

    while created < count {
        ensure_shard(created, &mut current_shard, &mut shard_dir)?;
        let w1 = FILLER_WORDS[rng.next_usize(FILLER_WORDS.len())];
        let w2 = FILLER_WORDS[rng.next_usize(FILLER_WORDS.len())];
        let ext = NAME_EXTS[rng.next_usize(NAME_EXTS.len())];
        let prefix = if created.is_multiple_of(64) {
            match (created / 64) % 3 {
                0 => "résumé_",
                1 => "naïve_",
                _ => "資料_",
            }
        } else {
            ""
        };
        let filename = format!("{prefix}{w1}_{w2}_{created:07}.{ext}");
        File::create(shard_dir.join(filename))?;
        created += 1;
    }

    Ok(created)
}

struct ContentWriter<'a> {
    content_dir: &'a Path,
    file_count: usize,
    total_bytes: u64,
    current_shard: usize,
    shard_dir: PathBuf,
}

impl<'a> ContentWriter<'a> {
    fn new(content_dir: &'a Path) -> Self {
        Self {
            content_dir,
            file_count: 0,
            total_bytes: 0,
            current_shard: usize::MAX,
            shard_dir: PathBuf::new(),
        }
    }

    fn write_entry(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        let shard = self.file_count / SHARD_SIZE;
        if shard != self.current_shard {
            self.current_shard = shard;
            self.shard_dir = self.content_dir.join(format!("c{shard:03}"));
            fs::create_dir_all(&self.shard_dir)?;
        }
        let path = self.shard_dir.join(name);
        let mut f = BufWriter::new(File::create(path)?);
        f.write_all(bytes)?;
        f.flush()?;
        self.file_count += 1;
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }
}

fn generate_content(
    content_dir: &Path,
    target_bytes: u64,
    rng: &mut SplitMix64,
) -> Result<(usize, u64)> {
    let mut writer = ContentWriter::new(content_dir);

    // Guaranteed plain-text / source needles
    writer.write_entry(
        "needle_rare.rs",
        b"// synthetic rust source\npub fn rare_lookup() -> &'static str {\n    \"lode_rare_needle_42\"\n}\n",
    )?;
    writer.write_entry(
        "needle_and.md",
        b"# Quarterly Projection\nCombined metrics for quarterly_alpha and quarterly_beta forecasts.\n",
    )?;
    writer.write_entry(
        "needle_alpha_only.txt",
        b"First segment mentions quarterly_alpha without the paired term.\n",
    )?;
    writer.write_entry(
        "needle_beta_only.txt",
        b"Second segment mentions quarterly_beta without the paired term.\n",
    )?;
    writer.write_entry(
        "needle_or_left.ts",
        b"export const LEFT_TOKEN = \"lode_or_left\";\n",
    )?;
    writer.write_entry("needle_or_right.py", b"RIGHT_TOKEN = \"lode_or_right\"\n")?;
    writer.write_entry(
        "needle_regex.rs",
        b"pub fn lode_regex_proc_1234() -> usize {\n    1234\n}\n",
    )?;

    // Binary noise file containing NUL bytes
    let mut bin_noise = Vec::with_capacity(4096);
    bin_noise.extend_from_slice(&[0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE, 0x00]);
    while bin_noise.len() < 4096 {
        bin_noise.extend_from_slice(&rng.next_u64().to_le_bytes());
    }
    writer.write_entry("binary_noise.bin", &bin_noise)?;

    // Corrupt PDF noise file
    writer.write_entry(
        "corrupt_noise.pdf",
        b"%PDF-1.4\n%%corrupt truncated stream\x00\xff\xfe\n",
    )?;

    // Valid structured documents (PDF, DOCX, XLSX, PPTX)
    let pdf_bytes = build_minimal_pdf("Annual report containing lode_pdf_needle_77 on page one.");
    writer.write_entry("needle_doc.pdf", &pdf_bytes)?;

    let docx_bytes =
        build_minimal_docx("Document paragraph containing lode_docx_needle_88 for search.")?;
    writer.write_entry("needle_doc.docx", &docx_bytes)?;

    let xlsx_bytes = build_minimal_xlsx("lode_xlsx_needle_99")?;
    writer.write_entry("needle_doc.xlsx", &xlsx_bytes)?;

    let pptx_bytes =
        build_minimal_pptx("Slide headline with lode_pptx_needle_55 for presentation.")?;
    writer.write_entry("needle_doc.pptx", &pptx_bytes)?;

    // Deterministic filler text files up to target_bytes
    let file_target_bytes: usize = if target_bytes <= 16 * 1024 * 1024 {
        16 * 1024
    } else {
        256 * 1024
    };

    let mut filler_buf = String::with_capacity(file_target_bytes + 256);
    let mut filler_idx = 0usize;
    while writer.total_bytes < target_bytes {
        let ext = CONTENT_TEXT_EXTS[filler_idx % CONTENT_TEXT_EXTS.len()];
        let remaining =
            usize::try_from(target_bytes - writer.total_bytes).unwrap_or(file_target_bytes);
        let desired = remaining.min(file_target_bytes).max(128);
        fill_text_buffer(&mut filler_buf, ext, filler_idx, desired, rng);
        let name = format!("gen_{filler_idx:06}.{ext}");
        writer.write_entry(&name, filler_buf.as_bytes())?;
        filler_idx += 1;
    }

    Ok((writer.file_count, writer.total_bytes))
}

fn fill_text_buffer(
    buf: &mut String,
    ext: &str,
    file_idx: usize,
    desired_bytes: usize,
    rng: &mut SplitMix64,
) {
    use std::fmt::Write as _;

    buf.clear();
    let mut line_no = 0usize;
    while buf.len() < desired_bytes {
        let w1 = FILLER_WORDS[rng.next_usize(FILLER_WORDS.len())];
        let w2 = FILLER_WORDS[rng.next_usize(FILLER_WORDS.len())];
        let w3 = FILLER_WORDS[rng.next_usize(FILLER_WORDS.len())];
        let num = rng.next_u64() % 100_000;
        match ext {
            "rs" => {
                let _ = writeln!(
                    buf,
                    "pub fn synth_{w1}_{w2}_{file_idx}_{line_no}() -> u64 {{ {num} }} // {w3}"
                );
            }
            "ts" => {
                let _ = writeln!(
                    buf,
                    "export const {w1}_{w2}_{line_no}: number = {num}; // {w3}"
                );
            }
            "py" => {
                let _ = writeln!(
                    buf,
                    "def synth_{w1}_{line_no}() -> int:\n    return {num}  # {w2} {w3}"
                );
            }
            "csv" => {
                let _ = writeln!(buf, "{file_idx},{line_no},{w1},{w2},{w3},{num}");
            }
            "log" => {
                let _ = writeln!(
                    buf,
                    "2026-01-15T12:{:02}:{:02}Z INFO worker={file_idx} event={w1}_{w2} val={num} tag={w3}",
                    line_no % 60,
                    (line_no * 7) % 60
                );
            }
            _ => {
                let _ = writeln!(
                    buf,
                    "- Section {line_no}: {w1} {w2} {w3} reference value {num}."
                );
            }
        }
        line_no += 1;
    }
}

fn escape_pdf_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '(' | ')' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn build_minimal_pdf(text: &str) -> Vec<u8> {
    let stream = format!(
        "BT /F1 12 Tf 72 720 Td ({}) Tj ET",
        escape_pdf_literal(text)
    );
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");

    let mut offsets = [0usize; 6];

    offsets[1] = out.len();
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    offsets[2] = out.len();
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

    offsets[3] = out.len();
    out.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );

    offsets[4] = out.len();
    out.extend_from_slice(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    );

    offsets[5] = out.len();
    let obj5_header = format!("5 0 obj\n<< /Length {} >>\nstream\n", stream.len());
    out.extend_from_slice(obj5_header.as_bytes());
    out.extend_from_slice(stream.as_bytes());
    out.extend_from_slice(b"\nendstream\nendobj\n");

    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for &off in &offsets[1..] {
        let entry = format!("{off:010} 00000 n \n");
        out.extend_from_slice(entry.as_bytes());
    }
    let trailer = format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n");
    out.extend_from_slice(trailer.as_bytes());
    out
}

fn build_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::default());
        for (name, data) in entries {
            writer
                .start_file(*name, opts)
                .map_err(|e| LodeError::Other(format!("zip start_file failed: {e}")))?;
            writer.write_all(data)?;
        }
        writer
            .finish()
            .map_err(|e| LodeError::Other(format!("zip finish failed: {e}")))?;
    }
    Ok(buf)
}

fn build_minimal_docx(text: &str) -> Result<Vec<u8>> {
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>{text}</w:t></w:r></w:p>
  </w:body>
</w:document>"#
    );
    build_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#,
        ),
        ("word/document.xml", doc_xml.as_bytes()),
    ])
}

fn build_minimal_xlsx(cell_text: &str) -> Result<Vec<u8>> {
    let sheet_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>{cell_text}</t></is></c></row>
  </sheetData>
</worksheet>"#
    );
    build_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
        ),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ])
}

fn build_minimal_pptx(slide_text: &str) -> Result<Vec<u8>> {
    let slide_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
       xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp>
        <p:txBody>
          <a:p><a:r><a:t>{slide_text}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#
    );
    build_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#,
        ),
        (
            "ppt/presentation.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#,
        ),
        ("ppt/slides/slide1.xml", slide_xml.as_bytes()),
    ])
}

struct HashEntry {
    rel_unix: String,
    is_content: bool,
    size: u64,
    abs_path: PathBuf,
}

fn collect_hash_entries(
    root: &Path,
    sub: &str,
    is_content: bool,
    out: &mut Vec<HashEntry>,
) -> Result<()> {
    let base = root.join(sub);
    if !base.exists() {
        return Ok(());
    }
    let mut stack = vec![base];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| LodeError::Other(format!("strip_prefix failed: {e}")))?;
                let rel_unix = rel.to_string_lossy().replace('\\', "/");
                out.push(HashEntry {
                    rel_unix,
                    is_content,
                    size: meta.len(),
                    abs_path: path,
                });
            }
        }
    }
    Ok(())
}

fn compute_corpus_hash(out_dir: &Path) -> Result<String> {
    let mut entries = Vec::new();
    collect_hash_entries(out_dir, "names", false, &mut entries)?;
    collect_hash_entries(out_dir, "content", true, &mut entries)?;
    entries.sort_by(|a, b| a.rel_unix.cmp(&b.rel_unix));

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; HASH_PREFIX_BYTES];

    for entry in entries {
        hasher.update(entry.rel_unix.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&entry.size.to_le_bytes());
        if entry.is_content {
            let mut f = File::open(&entry.abs_path)?;
            let mut filled = 0usize;
            while filled < buf.len() {
                match f.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            hasher.update(&(filled as u64).to_le_bytes());
            hasher.update(&buf[..filled]);
        }
    }

    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_corpus_is_deterministic_with_same_seed() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let spec = CorpusSpec::default();

        let m1 = generate_corpus(dir1.path(), &spec).unwrap();
        let m2 = generate_corpus(dir2.path(), &spec).unwrap();

        assert_eq!(m1.preset, "smoke");
        assert_eq!(m1.names_files, 1_000);
        assert!(m1.content_bytes >= 4 * 1024 * 1024);
        assert_eq!(m1.corpus_hash, m2.corpus_hash);
        assert_eq!(m1, m2);

        let loaded = load_corpus_manifest(dir1.path()).unwrap();
        assert_eq!(loaded, m1);
    }

    #[test]
    fn different_seed_changes_corpus_hash() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let spec1 = CorpusSpec {
            names_count_override: Some(25),
            content_mib_override: Some(1),
            ..CorpusSpec::default()
        };
        let spec2 = CorpusSpec {
            seed: DEFAULT_SEED + 1,
            ..spec1.clone()
        };

        let m1 = generate_corpus(dir1.path(), &spec1).unwrap();
        let m2 = generate_corpus(dir2.path(), &spec2).unwrap();
        assert_ne!(m1.corpus_hash, m2.corpus_hash);
    }
}
