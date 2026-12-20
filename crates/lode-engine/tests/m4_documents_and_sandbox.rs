use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use lode_core::{MatchLocation, ParserLimits, SkipReason};
use lode_engine::{Engine, EngineConfig, SearchOptions};
use lode_extractors::{
    DocumentExtractor, DocxExtractor, PdfExtractor, PptxExtractor, XlsxExtractor,
};
use lode_ipc::{ParseRequest, ParseResponse, read_frame};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lode-extractors")
        .join("tests")
        .join("fixtures")
        .join("docs")
}

fn worker_binary_path() -> PathBuf {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            let target_root = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("..")
                        .join("..")
                        .join("target")
                });
            let profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            #[cfg(windows)]
            let name = "lode-parser-worker.exe";
            #[cfg(not(windows))]
            let name = "lode-parser-worker";
            let bin = target_root.join(profile).join(name);
            if !bin.is_file() {
                let mut cmd = Command::new(env!("CARGO"));
                cmd.args(["build", "-p", "lode-parser-worker"]);
                if !cfg!(debug_assertions) {
                    cmd.arg("--release");
                }
                let status = cmd
                    .status()
                    .expect("failed to invoke cargo build -p lode-parser-worker");
                assert!(status.success(), "cargo build -p lode-parser-worker failed");
            }
            assert!(bin.is_file(), "missing worker binary at {}", bin.display());
            bin
        })
        .clone()
}

fn copy_all_doc_fixtures(dst: &Path) {
    let src = fixtures_dir();
    for name in [
        "sample.pdf",
        "empty_scanned.pdf",
        "encrypted.pdf",
        "corrupt.pdf",
        "sample.docx",
        "sample.xlsx",
        "sample.pptx",
        "zip_bomb.docx",
        "corrupt.docx",
        "encrypted_office.docx",
    ] {
        std::fs::copy(src.join(name), dst.join(name))
            .unwrap_or_else(|e| panic!("failed to copy {name}: {e}"));
    }
    std::fs::write(dst.join("legacy.doc"), b"\xD0\xCF\x11\xE0legacy binary").unwrap();
}

#[test]
fn real_worker_indexes_documents_persists_cache_and_records_skip_reasons() {
    let tmp = tempfile::tempdir().unwrap();
    let corpus = tmp.path().join("corpus");
    let index_dir = tmp.path().join("index");
    std::fs::create_dir_all(&corpus).unwrap();
    copy_all_doc_fixtures(&corpus);

    let worker = worker_binary_path();
    let mut engine = Engine::open_or_create(EngineConfig {
        index_dir: Some(index_dir.clone()),
        ..EngineConfig::default()
    })
    .unwrap()
    .with_worker_binary(worker);

    let summary = engine.index_folder(&corpus).unwrap();
    assert_eq!(summary.files_indexed_content, 4, "expected 4 valid docs");

    let status = engine.status(true);
    let skipped = status.skipped.expect("skipped ledger");
    let reason_for = |file: &str| {
        skipped
            .iter()
            .find(|s| s.path.file_name().and_then(|n| n.to_str()) == Some(file))
            .map(|s| s.reason)
    };
    assert_eq!(
        reason_for("empty_scanned.pdf"),
        Some(SkipReason::NoExtractableText)
    );
    assert_eq!(reason_for("encrypted.pdf"), Some(SkipReason::Encrypted));
    assert_eq!(
        reason_for("encrypted_office.docx"),
        Some(SkipReason::Encrypted)
    );
    assert_eq!(reason_for("corrupt.pdf"), Some(SkipReason::Corrupt));
    assert_eq!(reason_for("corrupt.docx"), Some(SkipReason::Corrupt));
    assert_eq!(reason_for("zip_bomb.docx"), Some(SkipReason::TooLarge));
    assert_eq!(
        reason_for("legacy.doc"),
        Some(SkipReason::UnsupportedFormat)
    );

    engine.save().unwrap();
    drop(engine);
    let cache_path = index_dir.join("content").join("cache_0.lz4");
    assert!(
        cache_path.is_file(),
        "expected persisted content/cache_0.lz4"
    );

    // Remove the source files and reopen WITHOUT a worker binary to prove
    // searches serve exact structured locations directly from cache.lz4.
    std::fs::remove_dir_all(&corpus).unwrap();
    let reopened = Engine::open_or_create(EngineConfig {
        index_dir: Some(index_dir.clone()),
        ..EngineConfig::default()
    })
    .unwrap();

    let pdf_resp = reopened
        .search("BetaReceipt", SearchOptions::default())
        .unwrap();
    assert_eq!(pdf_resp.content_hits.len(), 1);
    assert_eq!(
        pdf_resp.content_hits[0].matches[0].location,
        MatchLocation::PdfPage { page: 2 }
    );

    let docx_resp = reopened
        .search("\"Quarterly budget\"", SearchOptions::default())
        .unwrap();
    assert_eq!(docx_resp.content_hits.len(), 1);
    assert_eq!(
        docx_resp.content_hits[0].matches[0].location,
        MatchLocation::Paragraph { index: 1 }
    );

    let xlsx_resp = reopened
        .search("Hosting", SearchOptions::default())
        .unwrap();
    assert_eq!(xlsx_resp.content_hits.len(), 1);
    assert_eq!(
        xlsx_resp.content_hits[0].matches[0].location,
        MatchLocation::XlsxCell {
            sheet: "Expenses".into(),
            cell: "A2".into(),
        }
    );

    let pptx_resp = reopened
        .search("\"Slide Ten Conclusion\"", SearchOptions::default())
        .unwrap();
    assert_eq!(pptx_resp.content_hits.len(), 1);
    assert_eq!(
        pptx_resp.content_hits[0].matches[0].location,
        MatchLocation::PptxSlide { slide: 10 }
    );

    drop(reopened);
    Engine::purge_index_dir(&index_dir).unwrap();
    assert!(
        !cache_path.exists(),
        "purge must delete content/cache_0.lz4"
    );
}

#[cfg(unix)]
fn write_fake_worker(dir: &Path, name: &str, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn subprocess_sandbox_enforces_timeout_and_crash_isolation() {
    use std::time::{Duration, Instant};

    use lode_core::ParserSandbox;
    use lode_engine::SubprocessParserSandbox;

    let tmp = tempfile::tempdir().unwrap();

    let slow_worker = write_fake_worker(tmp.path(), "slow-worker", "#!/bin/sh\nexec sleep 5\n");
    let sandbox = SubprocessParserSandbox::new(slow_worker);
    let limits = ParserLimits {
        timeout_ms: 150,
        ..ParserLimits::default()
    };
    let start = Instant::now();
    let res = sandbox.extract("pdf", b"%PDF-1.4", &limits);
    assert_eq!(res, Err(SkipReason::ParserTimeout));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "timeout took too long: {:?}",
        start.elapsed()
    );

    let crash_worker = write_fake_worker(tmp.path(), "crash-worker", "#!/bin/sh\nexit 139\n");
    let crash_sandbox = SubprocessParserSandbox::new(crash_worker);
    assert_eq!(
        crash_sandbox.extract("pdf", b"%PDF-1.4", &ParserLimits::default()),
        Err(SkipReason::ParserCrash)
    );
    // Repeated call also fails cleanly instead of poisoning mutex/state.
    assert_eq!(
        crash_sandbox.extract("docx", b"PK\x03\x04", &ParserLimits::default()),
        Err(SkipReason::ParserCrash)
    );
}

#[test]
fn fuzz_smoke_m4_extractors_and_ipc_never_panic() {
    let limits = ParserLimits {
        max_input_bytes: 256 * 1024,
        max_decompressed_entry_bytes: 256 * 1024,
        max_decompressed_total_bytes: 512 * 1024,
        ..ParserLimits::default()
    };
    let pdf = PdfExtractor;
    let docx = DocxExtractor;
    let xlsx = XlsxExtractor;
    let pptx = PptxExtractor;

    let mut state: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u8 = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as u8
    };

    let prefixes: [&[u8]; 5] = [
        b"",
        b"%PDF-1.7\n",
        b"PK\x03\x04",
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        b"LDIP\x01\x00\x01\x00",
    ];
    for i in 0..200 {
        let prefix = prefixes[i % prefixes.len()];
        let extra_len = (i * 17) % 128;
        let mut buf = Vec::with_capacity(prefix.len() + extra_len);
        buf.extend_from_slice(prefix);
        for _ in 0..extra_len {
            buf.push(next_u8());
        }
        let mut cursor = std::io::Cursor::new(&buf);
        let _ = read_frame(&mut cursor, 1024);
        let _ = ParseRequest::decode(&buf);
        let _ = ParseResponse::decode(&buf);
        let _ = pdf.extract(&buf, &limits);
        let _ = docx.extract(&buf, &limits);
        let _ = xlsx.extract(&buf, &limits);
        let _ = pptx.extract(&buf, &limits);
    }
}
