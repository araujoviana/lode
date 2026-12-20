#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_content_index::ContentIndex;

fuzz_target!(|data: &[u8]| {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    if std::fs::write(dir.path().join("manifest.json"), data).is_ok() {
        let _ = ContentIndex::open(dir.path());
    }
});
