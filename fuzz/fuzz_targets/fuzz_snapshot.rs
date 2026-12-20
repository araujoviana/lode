#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_name_index::NameIndex;

fuzz_target!(|data: &[u8]| {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let path = dir.path().join("name.idx");
    if std::fs::write(&path, data).is_ok() {
        let _ = NameIndex::load_snapshot(&path);
    }
});
