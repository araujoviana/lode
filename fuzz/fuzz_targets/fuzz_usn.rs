#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_ntfs_svc::usn::{parse_usn_enum_buffer, parse_usn_journal_buffer};

fuzz_target!(|data: &[u8]| {
    let _ = parse_usn_enum_buffer(data);
    let _ = parse_usn_journal_buffer(data);
});
