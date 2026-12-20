#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_ntfs_svc::mft::{NtfsBootSector, parse_mft_record, parse_ntfs_image};

fuzz_target!(|data: &[u8]| {
    let _ = NtfsBootSector::parse(data);
    let _ = parse_mft_record(data, 5, 512);
    let _ = parse_ntfs_image(data, 'C');
});
