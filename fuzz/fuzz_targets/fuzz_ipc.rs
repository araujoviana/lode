#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use lode_ipc::ntfs::{NtfsRequest, NtfsResponse};
use lode_ipc::{ParseRequest, ParseResponse, read_frame};

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = read_frame(&mut cursor, 1024 * 1024);
    let _ = ParseRequest::decode(data);
    let _ = ParseResponse::decode(data);
    let _ = NtfsRequest::decode(data);
    let _ = NtfsResponse::decode(data);
});
