#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_ipc::wsl::{
    WslAuthResult, WslBridgeCommand, WslHello, WslHelperMessage, WslRawDocument,
    validate_distro_name, validate_linux_path,
};
use lode_wsl_helper::watcher::parse_fanotify_buffer;

fuzz_target!(|data: &[u8]| {
    let _ = WslHello::decode(data);
    let _ = WslAuthResult::decode(data);
    let _ = WslHelperMessage::decode(data);
    let _ = WslRawDocument::decode(data);
    let _ = WslBridgeCommand::decode(data);
    let _ = parse_fanotify_buffer(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_distro_name(s);
        let _ = validate_linux_path(s);
    }
});
