//! Wire protocol between the Windows-side `lode-engine` WSL bridge and the
//! native Linux `lode-wsl-helper` running inside opted-in WSL2 distros.

use lode_core::{LodeError, Result};
use serde::{Deserialize, Serialize};

use crate::{
    MAX_EXT_BYTES, MAX_FRAME_BYTES, PROTOCOL_VERSION, read_slice, read_u16_le, read_u32_le,
};

pub const MSG_WSL_HELLO: u16 = 20;
pub const MSG_WSL_AUTH_RESULT: u16 = 21;
pub const MSG_WSL_HELPER_MSG: u16 = 22;
pub const MSG_WSL_BRIDGE_CMD: u16 = 23;
pub const MSG_WSL_RAW_DOC: u16 = 24;

pub const MAX_WSL_HANDSHAKE_BYTES: usize = 4 * 1024;
pub const MAX_WSL_CONTROL_BYTES: usize = 64 * 1024;
pub const MAX_WSL_BATCH_RECORDS: usize = 4_096;
pub const MAX_WSL_BATCH_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_WSL_RAW_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_WSL_DISTRO_NAME_BYTES: usize = 128;
pub const MAX_WSL_PATH_BYTES: usize = 4_096;
pub const WSL_TOKEN_MIN_LEN: usize = 32;
pub const WSL_TOKEN_MAX_LEN: usize = 128;

/// Constant-time byte-slice comparison to avoid leaking auth token prefixes via timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u64;
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= u64::from(ab ^ bb);
    }
    diff == 0
}

/// Validates a WSL distro name: non-empty, <= 128 bytes, ASCII `[A-Za-z0-9._-]`,
/// rejecting `.`, `..`, and any path separators.
pub fn validate_distro_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_WSL_DISTRO_NAME_BYTES {
        return Err(LodeError::Other(format!(
            "invalid WSL distro name length {} (expected 1..={MAX_WSL_DISTRO_NAME_BYTES})",
            name.len()
        )));
    }
    if name == "." || name == ".." {
        return Err(LodeError::Other(format!(
            "invalid WSL distro name '{name}'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(LodeError::Other(format!(
            "invalid characters in WSL distro name '{name}'"
        )));
    }
    Ok(())
}

/// Validates a Linux absolute path sent over the WSL IPC channel.
pub fn validate_linux_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > MAX_WSL_PATH_BYTES {
        return Err(LodeError::Other(format!(
            "invalid Linux path length {} (expected 1..={MAX_WSL_PATH_BYTES})",
            path.len()
        )));
    }
    if !path.starts_with('/') {
        return Err(LodeError::Other(format!(
            "Linux path must be absolute: '{path}'"
        )));
    }
    if path.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(LodeError::Other(
            "Linux path contains forbidden control character".into(),
        ));
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(LodeError::Other(format!(
            "Linux path contains traversal segment: '{path}'"
        )));
    }
    Ok(())
}

/// Validates a shared authentication token length and rejects ASCII control chars.
pub fn validate_token(token: &str) -> Result<()> {
    if token.len() < WSL_TOKEN_MIN_LEN || token.len() > WSL_TOKEN_MAX_LEN {
        return Err(LodeError::Other(format!(
            "WSL token length {} outside {WSL_TOKEN_MIN_LEN}..={WSL_TOKEN_MAX_LEN}",
            token.len()
        )));
    }
    if token.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(LodeError::Other(
            "WSL token contains whitespace or control characters".into(),
        ));
    }
    Ok(())
}

/// Watch backend active inside `lode-wsl-helper`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WslWatchMode {
    Fanotify,
    Inotify,
    WalkOnly,
}

/// Initial handshake sent by `lode-wsl-helper` to the Windows bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslHello {
    pub distro: String,
    pub token: String,
    pub helper_version: String,
    pub protocol_version: u16,
    pub cursor_seq: u64,
    pub watch_mode: WslWatchMode,
}

impl WslHello {
    pub fn validate(&self) -> Result<()> {
        validate_distro_name(&self.distro)?;
        validate_token(&self.token)?;
        if self.helper_version.is_empty() || self.helper_version.len() > 64 {
            return Err(LodeError::Other(
                "invalid helper_version length in WslHello".into(),
            ));
        }
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(LodeError::Other(format!(
                "unsupported WSL protocol version {} (expected {PROTOCOL_VERSION})",
                self.protocol_version
            )));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize WslHello: {e}")))?;
        if out.len() > MAX_WSL_HANDSHAKE_BYTES {
            return Err(LodeError::Other(format!(
                "WslHello payload {} bytes exceeds {MAX_WSL_HANDSHAKE_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_WSL_HANDSHAKE_BYTES {
            return Err(LodeError::Other(format!(
                "WslHello payload {} bytes exceeds {MAX_WSL_HANDSHAKE_BYTES}",
                payload.len()
            )));
        }
        let hello: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid WslHello JSON: {e}")))?;
        hello.validate()?;
        Ok(hello)
    }
}

/// Bridge authentication reply to [`WslHello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslAuthResult {
    pub accepted: bool,
    pub reason: Option<String>,
    pub expected_cursor_seq: u64,
    pub require_full_rescan: bool,
}

impl WslAuthResult {
    pub fn validate(&self) -> Result<()> {
        if let Some(reason) = &self.reason
            && reason.len() > 512
        {
            return Err(LodeError::Other(
                "WslAuthResult reason exceeds 512 bytes".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize WslAuthResult: {e}")))?;
        if out.len() > MAX_WSL_HANDSHAKE_BYTES {
            return Err(LodeError::Other(format!(
                "WslAuthResult payload {} bytes exceeds {MAX_WSL_HANDSHAKE_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_WSL_HANDSHAKE_BYTES {
            return Err(LodeError::Other(format!(
                "WslAuthResult payload {} bytes exceeds {MAX_WSL_HANDSHAKE_BYTES}",
                payload.len()
            )));
        }
        let res: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid WslAuthResult JSON: {e}")))?;
        res.validate()?;
        Ok(res)
    }
}

/// Metadata record emitted by `lode-wsl-helper` from a native Linux filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslWireRecord {
    pub linux_path: String,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub inode: u64,
    pub dev: u64,
}

impl WslWireRecord {
    pub fn validate(&self) -> Result<()> {
        validate_linux_path(&self.linux_path)?;
        if self.name.len() > 1024 || self.name.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
            return Err(LodeError::Other(
                "invalid file name in WslWireRecord".into(),
            ));
        }
        Ok(())
    }
}

/// Incremental filesystem change event emitted by `lode-wsl-helper`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WslWireChange {
    Upsert(WslWireRecord),
    Rename {
        old_linux_path: String,
        new_record: WslWireRecord,
    },
    Delete {
        linux_path: String,
    },
}

impl WslWireChange {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Upsert(rec) => rec.validate(),
            Self::Rename {
                old_linux_path,
                new_record,
            } => {
                validate_linux_path(old_linux_path)?;
                new_record.validate()
            }
            Self::Delete { linux_path } => validate_linux_path(linux_path),
        }
    }
}

/// Messages streamed from `lode-wsl-helper` to the Windows bridge (`MSG_WSL_HELPER_MSG`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WslHelperMessage {
    SnapshotBatch {
        records: Vec<WslWireRecord>,
    },
    SnapshotComplete {
        cursor_seq: u64,
    },
    ChangeBatch {
        cursor_seq: u64,
        events: Vec<WslWireChange>,
    },
    TextContent {
        linux_path: String,
        mtime_ms: i64,
        size: u64,
        text: String,
    },
    Heartbeat {
        cursor_seq: u64,
    },
    RescanRequired {
        reason: String,
    },
}

impl WslHelperMessage {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::SnapshotBatch { records } => {
                if records.len() > MAX_WSL_BATCH_RECORDS {
                    return Err(LodeError::Other(format!(
                        "WslHelperMessage SnapshotBatch count {} exceeds {MAX_WSL_BATCH_RECORDS}",
                        records.len()
                    )));
                }
                for rec in records {
                    rec.validate()?;
                }
                Ok(())
            }
            Self::SnapshotComplete { .. } | Self::Heartbeat { .. } => Ok(()),
            Self::ChangeBatch { events, .. } => {
                if events.len() > MAX_WSL_BATCH_RECORDS {
                    return Err(LodeError::Other(format!(
                        "WslHelperMessage ChangeBatch count {} exceeds {MAX_WSL_BATCH_RECORDS}",
                        events.len()
                    )));
                }
                for ev in events {
                    ev.validate()?;
                }
                Ok(())
            }
            Self::TextContent {
                linux_path, text, ..
            } => {
                validate_linux_path(linux_path)?;
                if text.len() > MAX_WSL_BATCH_BYTES {
                    return Err(LodeError::Other(format!(
                        "WslHelperMessage TextContent {} bytes exceeds {MAX_WSL_BATCH_BYTES}",
                        text.len()
                    )));
                }
                Ok(())
            }
            Self::RescanRequired { reason } => {
                if reason.len() > 1024 {
                    return Err(LodeError::Other(
                        "WslHelperMessage RescanRequired reason exceeds 1024 bytes".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize WslHelperMessage: {e}")))?;
        if out.len() > MAX_WSL_BATCH_BYTES {
            return Err(LodeError::Other(format!(
                "WslHelperMessage payload {} bytes exceeds {MAX_WSL_BATCH_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_WSL_BATCH_BYTES {
            return Err(LodeError::Other(format!(
                "WslHelperMessage payload {} bytes exceeds {MAX_WSL_BATCH_BYTES}",
                payload.len()
            )));
        }
        let msg: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid WslHelperMessage JSON: {e}")))?;
        msg.validate()?;
        Ok(msg)
    }
}

/// Binary-framed raw document payload (zero base64 overhead) sent as `MSG_WSL_RAW_DOC`
/// so untrusted PDF/Office files inside WSL are parsed inside Windows's sandbox.
///
/// Layout:
/// `[path_len: u16 LE][path UTF-8][ext_len: u16 LE][ext UTF-8][mtime_ms: i64 LE][size: u64 LE][bytes_len: u32 LE][raw bytes]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslRawDocument {
    pub linux_path: String,
    pub ext: String,
    pub mtime_ms: i64,
    pub size: u64,
    pub bytes: Vec<u8>,
}

impl WslRawDocument {
    pub fn validate(&self) -> Result<()> {
        validate_linux_path(&self.linux_path)?;
        if self.ext.len() > MAX_EXT_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument extension length {} exceeds {MAX_EXT_BYTES}",
                self.ext.len()
            )));
        }
        if self.bytes.len() > MAX_WSL_RAW_FILE_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument size {} bytes exceeds {MAX_WSL_RAW_FILE_BYTES}",
                self.bytes.len()
            )));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let path_bytes = self.linux_path.as_bytes();
        let ext_bytes = self.ext.as_bytes();
        let total = 2usize
            .checked_add(path_bytes.len())
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(ext_bytes.len()))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(self.bytes.len()))
            .ok_or_else(|| LodeError::Other("WslRawDocument size overflow".into()))?;
        if total > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument encoded size {total} exceeds {MAX_FRAME_BYTES}"
            )));
        }
        let path_len = u16::try_from(path_bytes.len())
            .map_err(|_| LodeError::Other("WslRawDocument path length exceeds u16::MAX".into()))?;
        let ext_len = u16::try_from(ext_bytes.len())
            .map_err(|_| LodeError::Other("WslRawDocument ext length exceeds u16::MAX".into()))?;
        let bytes_len = u32::try_from(self.bytes.len())
            .map_err(|_| LodeError::Other("WslRawDocument bytes length exceeds u32::MAX".into()))?;

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(&ext_len.to_le_bytes());
        out.extend_from_slice(ext_bytes);
        out.extend_from_slice(&self.mtime_ms.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&bytes_len.to_le_bytes());
        out.extend_from_slice(&self.bytes);
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let path_len = read_u16_le(payload, &mut pos, "linux_path_len")? as usize;
        if path_len == 0 || path_len > MAX_WSL_PATH_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument path length {path_len} outside 1..={MAX_WSL_PATH_BYTES}"
            )));
        }
        let path_slice = read_slice(payload, &mut pos, path_len, "linux_path")?;
        let linux_path = std::str::from_utf8(path_slice)
            .map_err(|e| LodeError::Other(format!("invalid UTF-8 linux_path: {e}")))?
            .to_string();
        validate_linux_path(&linux_path)?;

        let ext_len = read_u16_le(payload, &mut pos, "ext_len")? as usize;
        if ext_len > MAX_EXT_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument ext length {ext_len} exceeds {MAX_EXT_BYTES}"
            )));
        }
        let ext_slice = read_slice(payload, &mut pos, ext_len, "ext")?;
        let ext = std::str::from_utf8(ext_slice)
            .map_err(|e| LodeError::Other(format!("invalid UTF-8 ext: {e}")))?
            .to_string();

        let mtime_slice = read_slice(payload, &mut pos, 8, "mtime_ms")?;
        let mtime_ms = i64::from_le_bytes(
            mtime_slice
                .try_into()
                .map_err(|_| LodeError::Other("mtime_ms slice mismatch".into()))?,
        );

        let size_slice = read_slice(payload, &mut pos, 8, "size")?;
        let size = u64::from_le_bytes(
            size_slice
                .try_into()
                .map_err(|_| LodeError::Other("size slice mismatch".into()))?,
        );

        let bytes_len = read_u32_le(payload, &mut pos, "bytes_len")? as usize;
        if bytes_len > MAX_WSL_RAW_FILE_BYTES {
            return Err(LodeError::Other(format!(
                "WslRawDocument bytes length {bytes_len} exceeds {MAX_WSL_RAW_FILE_BYTES}"
            )));
        }
        let bytes = read_slice(payload, &mut pos, bytes_len, "bytes")?.to_vec();

        if pos != payload.len() {
            return Err(LodeError::Other(format!(
                "unexpected trailing bytes in WslRawDocument: {}",
                payload.len() - pos
            )));
        }

        Ok(Self {
            linux_path,
            ext,
            mtime_ms,
            size,
            bytes,
        })
    }
}

/// Control commands sent from the Windows bridge to `lode-wsl-helper` (`MSG_WSL_BRIDGE_CMD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WslBridgeCommand {
    Ack { cursor_seq: u64 },
    RequestRescan,
    RequestFileBytes { linux_path: String, max_bytes: u64 },
    Shutdown,
}

impl WslBridgeCommand {
    pub fn validate(&self) -> Result<()> {
        if let Self::RequestFileBytes {
            linux_path,
            max_bytes,
        } = self
        {
            validate_linux_path(linux_path)?;
            if *max_bytes == 0 || *max_bytes > MAX_WSL_RAW_FILE_BYTES as u64 {
                return Err(LodeError::Other(format!(
                    "RequestFileBytes max_bytes {max_bytes} outside 1..={MAX_WSL_RAW_FILE_BYTES}"
                )));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize WslBridgeCommand: {e}")))?;
        if out.len() > MAX_WSL_CONTROL_BYTES {
            return Err(LodeError::Other(format!(
                "WslBridgeCommand payload {} bytes exceeds {MAX_WSL_CONTROL_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_WSL_CONTROL_BYTES {
            return Err(LodeError::Other(format!(
                "WslBridgeCommand payload {} bytes exceeds {MAX_WSL_CONTROL_BYTES}",
                payload.len()
            )));
        }
        let cmd: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid WslBridgeCommand JSON: {e}")))?;
        cmd.validate()?;
        Ok(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_record(path: &str, name: &str) -> WslWireRecord {
        WslWireRecord {
            linux_path: path.into(),
            name: name.into(),
            size: 128,
            mtime_ms: 1_760_000_000_000,
            is_dir: false,
            is_symlink: false,
            inode: 42,
            dev: 2049,
        }
    }

    #[test]
    fn constant_time_eq_behaves_correctly() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token-1234", b"secret-token-1234"));
        assert!(!constant_time_eq(
            b"secret-token-1234",
            b"secret-token-1235"
        ));
        assert!(!constant_time_eq(b"short", b"short-extra"));
        assert!(!constant_time_eq(b"short-extra", b"short"));
    }

    #[test]
    fn distro_and_path_validation() {
        assert!(validate_distro_name("Ubuntu").is_ok());
        assert!(validate_distro_name("Ubuntu-24.04_dev").is_ok());
        assert!(validate_distro_name("").is_err());
        assert!(validate_distro_name(".").is_err());
        assert!(validate_distro_name("..").is_err());
        assert!(validate_distro_name("Ubuntu/evil").is_err());
        assert!(validate_distro_name("Ubuntu\\evil").is_err());
        assert!(validate_distro_name("bad name").is_err());
        assert!(validate_distro_name(&"a".repeat(MAX_WSL_DISTRO_NAME_BYTES + 1)).is_err());

        assert!(validate_linux_path("/").is_ok());
        assert!(validate_linux_path("/home/user/doc.pdf").is_ok());
        assert!(validate_linux_path("").is_err());
        assert!(validate_linux_path("relative/path").is_err());
        assert!(validate_linux_path("/bad\0path").is_err());
        assert!(validate_linux_path("/bad\npath").is_err());
        assert!(validate_linux_path(&format!("/{}", "a".repeat(MAX_WSL_PATH_BYTES))).is_err());
    }

    #[test]
    fn hello_and_auth_result_roundtrip_and_guards() {
        let hello = WslHello {
            distro: "Ubuntu-24.04".into(),
            token: VALID_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            cursor_seq: 7,
            watch_mode: WslWatchMode::Inotify,
        };
        let enc = hello.encode().unwrap();
        assert_eq!(WslHello::decode(&enc).unwrap(), hello);

        let mut bad_token = hello.clone();
        bad_token.token = "too-short".into();
        assert!(bad_token.encode().is_err());

        let mut bad_ver = hello.clone();
        bad_ver.protocol_version = 999;
        assert!(bad_ver.encode().is_err());

        let mut bad_distro = hello;
        bad_distro.distro = "../escape".into();
        assert!(bad_distro.encode().is_err());

        let auth = WslAuthResult {
            accepted: true,
            reason: None,
            expected_cursor_seq: 7,
            require_full_rescan: false,
        };
        assert_eq!(
            WslAuthResult::decode(&auth.encode().unwrap()).unwrap(),
            auth
        );
        assert!(WslAuthResult::decode(&vec![b' '; MAX_WSL_HANDSHAKE_BYTES + 1]).is_err());
    }

    #[test]
    fn helper_message_roundtrip_and_batch_cap() {
        let msgs = vec![
            WslHelperMessage::SnapshotBatch {
                records: vec![sample_record("/home/u/a.txt", "a.txt")],
            },
            WslHelperMessage::SnapshotComplete { cursor_seq: 1 },
            WslHelperMessage::ChangeBatch {
                cursor_seq: 2,
                events: vec![
                    WslWireChange::Upsert(sample_record("/home/u/b.rs", "b.rs")),
                    WslWireChange::Rename {
                        old_linux_path: "/home/u/a.txt".into(),
                        new_record: sample_record("/home/u/a2.txt", "a2.txt"),
                    },
                    WslWireChange::Delete {
                        linux_path: "/home/u/old.txt".into(),
                    },
                ],
            },
            WslHelperMessage::TextContent {
                linux_path: "/home/u/b.rs".into(),
                mtime_ms: 123,
                size: 10,
                text: "fn main() {}".into(),
            },
            WslHelperMessage::Heartbeat { cursor_seq: 2 },
            WslHelperMessage::RescanRequired {
                reason: "overflow".into(),
            },
        ];
        for msg in msgs {
            let enc = msg.encode().unwrap();
            assert_eq!(WslHelperMessage::decode(&enc).unwrap(), msg);
        }

        let too_many = WslHelperMessage::SnapshotBatch {
            records: vec![sample_record("/a", "a"); MAX_WSL_BATCH_RECORDS + 1],
        };
        assert!(too_many.encode().is_err());
    }

    #[test]
    fn raw_document_roundtrip_and_malformed_guards() {
        let doc = WslRawDocument {
            linux_path: "/home/u/spec.pdf".into(),
            ext: "pdf".into(),
            mtime_ms: 1_760_000_000_000,
            size: 6,
            bytes: vec![0x25, 0x50, 0x44, 0x46, 0x00, 0xFF],
        };
        let enc = doc.encode().unwrap();
        assert_eq!(WslRawDocument::decode(&enc).unwrap(), doc);

        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(WslRawDocument::decode(&trailing).is_err());
        assert!(WslRawDocument::decode(&enc[..enc.len() - 1]).is_err());
        assert!(WslRawDocument::decode(&[]).is_err());

        // Relative path in wire payload rejected
        let rel = WslRawDocument {
            linux_path: "relative.pdf".into(),
            ext: "pdf".into(),
            mtime_ms: 0,
            size: 0,
            bytes: Vec::new(),
        };
        assert!(rel.encode().is_err());
    }

    #[test]
    fn bridge_command_roundtrip_and_bounds() {
        let cmds = vec![
            WslBridgeCommand::Ack { cursor_seq: 9 },
            WslBridgeCommand::RequestRescan,
            WslBridgeCommand::RequestFileBytes {
                linux_path: "/home/u/report.docx".into(),
                max_bytes: 1024 * 1024,
            },
            WslBridgeCommand::Shutdown,
        ];
        for cmd in cmds {
            let enc = cmd.encode().unwrap();
            assert_eq!(WslBridgeCommand::decode(&enc).unwrap(), cmd);
        }

        let zero = WslBridgeCommand::RequestFileBytes {
            linux_path: "/a.pdf".into(),
            max_bytes: 0,
        };
        assert!(zero.encode().is_err());

        let huge = WslBridgeCommand::RequestFileBytes {
            linux_path: "/a.pdf".into(),
            max_bytes: MAX_WSL_RAW_FILE_BYTES as u64 + 1,
        };
        assert!(huge.encode().is_err());
    }
}
