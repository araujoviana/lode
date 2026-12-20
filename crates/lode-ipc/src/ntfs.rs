//! Wire protocol between `lode-engine` and the minimal privileged `lode-ntfs-svc`
//! Windows service over `\\.\pipe\lode-ntfs-v1`.

use lode_core::{Checkpoint, LodeError, Result};
use serde::{Deserialize, Serialize};

use crate::MAX_FRAME_BYTES;

pub const MSG_NTFS_REQUEST: u16 = 10;
pub const MSG_NTFS_RESPONSE: u16 = 11;
pub const NTFS_PIPE_NAME: &str = r"\\.\pipe\lode-ntfs-v1";
pub const MAX_NTFS_BATCH_RECORDS: usize = 16_384;
pub const MAX_NTFS_REQUEST_BYTES: usize = 16 * 1024;

/// Validates that a volume selector is a single ASCII drive letter (`A`–`Z`/`a`–`z`).
pub fn validate_volume_letter(volume: &str) -> Result<char> {
    let mut chars = volume.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(LodeError::Other(format!(
            "invalid NTFS volume letter '{volume}' (expected single ASCII letter)"
        ))),
    }
}

/// Request sent by the normal-user engine to `lode-ntfs-svc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NtfsRequest {
    Ping,
    ListVolumes,
    Snapshot {
        volume: String,
    },
    ChangesSince {
        volume: String,
        journal_id: u64,
        next_usn: i64,
    },
}

impl NtfsRequest {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Ping | Self::ListVolumes => Ok(()),
            Self::Snapshot { volume } | Self::ChangesSince { volume, .. } => {
                validate_volume_letter(volume)?;
                Ok(())
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize NTFS request: {e}")))?;
        if out.len() > MAX_NTFS_REQUEST_BYTES {
            return Err(LodeError::Other(format!(
                "NTFS request payload {} bytes exceeds maximum {MAX_NTFS_REQUEST_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_NTFS_REQUEST_BYTES {
            return Err(LodeError::Other(format!(
                "NTFS request payload {} bytes exceeds maximum {MAX_NTFS_REQUEST_BYTES}",
                payload.len()
            )));
        }
        let req: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid NTFS request JSON: {e}")))?;
        req.validate()?;
        Ok(req)
    }
}

/// Serde helper encoding `u128` FRNs as decimal strings so `serde_json` can
/// round-trip them inside internally tagged enums (`Content` does not support `u128`).
mod u128_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse::<u128>().map_err(serde::de::Error::custom)
    }
}

/// Metadata record emitted by `lode-ntfs-svc` (never contains file contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsWireRecord {
    #[serde(with = "u128_serde")]
    pub frn: u128,
    #[serde(with = "u128_serde")]
    pub parent_frn: u128,
    pub path: String,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub hardlink_count: u32,
}

/// Incremental USN change event emitted by `lode-ntfs-svc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NtfsWireChange {
    Upsert(NtfsWireRecord),
    Rename {
        old_path: String,
        new_record: NtfsWireRecord,
    },
    Delete {
        path: String,
    },
    SecurityChanged {
        path: String,
    },
}

/// Response streamed by `lode-ntfs-svc` to the normal-user engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NtfsResponse {
    Pong { protocol_version: u16 },
    Volumes { volumes: Vec<String> },
    RecordBatch { records: Vec<NtfsWireRecord> },
    SnapshotDone { checkpoint: Checkpoint },
    ChangeBatch { events: Vec<NtfsWireChange> },
    CatchUpDone { checkpoint: Checkpoint },
    RescanRequired { reason: String },
    Error { code: u32, message: String },
}

impl NtfsResponse {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Volumes { volumes } => {
                for v in volumes {
                    validate_volume_letter(v)?;
                }
                Ok(())
            }
            Self::RecordBatch { records } => {
                if records.len() > MAX_NTFS_BATCH_RECORDS {
                    return Err(LodeError::Other(format!(
                        "NTFS record batch size {} exceeds maximum {MAX_NTFS_BATCH_RECORDS}",
                        records.len()
                    )));
                }
                Ok(())
            }
            Self::ChangeBatch { events } => {
                if events.len() > MAX_NTFS_BATCH_RECORDS {
                    return Err(LodeError::Other(format!(
                        "NTFS change batch size {} exceeds maximum {MAX_NTFS_BATCH_RECORDS}",
                        events.len()
                    )));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize NTFS response: {e}")))?;
        if out.len() > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "NTFS response payload {} bytes exceeds maximum {MAX_FRAME_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "NTFS response payload {} bytes exceeds maximum {MAX_FRAME_BYTES}",
                payload.len()
            )));
        }
        let resp: Self = serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid NTFS response JSON: {e}")))?;
        resp.validate()?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(path: &str, name: &str) -> NtfsWireRecord {
        NtfsWireRecord {
            frn: 42,
            parent_frn: 5,
            path: path.into(),
            name: name.into(),
            size: 1024,
            mtime_ms: 1_760_000_000_000,
            is_dir: false,
            is_reparse: false,
            hardlink_count: 1,
        }
    }

    #[test]
    fn ntfs_request_roundtrip_and_volume_validation() {
        for req in [
            NtfsRequest::Ping,
            NtfsRequest::ListVolumes,
            NtfsRequest::Snapshot { volume: "C".into() },
            NtfsRequest::ChangesSince {
                volume: "d".into(),
                journal_id: 99,
                next_usn: 4096,
            },
        ] {
            let encoded = req.encode().unwrap();
            assert_eq!(NtfsRequest::decode(&encoded).unwrap(), req);
        }

        for bad in ["", "C:", "CC", r"\\.\C:", "1", "../C"] {
            let req = NtfsRequest::Snapshot { volume: bad.into() };
            assert!(req.encode().is_err(), "expected reject for '{bad}'");
            let raw = serde_json::to_vec(&req).unwrap();
            assert!(NtfsRequest::decode(&raw).is_err(), "decode reject '{bad}'");
        }
        assert!(NtfsRequest::decode(b"{not json").is_err());
    }

    #[test]
    fn ntfs_response_roundtrip_and_batch_bounds() {
        let rec = sample_record(r"C:\Work\a.txt", "a.txt");
        let cp = Checkpoint {
            volume_id: "C".into(),
            journal_id: 7,
            cursor: 1234,
        };
        for resp in [
            NtfsResponse::Pong {
                protocol_version: crate::PROTOCOL_VERSION,
            },
            NtfsResponse::Volumes {
                volumes: vec!["C".into(), "D".into()],
            },
            NtfsResponse::RecordBatch {
                records: vec![rec.clone()],
            },
            NtfsResponse::SnapshotDone {
                checkpoint: cp.clone(),
            },
            NtfsResponse::ChangeBatch {
                events: vec![
                    NtfsWireChange::Upsert(rec.clone()),
                    NtfsWireChange::Rename {
                        old_path: r"C:\Work\old.txt".into(),
                        new_record: rec,
                    },
                    NtfsWireChange::Delete {
                        path: r"C:\Work\gone.txt".into(),
                    },
                    NtfsWireChange::SecurityChanged {
                        path: r"C:\Secret".into(),
                    },
                ],
            },
            NtfsResponse::CatchUpDone { checkpoint: cp },
            NtfsResponse::RescanRequired {
                reason: "journal wrapped".into(),
            },
            NtfsResponse::Error {
                code: 5,
                message: "access denied".into(),
            },
        ] {
            let encoded = resp.encode().unwrap();
            assert_eq!(NtfsResponse::decode(&encoded).unwrap(), resp);
        }

        // Oversized record batch rejected cleanly on both encode and decode.
        let too_many_records = NtfsResponse::RecordBatch {
            records: (0..=MAX_NTFS_BATCH_RECORDS)
                .map(|i| sample_record(&format!(r"C:\f{i}"), &format!("f{i}")))
                .collect(),
        };
        assert!(too_many_records.encode().is_err());
        let raw = serde_json::to_vec(&too_many_records).unwrap();
        assert!(NtfsResponse::decode(&raw).is_err());

        // Oversized change batch rejected on decode.
        let too_many_events = NtfsResponse::ChangeBatch {
            events: (0..=MAX_NTFS_BATCH_RECORDS)
                .map(|i| NtfsWireChange::Delete {
                    path: format!(r"C:\f{i}"),
                })
                .collect(),
        };
        let raw = serde_json::to_vec(&too_many_events).unwrap();
        assert!(NtfsResponse::decode(&raw).is_err());
    }
}
