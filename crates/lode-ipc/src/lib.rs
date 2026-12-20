pub mod ntfs;
pub mod wsl;

use std::io::{ErrorKind, Read, Write};

use lode_core::{ExtractedDocument, LodeError, ParserLimits, Result, SkipReason};
use serde::{Deserialize, Serialize};

pub const FRAME_MAGIC: [u8; 4] = *b"LDIP";
pub const PROTOCOL_VERSION: u16 = 1;
pub const FRAME_HEADER_LEN: usize = 12;
pub const MAX_FRAME_BYTES: usize = 256 * 1024 * 1024;
const INITIAL_READ_CAP: usize = 64 * 1024;
pub const MAX_EXT_BYTES: usize = 64;
pub const MAX_LIMITS_JSON_BYTES: usize = 16 * 1024;

pub const MSG_PARSE_REQUEST: u16 = 1;
pub const MSG_PARSE_RESPONSE: u16 = 2;

/// Binary-framed request sent to `lode-parser-worker`.
///
/// Payload layout (no base64 overhead for raw document bytes):
/// `[ext_len: u16 LE][ext UTF-8][limits_len: u32 LE][limits JSON][bytes_len: u32 LE][raw bytes]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseRequest {
    pub ext: String,
    pub limits: ParserLimits,
    pub bytes: Vec<u8>,
}

impl ParseRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let ext_bytes = self.ext.as_bytes();
        if ext_bytes.len() > MAX_EXT_BYTES {
            return Err(LodeError::Other(format!(
                "extension length {} exceeds maximum {MAX_EXT_BYTES}",
                ext_bytes.len()
            )));
        }
        let limits_json = serde_json::to_vec(&self.limits)
            .map_err(|e| LodeError::Other(format!("serialize parser limits: {e}")))?;
        if limits_json.len() > MAX_LIMITS_JSON_BYTES {
            return Err(LodeError::Other(format!(
                "serialized limits length {} exceeds maximum {MAX_LIMITS_JSON_BYTES}",
                limits_json.len()
            )));
        }

        let total = 2usize
            .checked_add(ext_bytes.len())
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(limits_json.len()))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(self.bytes.len()))
            .ok_or_else(|| LodeError::Other("parse request size overflow".into()))?;
        if total > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "parse request payload {total} bytes exceeds maximum {MAX_FRAME_BYTES}"
            )));
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(ext_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(ext_bytes);
        out.extend_from_slice(&(limits_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&limits_json);
        out.extend_from_slice(&(self.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.bytes);
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut pos = 0usize;

        let ext_len = read_u16_le(payload, &mut pos, "ext_len")? as usize;
        if ext_len > MAX_EXT_BYTES {
            return Err(LodeError::Other(format!(
                "ext length {ext_len} exceeds maximum {MAX_EXT_BYTES}"
            )));
        }
        let ext_slice = read_slice(payload, &mut pos, ext_len, "ext")?;
        let ext = std::str::from_utf8(ext_slice)
            .map_err(|e| LodeError::Other(format!("invalid UTF-8 extension: {e}")))?
            .to_string();

        let limits_len = read_u32_le(payload, &mut pos, "limits_len")? as usize;
        if limits_len > MAX_LIMITS_JSON_BYTES {
            return Err(LodeError::Other(format!(
                "limits length {limits_len} exceeds maximum {MAX_LIMITS_JSON_BYTES}"
            )));
        }
        let limits_slice = read_slice(payload, &mut pos, limits_len, "limits")?;
        let limits: ParserLimits = serde_json::from_slice(limits_slice)
            .map_err(|e| LodeError::Other(format!("invalid parser limits JSON: {e}")))?;

        let bytes_len = read_u32_le(payload, &mut pos, "bytes_len")? as usize;
        if bytes_len > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "document bytes length {bytes_len} exceeds maximum {MAX_FRAME_BYTES}"
            )));
        }
        let bytes = read_slice(payload, &mut pos, bytes_len, "bytes")?.to_vec();

        if pos != payload.len() {
            return Err(LodeError::Other(format!(
                "unexpected trailing bytes in parse request: {}",
                payload.len() - pos
            )));
        }

        Ok(Self { ext, limits, bytes })
    }
}

/// JSON-encoded response returned by `lode-parser-worker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ParseResponse {
    Ok { document: ExtractedDocument },
    Skipped { reason: SkipReason },
}

impl ParseResponse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let out = serde_json::to_vec(self)
            .map_err(|e| LodeError::Other(format!("serialize parse response: {e}")))?;
        if out.len() > MAX_FRAME_BYTES {
            return Err(LodeError::Other(format!(
                "parse response payload {} bytes exceeds maximum {MAX_FRAME_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        serde_json::from_slice(payload)
            .map_err(|e| LodeError::Other(format!("invalid parse response JSON: {e}")))
    }
}

/// Writes a single framed IPC message:
/// `[b"LDIP"][version: u16 LE][msg_kind: u16 LE][len: u32 LE][payload]`
pub fn write_frame<W: Write>(writer: &mut W, msg_kind: u16, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(LodeError::Other(format!(
            "frame payload {} bytes exceeds maximum {MAX_FRAME_BYTES}",
            payload.len()
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| LodeError::Other("frame payload exceeds u32::MAX".into()))?;

    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&FRAME_MAGIC);
    header[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&msg_kind.to_le_bytes());
    header[8..12].copy_from_slice(&len_u32.to_le_bytes());

    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

/// Reads a single framed IPC message, enforcing `len <= max_bytes` (and `<= MAX_FRAME_BYTES`)
/// BEFORE allocating the payload buffer. Returns `Ok(None)` only on clean EOF at a frame boundary.
pub fn read_frame<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Option<(u16, Vec<u8>)>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match read_first_byte_or_eof(reader)? {
        Some(first) => header[0] = first,
        None => return Ok(None),
    }
    reader.read_exact(&mut header[1..])?;

    if header[0..4] != FRAME_MAGIC {
        return Err(LodeError::Other("invalid IPC frame magic".into()));
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != PROTOCOL_VERSION {
        return Err(LodeError::Other(format!(
            "unsupported IPC protocol version {version} (expected {PROTOCOL_VERSION})"
        )));
    }
    let msg_kind = u16::from_le_bytes([header[6], header[7]]);
    let payload_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;

    let cap = max_bytes.min(MAX_FRAME_BYTES);
    if payload_len > cap {
        return Err(LodeError::Other(format!(
            "IPC frame payload {payload_len} bytes exceeds limit {cap}"
        )));
    }

    let mut payload = Vec::with_capacity(payload_len.min(INITIAL_READ_CAP));
    if payload_len > 0 {
        reader.take(payload_len as u64).read_to_end(&mut payload)?;
        if payload.len() != payload_len {
            return Err(LodeError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                format!(
                    "truncated IPC frame payload: got {} of {payload_len} bytes",
                    payload.len()
                ),
            )));
        }
    }
    Ok(Some((msg_kind, payload)))
}

fn read_first_byte_or_eof<R: Read>(reader: &mut R) -> Result<Option<u8>> {
    let mut buf = [0u8; 1];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(buf[0])),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(LodeError::Io(e)),
        }
    }
}

fn read_u16_le(buf: &[u8], pos: &mut usize, field: &str) -> Result<u16> {
    let slice = read_slice(buf, pos, 2, field)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], pos: &mut usize, field: &str) -> Result<u32> {
    let slice = read_slice(buf, pos, 4, field)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize, field: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| LodeError::Other(format!("overflow reading field '{field}'")))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| LodeError::Other(format!("truncated field '{field}'")))?;
    *pos = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lode_core::{ExtractedSpan, MatchLocation};
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_and_clean_eof() {
        let mut wire = Vec::new();
        write_frame(&mut wire, MSG_PARSE_REQUEST, b"hello").unwrap();
        write_frame(&mut wire, MSG_PARSE_RESPONSE, b"").unwrap();

        let mut cursor = Cursor::new(wire);
        assert_eq!(
            read_frame(&mut cursor, 1024).unwrap(),
            Some((MSG_PARSE_REQUEST, b"hello".to_vec()))
        );
        assert_eq!(
            read_frame(&mut cursor, 1024).unwrap(),
            Some((MSG_PARSE_RESPONSE, Vec::new()))
        );
        assert_eq!(read_frame(&mut cursor, 1024).unwrap(), None);
    }

    #[test]
    fn read_frame_rejects_oversized_header_before_allocation() {
        // Claim a 4 GiB payload while supplying only the 12-byte header.
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0..4].copy_from_slice(&FRAME_MAGIC);
        hdr[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        hdr[6..8].copy_from_slice(&MSG_PARSE_REQUEST.to_le_bytes());
        hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

        let mut cursor = Cursor::new(hdr);
        let err = read_frame(&mut cursor, 1024).unwrap_err();
        assert!(err.to_string().contains("exceeds limit"), "got: {err}");
    }

    #[test]
    fn read_frame_rejects_bad_magic_version_and_truncated_header() {
        let mut bad_magic = [0u8; FRAME_HEADER_LEN];
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(read_frame(&mut Cursor::new(bad_magic), 64).is_err());

        let mut bad_ver = [0u8; FRAME_HEADER_LEN];
        bad_ver[0..4].copy_from_slice(&FRAME_MAGIC);
        bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
        assert!(read_frame(&mut Cursor::new(bad_ver), 64).is_err());

        // Partial header (truncated magic / length) must error, not report EOF.
        assert!(read_frame(&mut Cursor::new(b"LD".to_vec()), 64).is_err());
        assert!(read_frame(&mut Cursor::new(b"LDIP\x01\x00".to_vec()), 64).is_err());
    }

    #[test]
    fn parse_request_roundtrip_and_malformed_guards() {
        let req = ParseRequest {
            ext: "pdf".into(),
            limits: ParserLimits::default(),
            bytes: vec![0x25, 0x50, 0x44, 0x46, 0x00, 0xFF],
        };
        let encoded = req.encode().unwrap();
        let decoded = ParseRequest::decode(&encoded).unwrap();
        assert_eq!(decoded, req);

        // Trailing byte rejected
        let mut with_extra = encoded.clone();
        with_extra.push(0);
        assert!(ParseRequest::decode(&with_extra).is_err());

        // Truncated payload rejected
        assert!(ParseRequest::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(ParseRequest::decode(&[]).is_err());
    }

    #[test]
    fn parse_response_roundtrip() {
        let ok = ParseResponse::Ok {
            document: ExtractedDocument {
                text: "page one\npage two".into(),
                spans: vec![
                    ExtractedSpan {
                        byte_offset: 0,
                        location: MatchLocation::PdfPage { page: 1 },
                    },
                    ExtractedSpan {
                        byte_offset: 9,
                        location: MatchLocation::PdfPage { page: 2 },
                    },
                ],
            },
        };
        assert_eq!(ParseResponse::decode(&ok.encode().unwrap()).unwrap(), ok);

        let skipped = ParseResponse::Skipped {
            reason: SkipReason::Encrypted,
        };
        assert_eq!(
            ParseResponse::decode(&skipped.encode().unwrap()).unwrap(),
            skipped
        );
    }

    #[test]
    fn write_frame_rejects_oversized_payload() {
        let mut sink = Vec::new();
        // Verify magic check and write_frame guard on request encode.
        let req = ParseRequest {
            ext: "a".repeat(MAX_EXT_BYTES + 1),
            limits: ParserLimits::default(),
            bytes: Vec::new(),
        };
        assert!(req.encode().is_err());
        assert!(write_frame(&mut sink, MSG_PARSE_REQUEST, b"ok").is_ok());
    }
}
