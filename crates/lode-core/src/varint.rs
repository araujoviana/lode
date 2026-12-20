//! Bounds- and overflow-checked LEB128 delta-varint posting list helpers.

/// Encode `val` as unsigned LEB128 varint bytes appended to `out`.
#[inline]
pub fn write_varint(out: &mut Vec<u8>, mut val: u32) {
    while val >= 0x80 {
        out.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Decode one unsigned LEB128 `u32` from `data[*pos..]`.
///
/// Returns `None` on truncation or 32-bit overflow so corrupt index slices
/// can never panic or silently wrap.
#[inline]
pub fn read_varint(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        let payload = (b & 0x7F) as u32;
        if shift == 28 && payload > 0x0F {
            return None;
        }
        result |= payload << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

/// Decode an entire delta-encoded sorted posting list into `u32` doc IDs.
///
/// Returns `None` on truncated/corrupt varint data or `u32` sum overflow.
pub fn decode_postings(encoded: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut prev = 0u32;
    let mut first = true;
    while pos < encoded.len() {
        let delta = read_varint(encoded, &mut pos)?;
        let id = if first {
            first = false;
            delta
        } else {
            prev.checked_add(delta)?
        };
        prev = id;
        out.push(id);
    }
    Some(out)
}

/// Intersect a sorted slice of doc IDs with a delta-encoded sorted posting list.
///
/// Stops early once `sorted` is exhausted. Returns `None` on corrupt data.
pub fn intersect_sorted_with_encoded(sorted: &[u32], encoded: &[u8]) -> Option<Vec<u32>> {
    if sorted.is_empty() || encoded.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut prev = 0u32;
    let mut first = true;
    let mut i = 0usize;
    let max_needed = sorted[sorted.len() - 1];

    while pos < encoded.len() && i < sorted.len() {
        let delta = read_varint(encoded, &mut pos)?;
        let id = if first {
            first = false;
            delta
        } else {
            prev.checked_add(delta)?
        };
        prev = id;

        if id > max_needed {
            break;
        }
        while i < sorted.len() && sorted[i] < id {
            i += 1;
        }
        if i < sorted.len() && sorted[i] == id {
            out.push(id);
            i += 1;
        }
    }
    Some(out)
}

/// Union two sorted, deduplicated `u32` slices into a sorted, deduplicated `Vec<u32>`.
pub fn union_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().max(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// Intersect two sorted, deduplicated `u32` slices.
pub fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}
