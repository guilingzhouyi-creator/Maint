//! Canonical ascending-tag TLV argument codec and single-pass dispatch metadata extraction
//! (`#![no_std]`, zero-alloc, panic-free).

use crate::bus_payload::PayloadCursor;
use crate::constants::{ABI_TLV_TAG_APPROVAL_ID, ABI_TLV_TAG_OP_MODE, ABI_TLV_TAG_TOOL_ID};
use crate::error::KernelErrorCode;

/// Maximum number of TLV items accepted in canonical args.
pub const KERN_MAX_ARGS_TLV_ITEMS: usize = 32;

/// Validate canonical TLV argument bytes: ascending unique tags, bounded sizes/items.
pub fn validate_args_tlv(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
    let mut cursor = PayloadCursor::new(bytes);
    let mut prev_tag = 0u16;
    let mut count = 0usize;
    while cursor.remaining() > 0 {
        if count >= KERN_MAX_ARGS_TLV_ITEMS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let tag = cursor.read_u16_le()?;
        if tag == 0 || (count > 0 && tag <= prev_tag) {
            return Err(KernelErrorCode::InvalidField);
        }
        let len = usize::from(cursor.read_u16_le()?);
        let _ = cursor.read_bytes(len)?;
        prev_tag = tag;
        count += 1;
    }
    Ok(count)
}

/// Encode canonical TLV arguments from ordered `(tag, value)` slices.
pub fn encode_args_tlv(items: &[(u16, &[u8])], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
    if items.len() > KERN_MAX_ARGS_TLV_ITEMS {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    let mut pos = 0usize;
    let mut prev_tag = 0u16;
    for (idx, (tag, value)) in items.iter().enumerate() {
        if *tag == 0 || (idx > 0 && *tag <= prev_tag) {
            return Err(KernelErrorCode::InvalidField);
        }
        let vlen = u16::try_from(value.len()).map_err(|_| KernelErrorCode::InvalidLength)?;
        let end = pos
            .checked_add(4)
            .and_then(|p| p.checked_add(value.len()))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst = out
            .get_mut(pos..end)
            .ok_or(KernelErrorCode::BufferTooSmall)?;
        dst[0..2].copy_from_slice(&tag.to_le_bytes());
        dst[2..4].copy_from_slice(&vlen.to_le_bytes());
        dst[4..].copy_from_slice(value);
        pos = end;
        prev_tag = *tag;
    }
    Ok(pos)
}

/// Lookup a single canonical TLV tag after validating canonical ordering and bounds.
pub fn find_tlv_value(bytes: &[u8], target_tag: u16) -> Result<Option<&[u8]>, KernelErrorCode> {
    if target_tag == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut cursor = PayloadCursor::new(bytes);
    let mut prev_tag = 0u16;
    let mut count = 0usize;
    let mut found = None;
    while cursor.remaining() > 0 {
        if count >= KERN_MAX_ARGS_TLV_ITEMS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let tag = cursor.read_u16_le()?;
        if tag == 0 || (count > 0 && tag <= prev_tag) {
            return Err(KernelErrorCode::InvalidField);
        }
        let len = usize::from(cursor.read_u16_le()?);
        let value = cursor.read_bytes(len)?;
        if tag == target_tag {
            found = Some(value);
        }
        prev_tag = tag;
        count += 1;
    }
    Ok(found)
}

/// Read an optional little-endian `u8` from a canonical TLV tag (rejects wrong lengths).
pub fn read_tlv_u8(bytes: &[u8], target_tag: u16) -> Result<Option<u8>, KernelErrorCode> {
    match find_tlv_value(bytes, target_tag)? {
        None => Ok(None),
        Some([v]) => Ok(Some(*v)),
        Some(_) => Err(KernelErrorCode::InvalidLength),
    }
}

/// Read an optional little-endian `u32` from a canonical TLV tag (rejects wrong lengths).
pub fn read_tlv_u32(bytes: &[u8], target_tag: u16) -> Result<Option<u32>, KernelErrorCode> {
    match find_tlv_value(bytes, target_tag)? {
        None => Ok(None),
        Some(r) if r.len() == 4 => Ok(Some(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))),
        Some(_) => Err(KernelErrorCode::InvalidLength),
    }
}

/// Read an optional little-endian `u64` from a canonical TLV tag (rejects wrong lengths).
pub fn read_tlv_u64(bytes: &[u8], target_tag: u16) -> Result<Option<u64>, KernelErrorCode> {
    match find_tlv_value(bytes, target_tag)? {
        None => Ok(None),
        Some(r) if r.len() == 8 => Ok(Some(u64::from_le_bytes([
            r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
        ]))),
        Some(_) => Err(KernelErrorCode::InvalidLength),
    }
}

/// Typed kernel dispatch metadata extracted in a single canonical TLV pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DispatchTlvMeta {
    pub tool_id: Option<u32>,
    pub op_mode: Option<u8>,
    pub approval_id: Option<u64>,
}

/// Validate canonical TLV ordering + item cap while extracting `(tool_id, op_mode, approval_id)`
/// in a single linear pass (replaces 4 separate TLV scans on the syscall hot path).
pub fn parse_dispatch_tlv_meta(bytes: &[u8]) -> Result<DispatchTlvMeta, KernelErrorCode> {
    let mut cursor = PayloadCursor::new(bytes);
    let mut prev_tag = 0u16;
    let mut count = 0usize;
    let mut meta = DispatchTlvMeta::default();
    while cursor.remaining() > 0 {
        if count >= KERN_MAX_ARGS_TLV_ITEMS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let tag = cursor.read_u16_le()?;
        if tag == 0 || (count > 0 && tag <= prev_tag) {
            return Err(KernelErrorCode::InvalidField);
        }
        let len = usize::from(cursor.read_u16_le()?);
        let v = cursor.read_bytes(len)?;
        match tag {
            ABI_TLV_TAG_TOOL_ID => {
                if v.len() != 4 {
                    return Err(KernelErrorCode::InvalidLength);
                }
                meta.tool_id = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
            }
            ABI_TLV_TAG_OP_MODE => {
                if v.len() != 1 {
                    return Err(KernelErrorCode::InvalidLength);
                }
                meta.op_mode = Some(v[0]);
            }
            ABI_TLV_TAG_APPROVAL_ID => {
                if v.len() != 8 {
                    return Err(KernelErrorCode::InvalidLength);
                }
                meta.approval_id = Some(u64::from_le_bytes([
                    v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
                ]));
            }
            _ => {}
        }
        prev_tag = tag;
        count += 1;
    }
    Ok(meta)
}
