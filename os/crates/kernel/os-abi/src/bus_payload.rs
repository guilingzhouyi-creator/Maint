//! Canonical MCP payload cursor and structured views (zero-alloc, panic-free).
//! Canonical TLV helpers live in [`crate::tlv`] and are re-exported here.

use crate::codec::{Crc32cHasher, is_all_zero, read_u32_le, read_u64_le};
use crate::error::KernelErrorCode;
use crate::uri::CanonicalUriV2;

pub use crate::tlv::{
    DispatchTlvMeta, KERN_MAX_ARGS_TLV_ITEMS, encode_args_tlv_v2, find_tlv_value,
    parse_dispatch_tlv_meta, read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv_v2,
};

/// Safe, bounds-checked reader over an MCP canonical payload.
#[derive(Debug, Clone, Copy)]
pub struct PayloadCursorV2<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PayloadCursorV2<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    pub fn read_u8(&mut self) -> Result<u8, KernelErrorCode> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(KernelErrorCode::InvalidLength)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u16_le(&mut self) -> Result<u16, KernelErrorCode> {
        Ok(u16::from_le_bytes(self.read_bytes_const::<2>()?))
    }

    pub fn read_u32_le(&mut self) -> Result<u32, KernelErrorCode> {
        Ok(u32::from_le_bytes(self.read_bytes_const::<4>()?))
    }

    pub fn read_u64_le(&mut self) -> Result<u64, KernelErrorCode> {
        Ok(u64::from_le_bytes(self.read_bytes_const::<8>()?))
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], KernelErrorCode> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(KernelErrorCode::InvalidLength)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_remaining(&mut self) -> &'a [u8] {
        let slice = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        slice
    }

    pub fn read_u16_prefixed_bytes(&mut self) -> Result<&'a [u8], KernelErrorCode> {
        let len = usize::from(self.read_u16_le()?);
        self.read_bytes(len)
    }

    /// Read a canonical UTF-8 URI prefixed by `u16` byte length (single-pass validator).
    pub fn read_canonical_uri(&mut self) -> Result<CanonicalUriV2, KernelErrorCode> {
        let raw = self.read_u16_prefixed_bytes()?;
        CanonicalUriV2::from_canonical_bytes(raw)
    }

    pub fn expect_end(&self) -> Result<(), KernelErrorCode> {
        (self.pos == self.buf.len())
            .then_some(())
            .ok_or(KernelErrorCode::InvalidLength)
    }

    fn read_bytes_const<const N: usize>(&mut self) -> Result<[u8; N], KernelErrorCode> {
        let raw = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(raw);
        Ok(out)
    }
}

/// Write a `u16`-prefixed canonical URI into `out[pos..]`; returns new position.
pub fn write_canonical_uri(
    out: &mut [u8],
    pos: usize,
    uri: &CanonicalUriV2,
) -> Result<usize, KernelErrorCode> {
    write_u16_prefixed(out, pos, uri.as_bytes())
}

/// Write a `u16`-prefixed byte slice into `out[pos..]`; returns new position.
pub fn write_u16_prefixed(
    out: &mut [u8],
    pos: usize,
    bytes: &[u8],
) -> Result<usize, KernelErrorCode> {
    let len = u16::try_from(bytes.len()).map_err(|_| KernelErrorCode::InvalidLength)?;
    let end = pos
        .checked_add(2)
        .and_then(|p| p.checked_add(bytes.len()))
        .ok_or(KernelErrorCode::InvalidLength)?;
    let dst = out
        .get_mut(pos..end)
        .ok_or(KernelErrorCode::BufferTooSmall)?;
    dst[0..2].copy_from_slice(&len.to_le_bytes());
    dst[2..].copy_from_slice(bytes);
    Ok(end)
}

/// Borrowed view of a canonical `ToolsCall` / `ResourcesWriteCtl` payload.
#[derive(Debug, Clone, Copy)]
pub struct ActionPayloadViewV2<'a> {
    pub uri: CanonicalUriV2,
    pub pre_etag_hash: u64,
    pub idempotency_key: u64,
    pub args_tlv: &'a [u8],
}

impl<'a> ActionPayloadViewV2<'a> {
    pub fn parse(payload: &'a [u8]) -> Result<Self, KernelErrorCode> {
        let view = Self::parse_parts(payload)?;
        let _ = validate_args_tlv_v2(view.args_tlv)?;
        Ok(view)
    }

    /// Parse action fields without re-scanning `args_tlv` (caller validates via `parse_dispatch_tlv_meta`).
    pub fn parse_parts(payload: &'a [u8]) -> Result<Self, KernelErrorCode> {
        let mut cur = PayloadCursorV2::new(payload);
        let uri = cur.read_canonical_uri()?;
        let pre_etag_hash = cur.read_u64_le()?;
        let idempotency_key = cur.read_u64_le()?;
        let args_tlv = cur.read_u16_prefixed_bytes()?;
        cur.expect_end()?;
        Ok(Self {
            uri,
            pre_etag_hash,
            idempotency_key,
            args_tlv,
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let pos = write_canonical_uri(out, 0, &self.uri)?;
        let hdr_end = pos.checked_add(16).ok_or(KernelErrorCode::InvalidLength)?;
        let hdr = out
            .get_mut(pos..hdr_end)
            .ok_or(KernelErrorCode::BufferTooSmall)?;
        hdr[0..8].copy_from_slice(&self.pre_etag_hash.to_le_bytes());
        hdr[8..16].copy_from_slice(&self.idempotency_key.to_le_bytes());
        write_u16_prefixed(out, hdr_end, self.args_tlv)
    }
}

/// 184 B fixed payload for `ElicitationRespond`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElicitationRespondPayloadV2 {
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub decision: u8,
    pub reserved0: [u8; 7],
    pub bound_action_sha256: [u8; 32],
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    pub nonce: [u8; 16],
    pub crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ElicitationRespondPayloadV2>() == 184);
    assert!(core::mem::align_of::<ElicitationRespondPayloadV2>() == 8);
};

impl ElicitationRespondPayloadV2 {
    #[inline]
    fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_u64(self.approval_id);
        h.write_u64(self.policy_epoch);
        h.write_u64(self.session_badge);
        let tail8 = [
            self.decision,
            self.reserved0[0],
            self.reserved0[1],
            self.reserved0[2],
            self.reserved0[3],
            self.reserved0[4],
            self.reserved0[5],
            self.reserved0[6],
        ];
        h.write_bytes(&tail8);
        h.write_bytes(&self.bound_action_sha256);
        h.write_bytes(&self.bound_uri_sha256);
        h.write_bytes(&self.bound_args_sha256);
        h.write_bytes(&self.bound_profile_sha256);
        h.write_bytes(&self.nonce);
        h.finish()
    }

    /// Validate fields and seal `crc32c` in-place (avoids 184 B serialize+parse roundtrip).
    pub fn seal(mut self) -> Result<Self, KernelErrorCode> {
        if self.approval_id == 0 || self.session_badge == 0 || self.decision > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if !is_all_zero(&self.reserved0) || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        self.crc32c = self.compute_crc();
        Ok(self)
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 184] {
        let mut out = [0u8; 184];
        out[0..8].copy_from_slice(&self.approval_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.policy_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.session_badge.to_le_bytes());
        out[24] = self.decision;
        out[25..32].copy_from_slice(&self.reserved0);
        out[32..64].copy_from_slice(&self.bound_action_sha256);
        out[64..96].copy_from_slice(&self.bound_uri_sha256);
        out[96..128].copy_from_slice(&self.bound_args_sha256);
        out[128..160].copy_from_slice(&self.bound_profile_sha256);
        out[160..176].copy_from_slice(&self.nonce);
        out[180..184].copy_from_slice(&self.reserved1.to_le_bytes());
        let crc = crate::codec::crc32c_abi(&out[..176]);
        out[176..180].copy_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, KernelErrorCode> {
        if bytes.len() != 184 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let copy_exact = |range: core::ops::Range<usize>| -> Result<[u8; 32], KernelErrorCode> {
            bytes
                .get(range)
                .and_then(|s| <[u8; 32]>::try_from(s).ok())
                .ok_or(KernelErrorCode::InvalidLength)
        };
        let reserved0 = bytes
            .get(25..32)
            .and_then(|s| <[u8; 7]>::try_from(s).ok())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let nonce_slice = bytes
            .get(160..176)
            .and_then(|s| <[u8; 16]>::try_from(s).ok())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let this = Self {
            approval_id: read_u64_le(bytes, 0),
            policy_epoch: read_u64_le(bytes, 8),
            session_badge: read_u64_le(bytes, 16),
            decision: bytes[24],
            reserved0,
            bound_action_sha256: copy_exact(32..64)?,
            bound_uri_sha256: copy_exact(64..96)?,
            bound_args_sha256: copy_exact(96..128)?,
            bound_profile_sha256: copy_exact(128..160)?,
            nonce: nonce_slice,
            crc32c: read_u32_le(bytes, 176),
            reserved1: read_u32_le(bytes, 180),
        };
        this.validate(bytes)?;
        Ok(this)
    }

    /// Validate fixed 184 B length, non-zero IDs, valid decision, zero reserved fields, and CRC32C.
    pub fn validate(&self, raw: &[u8]) -> Result<(), KernelErrorCode> {
        if raw.len() != 184 {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.approval_id == 0 || self.session_badge == 0 || self.decision > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0.iter().any(|b| *b != 0) || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crate::codec::crc32c_abi(&raw[..176]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
