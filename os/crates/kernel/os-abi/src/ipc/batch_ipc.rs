//! Cache-line-aligned batch submission/completion descriptors (`BatchSqe`, `BatchCqe`)
//! and capability-bound registered buffer descriptors (`FixedBufDesc`) for zero-copy
//! cross-ring batching (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::error::KernelErrorCode;

/// Operation mutates state and charges Path 1B folded batch audit.
pub const KERN_BATCH_SQE_FLAG_MUTATING: u16 = 1 << 0;
/// Payload resides inside a pre-registered `FixedBufTable` slot (zero-copy).
pub const KERN_BATCH_SQE_FLAG_FIXED_BUF: u16 = 1 << 1;
/// Operation writes into the registered buffer (requires writable grant).
pub const KERN_BATCH_SQE_FLAG_WRITE_BUF: u16 = 1 << 2;
/// Mask of all valid `BatchSqe::op_flags` bits.
pub const KERN_BATCH_SQE_FLAG_ALL: u16 =
    KERN_BATCH_SQE_FLAG_MUTATING | KERN_BATCH_SQE_FLAG_FIXED_BUF | KERN_BATCH_SQE_FLAG_WRITE_BUF;

/// Maximum operations submitted in one single-trap Ring 0 batch call.
pub const KERN_MAX_BATCH_OPS: usize = 64;

/// Fixed buffer permission bits.
pub const FIXED_BUF_FLAG_READ: u16 = 1 << 0;
pub const FIXED_BUF_FLAG_WRITE: u16 = 1 << 1;
pub const FIXED_BUF_FLAG_PINNED: u16 = 1 << 2;
pub const FIXED_BUF_FLAG_ALL: u16 =
    FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED;

/// 64-byte cache-line-aligned submission queue entry (`1` entry per 64 B line).
/// Packs losslessly into 7×`u64` words inside a single 64 B lock-free MPSC ring slot.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchSqe {
    pub lane_handle: u32,
    pub lane_gen: u32,
    pub buf_slot: u16,
    pub op_flags: u16,
    pub operation_id: u32,
    pub buf_offset: u32,
    pub buf_len: u32,
    pub request_id: u64,
    pub words: [u64; 3],
    pub reserved: u64,
}

const _: () = {
    assert!(core::mem::size_of::<BatchSqe>() == 64);
    assert!(core::mem::align_of::<BatchSqe>() == 64);
};

impl BatchSqe {
    #[inline(always)]
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        (self.op_flags & KERN_BATCH_SQE_FLAG_MUTATING) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn uses_fixed_buf(&self) -> bool {
        (self.op_flags & KERN_BATCH_SQE_FLAG_FIXED_BUF) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn writes_fixed_buf(&self) -> bool {
        (self.op_flags & KERN_BATCH_SQE_FLAG_WRITE_BUF) != 0
    }

    #[inline(always)]
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if (self.op_flags & !KERN_BATCH_SQE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.operation_id == 0 || self.request_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.writes_fixed_buf() && !self.uses_fixed_buf() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Pack into 7 `u64` words (56 B) for exact 64 B atomic MPSC slot storage (`seq + 7 words`).
    #[inline(always)]
    #[must_use]
    pub const fn pack_words7(&self) -> [u64; 7] {
        [
            (self.lane_handle as u64) | ((self.lane_gen as u64) << 32),
            (self.buf_slot as u64)
                | ((self.op_flags as u64) << 16)
                | ((self.operation_id as u64) << 32),
            (self.buf_offset as u64) | ((self.buf_len as u64) << 32),
            self.request_id,
            self.words[0],
            self.words[1],
            self.words[2],
        ]
    }

    /// Reconstruct losslessly from 7 packed `u64` words.
    #[inline(always)]
    #[must_use]
    pub const fn unpack_words7(w: [u64; 7]) -> Self {
        Self {
            lane_handle: w[0] as u32,
            lane_gen: (w[0] >> 32) as u32,
            buf_slot: w[1] as u16,
            op_flags: (w[1] >> 16) as u16,
            operation_id: (w[1] >> 32) as u32,
            buf_offset: w[2] as u32,
            buf_len: (w[2] >> 32) as u32,
            request_id: w[3],
            words: [w[4], w[5], w[6]],
            reserved: 0,
        }
    }
}

/// 32-byte completion queue entry (`2` entries per 64 B cache line).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchCqe {
    pub request_id: u64,
    pub status: u16,
    pub flags: u16,
    pub audit_batch_id: u32,
    pub result_words: [u64; 2],
}

const _: () = {
    assert!(core::mem::size_of::<BatchCqe>() == 32);
    assert!(core::mem::align_of::<BatchCqe>() == 32);
};

impl BatchCqe {
    #[inline(always)]
    #[must_use]
    pub const fn ok(request_id: u64, audit_batch_id: u32, result_words: [u64; 2]) -> Self {
        Self {
            request_id,
            status: KernelErrorCode::Ok as u16,
            flags: 0,
            audit_batch_id,
            result_words,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn err(request_id: u64, code: KernelErrorCode) -> Self {
        Self {
            request_id,
            status: code as u16,
            flags: 0,
            audit_batch_id: 0,
            result_words: [0, 0],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn status_code(&self) -> Option<KernelErrorCode> {
        KernelErrorCode::from_u16(self.status)
    }
}

/// 32-byte descriptor for a capability-bound registered zero-copy buffer (`io_uring` style).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FixedBufDesc {
    pub base_vaddr: u64,
    pub len_bytes: u64,
    pub owner_domain_id: u32,
    pub cap_slot: u32,
    pub cap_gen: u32,
    pub flags: u16,
    pub page_shift: u8,
    pub active: u8,
}

const _: () = {
    assert!(core::mem::size_of::<FixedBufDesc>() == 32);
    assert!(core::mem::align_of::<FixedBufDesc>() == 32);
};

impl FixedBufDesc {
    #[inline]
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.base_vaddr == 0
            || self.len_bytes == 0
            || self.owner_domain_id == 0
            || self.cap_slot == 0
            || self.cap_gen == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.page_shift != 12 && self.page_shift != 21 {
            return Err(KernelErrorCode::InvalidField);
        }
        let align = 1u64 << self.page_shift;
        if !self.base_vaddr.is_multiple_of(align) || !self.len_bytes.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.base_vaddr.checked_add(self.len_bytes).is_none() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.flags == 0 || (self.flags & !FIXED_BUF_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        Ok(())
    }
}
