//! Plan 9 typed pipeline & Ring 2 user session/job ABI descriptors (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, 64 B aligned).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    ABI_USER_SESSION_MAGIC, ABI_VERSION, KERN_CAP_RIGHT_ALL, SVC_PRINCIPAL_MAX, SVC_TIER_MAX,
};
use crate::error::KernelErrorCode;

/// Strongly-typed Plan 9 pipeline stage operator kinds (Zero-PTY, zero text shell).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PipeStageOpKind {
    #[default]
    SourceIdl = 1,
    FilterWhere = 2,
    ProjectSelect = 3,
    SortBy = 4,
    LimitHead = 5,
    CountAgg = 6,
    PlumbTee = 7,
    FormatUnits = 8,
}

impl PipeStageOpKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SourceIdl),
            2 => Some(Self::FilterWhere),
            3 => Some(Self::ProjectSelect),
            4 => Some(Self::SortBy),
            5 => Some(Self::LimitHead),
            6 => Some(Self::CountAgg),
            7 => Some(Self::PlumbTee),
            8 => Some(Self::FormatUnits),
            _ => None,
        }
    }
}

/// Strongly-typed comparison operator for Plan 9 `where` pipeline stage.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PipeCmpOp {
    #[default]
    Eq = 1,
    Ne = 2,
    Lt = 3,
    Le = 4,
    Gt = 5,
    Ge = 6,
    Prefix = 7,
    Contains = 8,
}

impl PipeCmpOp {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Eq),
            2 => Some(Self::Ne),
            3 => Some(Self::Lt),
            4 => Some(Self::Le),
            5 => Some(Self::Gt),
            6 => Some(Self::Ge),
            7 => Some(Self::Prefix),
            8 => Some(Self::Contains),
            _ => None,
        }
    }
}

/// Ring 2 user-space job lifecycle states (strictly distinct from Ring 1 system services).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserJobState {
    #[default]
    Queued = 0,
    RunningForeground = 1,
    RunningBackground = 2,
    Suspended = 3,
    Completed = 4,
    Cancelled = 5,
    Failed = 6,
}

impl UserJobState {
    #[inline(always)]
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::RunningForeground | Self::RunningBackground | Self::Suspended
        )
    }
}

/// 64-byte CRC32C-sealed Ring 2 user session capability attenuation envelope.
/// Every job spawned inside this session MUST satisfy `tier <= max_tier` and
/// `(rights & !max_rights_mask) == 0` (monotonic attenuation, never escalates).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserSessionScope {
    pub magic: u32,
    pub abi_version: u16,
    pub principal_kind: u8,
    pub max_tier: u8,
    pub session_id: u32,
    pub max_rights_mask: u32,
    pub session_badge: u64,
    pub ns_epoch: u64,
    pub max_mem_pages: u64,
    pub max_concurrent_jobs: u16,
    pub focus_window_id: u16,
    pub flags: u32,
    pub created_tick: u64,
    pub reserved0: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<UserSessionScope>() == 64);
    assert!(core::mem::align_of::<UserSessionScope>() == 64);
    assert!(core::mem::offset_of!(UserSessionScope, crc32c) == 60);
};

impl UserSessionScope {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            principal_kind: 0,
            max_tier: 0,
            session_id: 0,
            max_rights_mask: 0,
            session_badge: 0,
            ns_epoch: 0,
            max_mem_pages: 0,
            max_concurrent_jobs: 0,
            focus_window_id: 0,
            flags: 0,
            created_tick: 0,
            reserved0: 0,
            crc32c: 0,
        }
    }

    #[inline]
    const fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.principal_kind, self.max_tier]);
        let _ = write_bytes(&mut out, 8, &self.session_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.max_rights_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.ns_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.max_mem_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.max_concurrent_jobs.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.focus_window_id.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.created_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_USER_SESSION_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_USER_SESSION_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.session_id == 0
            || self.session_badge == 0
            || self.principal_kind > SVC_PRINCIPAL_MAX
            || self.max_tier > SVC_TIER_MAX
            || (self.max_rights_mask & !KERN_CAP_RIGHT_ALL) != 0
            || self.max_concurrent_jobs == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// True iff `(req_tier, req_rights)` stays strictly within this session's attenuated envelope.
    #[inline(always)]
    #[must_use]
    pub const fn allows_job_scope(&self, req_tier: u8, req_rights: u32) -> bool {
        req_tier <= self.max_tier && (req_rights & !self.max_rights_mask) == 0
    }
}
