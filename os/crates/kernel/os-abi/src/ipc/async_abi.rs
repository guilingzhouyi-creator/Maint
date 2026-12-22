//! Zero-syscall cross-ring asynchronous submission/completion primitives (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, cache-line aligned 64 B SQE / 32 B CQE).

use crate::codec::{Crc32cHasher, crc32c_words10_seeded, crc32c_words14_seeded};
use crate::constants::{ABI_ASYNC_CQE_MAGIC, ABI_ASYNC_SQE_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;

const SQE_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_ASYNC_SQE_MAGIC.to_le_bytes());
const CQE_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_ASYNC_CQE_MAGIC.to_le_bytes());

/// 4-level hierarchical bitmap timer wheel parameters (`64^4 = 2^24` ticks O(1) span).
pub const KERN_TIMER_WHEEL_LEVELS: usize = 4;
pub const KERN_TIMER_WHEEL_SLOTS_PER_LEVEL: usize = 64;
pub const KERN_TIMER_WHEEL_SHIFT_PER_LEVEL: u32 = 6;
pub const KERN_TIMER_WHEEL_MAX_SPAN_TICKS: u64 = 1u64 << 24;

/// Unified Ring 0 waitset interest bitmask (eliminates busy-spin polling across rings).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WaitInterestMask(pub u32);

impl WaitInterestMask {
    pub const NONE: Self = Self(0);
    pub const INPUT: Self = Self(1 << 0);
    pub const IPC: Self = Self(1 << 1);
    pub const UPCALL: Self = Self(1 << 2);
    pub const TIMER: Self = Self(1 << 3);
    pub const DRIVER_IRQ: Self = Self(1 << 4);
    pub const STORAGE_WATCH: Self = Self(1 << 5);
    pub const ALL: Self = Self(0x003F);

    #[inline(always)]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self(self.0 & Self::ALL.0)
    }
}

/// Priority-ordered wakeup cause reported by `KernelWaitsetTable`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WaitWakeReason {
    #[default]
    None = 0,
    InputReady = 1,
    IpcReady = 2,
    UpcallReady = 3,
    TimerExpired = 4,
    DriverIrq = 5,
    StorageWatch = 6,
    Preempted = 7,
}

impl WaitWakeReason {
    /// Resolve highest-priority wake reason from a ready interest bitmask.
    #[inline(always)]
    #[must_use]
    pub const fn from_ready_mask(mask: WaitInterestMask) -> Self {
        if mask.intersects(WaitInterestMask::UPCALL) {
            Self::UpcallReady
        } else if mask.intersects(WaitInterestMask::IPC) {
            Self::IpcReady
        } else if mask.intersects(WaitInterestMask::INPUT) {
            Self::InputReady
        } else if mask.intersects(WaitInterestMask::DRIVER_IRQ) {
            Self::DriverIrq
        } else if mask.intersects(WaitInterestMask::STORAGE_WATCH) {
            Self::StorageWatch
        } else if mask.intersects(WaitInterestMask::TIMER) {
            Self::TimerExpired
        } else {
            Self::None
        }
    }
}

/// Wake outcome returned when an armed waitset slot becomes ready.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WaitWakeOutcome {
    pub reason: WaitWakeReason,
    pub ready_mask: WaitInterestMask,
}

/// Cooperative priority classes for Ring 1 `AsyncTaskScheduler` and Ring 0 `KernelAsyncPort`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AsyncPriorityClass {
    InteractiveForeground = 0,
    ControlPlane = 1,
    BackgroundBatch = 2,
}

impl AsyncPriorityClass {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::InteractiveForeground),
            1 => Some(Self::ControlPlane),
            2 => Some(Self::BackgroundBatch),
            _ => None,
        }
    }
}

/// Open asynchronous event kind identifier (`1..=5` core kernel events; `>= 0x8000` extensions).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AsyncEventKind(pub u16);

impl AsyncEventKind {
    pub const TIMER_ARM: Self = Self(1);
    pub const NOTIFY_WAIT: Self = Self(2);
    pub const DRIVER_IO_SUBMIT: Self = Self(3);
    pub const IDL_BATCH_SUBMIT: Self = Self(4);
    pub const SURFACE_COMMIT: Self = Self(5);
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 >= 1 && self.0 <= 5) || self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= Self::EXT_BASE
    }
}

/// Valid flag bits for `AsyncSqe::flags`.
pub const ASYNC_SQE_FLAG_DOORBELL_COALESCE: u16 = 1 << 0;
pub const ASYNC_SQE_FLAG_CANCEL_ON_EPOCH: u16 = 1 << 1;
pub const ASYNC_SQE_FLAG_ALL: u16 = 0x0003;

/// Valid flag bits for `AsyncCqe::flags`.
pub const ASYNC_CQE_FLAG_CANCELLED: u16 = 1 << 0;
pub const ASYNC_CQE_FLAG_ALL: u16 = 0x0001;

/// Sentinel indicating no scheduler slot hint was attached to an `AsyncCqe`.
pub const ASYNC_SLOT_HINT_NONE: u32 = u32::MAX;

/// 64-byte cache-line-aligned asynchronous submission queue entry (Ring 1/2 -> Ring 0).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncSqe {
    pub magic: u32,
    pub abi_version: u16,
    pub event_kind: u16,
    pub domain_id: u32,
    pub cancel_epoch: u32,
    pub task_token: u64,
    pub target_cap_slot: u32,
    pub target_cap_gen: u32,
    pub deadline_or_arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub flags: u16,
    pub priority_class: u8,
    pub reserved0: u8,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AsyncSqe>() == 64);
    assert!(core::mem::align_of::<AsyncSqe>() == 64);
    assert!(core::mem::offset_of!(AsyncSqe, crc32c) == 60);
};

impl AsyncSqe {
    pub const EMPTY: Self = Self {
        magic: 0,
        abi_version: 0,
        event_kind: AsyncEventKind::TIMER_ARM.0,
        domain_id: 0,
        cancel_epoch: 0,
        task_token: 0,
        target_cap_slot: 0,
        target_cap_gen: 0,
        deadline_or_arg0: 0,
        arg1: 0,
        arg2: 0,
        flags: 0,
        priority_class: 0,
        reserved0: 0,
        crc32c: 0,
    };

    #[inline(always)]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words14_seeded(
            SQE_MAGIC_CRC_SEED,
            [
                u32::from(self.abi_version) | (u32::from(self.event_kind) << 16),
                self.domain_id,
                self.cancel_epoch,
                self.task_token as u32,
                (self.task_token >> 32) as u32,
                self.target_cap_slot,
                self.target_cap_gen,
                self.deadline_or_arg0 as u32,
                (self.deadline_or_arg0 >> 32) as u32,
                self.arg1 as u32,
                (self.arg1 >> 32) as u32,
                self.arg2 as u32,
                (self.arg2 >> 32) as u32,
                u32::from(self.flags)
                    | (u32::from(self.priority_class) << 16)
                    | (u32::from(self.reserved0) << 24),
            ],
        )
    }

    #[inline]
    pub fn seal_in_place(&mut self) {
        self.magic = ABI_ASYNC_SQE_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
    }

    #[inline]
    #[must_use]
    pub fn seal(mut self) -> Self {
        self.seal_in_place();
        self
    }

    #[inline]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_ASYNC_SQE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !AsyncEventKind(self.event_kind).is_valid()
            || AsyncPriorityClass::from_u8(self.priority_class).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.flags & !ASYNC_SQE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.domain_id == 0 || self.task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 48-byte canonical asynchronous completion queue entry (Ring 0 -> Ring 1/2, zero padding).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncCqe {
    pub magic: u32,
    pub abi_version: u16,
    pub event_kind: u16,
    pub status_code: u16,
    pub flags: u16,
    pub domain_id: u32,
    pub cancel_epoch: u32,
    pub completed_tick_low: u32,
    pub task_token: u64,
    pub result_value: u64,
    pub user_slot_hint: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AsyncCqe>() == 48);
    assert!(core::mem::align_of::<AsyncCqe>() == 8);
    assert!(core::mem::offset_of!(AsyncCqe, crc32c) == 44);
};

impl AsyncCqe {
    pub const EMPTY: Self = Self {
        magic: ABI_ASYNC_CQE_MAGIC,
        abi_version: ABI_VERSION,
        event_kind: AsyncEventKind::TIMER_ARM.0,
        status_code: 0,
        flags: 0,
        domain_id: 0,
        cancel_epoch: 0,
        completed_tick_low: 0,
        task_token: 0,
        result_value: 0,
        user_slot_hint: ASYNC_SLOT_HINT_NONE,
        crc32c: 0,
    };

    #[inline(always)]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words10_seeded(
            CQE_MAGIC_CRC_SEED,
            [
                u32::from(self.abi_version) | (u32::from(self.event_kind) << 16),
                u32::from(self.status_code) | (u32::from(self.flags) << 16),
                self.domain_id,
                self.cancel_epoch,
                self.completed_tick_low,
                self.task_token as u32,
                (self.task_token >> 32) as u32,
                self.result_value as u32,
                (self.result_value >> 32) as u32,
                self.user_slot_hint,
            ],
        )
    }

    #[inline]
    pub fn seal_in_place(&mut self) {
        self.magic = ABI_ASYNC_CQE_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
    }

    #[inline]
    #[must_use]
    pub fn seal(mut self) -> Self {
        self.seal_in_place();
        self
    }

    #[inline]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_ASYNC_CQE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !AsyncEventKind(self.event_kind).is_valid()
            || self.domain_id == 0
            || self.task_token == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.flags & !ASYNC_CQE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
