//! Thread lifecycle, hybrid-core placement hint, and spawn descriptor ABI (`ThreadSpawnDesc`).

use crate::error::KernelErrorCode;

/// Hybrid multi-core task placement class guiding P-core / E-core / LP-E selection.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskPlacementClass {
    /// Strict-latency RT / MCS task: prefers idle primary P-core in same LLC; never stolen by E-core.
    RtLatencyPinned = 0,
    /// Interactive foreground / compositor / input task: prefers P-core, overflows to E-core only if saturated.
    InteractiveForeground = 1,
    /// Balanced parallel throughput workload: uses same-LLC, P-core, then E-core by weighted capacity.
    #[default]
    ThroughputCompute = 2,
    /// Background maintenance / page scrubber / audit Merkle / AutoGC: isolated to LP-E -> E-core.
    BackgroundMaintenance = 3,
}

impl TaskPlacementClass {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::RtLatencyPinned),
            1 => Some(Self::InteractiveForeground),
            2 => Some(Self::ThroughputCompute),
            3 => Some(Self::BackgroundMaintenance),
            _ => None,
        }
    }
}

/// Scheduling band selector inside the Dual-Band Hybrid Scheduler.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchedBand {
    /// Band 0: seL4 MCS strict-priority real-time band.
    RtMcs = 0,
    /// Band 1: capacity-invariant EEVDF-Lite fair band.
    #[default]
    FairEevdf = 1,
}

impl SchedBand {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::RtMcs),
            1 => Some(Self::FairEevdf),
            _ => None,
        }
    }
}

/// Canonical 9-state Thread/TCB lifecycle encoding aligned 1:1 with `state_machine::THREAD_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreadState {
    #[default]
    Free = 0,
    Ready = 1,
    Running = 2,
    BlockedIpc = 3,
    BlockedSleep = 4,
    Depleted = 5,
    Draining = 6,
    Zombie = 7,
    Retired = 8,
}

impl ThreadState {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Free),
            1 => Some(Self::Ready),
            2 => Some(Self::Running),
            3 => Some(Self::BlockedIpc),
            4 => Some(Self::BlockedSleep),
            5 => Some(Self::Depleted),
            6 => Some(Self::Draining),
            7 => Some(Self::Zombie),
            8 => Some(Self::Retired),
            _ => None,
        }
    }
}

/// 64-byte cache-line-aligned thread spawn specification passed across Ring 0/1 ABI.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadSpawnDesc {
    pub entry_rip: u64,
    pub stack_top: u64,
    pub tls_fs_base: u64,
    pub affinity_mask: u64,
    pub ipc_buffer_vaddr: u64,
    pub owner_gen: u32,
    pub slice_ticks: u32,
    pub owner_pid: u16,
    pub home_sc_idx: u16,
    pub prio: u8,
    pub nice_idx: u8,
    pub placement_class: u8,
    pub sched_band: u8,
    pub home_cpu: u8,
    pub flags: u8,
    pub reserved0: u16,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ThreadSpawnDesc>() == 64);
    assert!(core::mem::align_of::<ThreadSpawnDesc>() == 64);
};

impl ThreadSpawnDesc {
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.entry_rip == 0
            || self.stack_top == 0
            || !self.stack_top.is_multiple_of(16)
            || self.affinity_mask == 0
            || self.home_cpu >= 64
            || (self.affinity_mask & (1u64 << self.home_cpu)) == 0
            || self.prio > 63
            || self.nice_idx >= 40
            || self.slice_ticks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if TaskPlacementClass::from_u8(self.placement_class).is_none()
            || SchedBand::from_u8(self.sched_band).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }
}
