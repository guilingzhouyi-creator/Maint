//! Unified isolated hardware driver host lifecycle & health port (`os-abi::ports::driver_host_port`).
//!
//! Aligns `os-blkdrv-bin`, `os-inputdrv-bin`, and `os-gpudrv-bin` behind one zero-heap,
//! `#![no_std]` / `#![forbid(unsafe_code)]` lifecycle and health digest contract.

use crate::error::KernelErrorCode;

/// Stable driver host kind identifiers matching isolated Tier 1 `DriverHost` images.
pub const DRIVER_HOST_KIND_BLOCK: u8 = 1;
pub const DRIVER_HOST_KIND_INPUT: u8 = 2;
pub const DRIVER_HOST_KIND_GPU: u8 = 3;

/// Isolated `DriverHost` lifecycle phase reported to Ring 1 device supervision.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverHostState {
    #[default]
    Unbound = 0,
    Ready = 1,
    Quiesced = 2,
    Faulted = 3,
    Quarantined = 4,
}

impl DriverHostState {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Ready,
            2 => Self::Quiesced,
            3 => Self::Faulted,
            4 => Self::Quarantined,
            _ => Self::Unbound,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unbound => "unbound",
            Self::Ready => "ready",
            Self::Quiesced => "quiesced",
            Self::Faulted => "faulted",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Fixed 32-byte zero-heap health snapshot exported by every isolated `DriverHost` binary.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverHealthDigest {
    pub driver_kind: u8,
    pub state: u8,
    pub restart_count: u16,
    pub grant_epoch: u32,
    pub ops_completed: u64,
    pub fault_count: u32,
    pub last_err_code: u16,
    pub reserved0: u16,
    pub queue_depth: u32,
    pub reserved1: u32,
}

const _: () = assert!(core::mem::size_of::<DriverHealthDigest>() == 32);

impl DriverHealthDigest {
    pub const ZERO: Self = Self {
        driver_kind: 0,
        state: DriverHostState::Unbound as u8,
        restart_count: 0,
        grant_epoch: 0,
        ops_completed: 0,
        fault_count: 0,
        last_err_code: 0,
        reserved0: 0,
        queue_depth: 0,
        reserved1: 0,
    };

    #[inline]
    #[must_use]
    pub const fn state_enum(&self) -> DriverHostState {
        DriverHostState::from_u8(self.state)
    }
}

/// Standard lifecycle and bounded polling contract implemented by isolated `DriverHost` images.
pub trait DriverHostPort {
    /// Stable [`DRIVER_HOST_KIND_*`] discriminator.
    fn driver_kind(&self) -> u8;

    /// Perform bounded initialization / device handshake for the current `grant_epoch`.
    fn init_host(&mut self, grant_epoch: u32) -> Result<(), KernelErrorCode>;

    /// Process at most one bounded request/IRQ batch; returns number of completed operations.
    fn step_once(&mut self) -> Result<u32, KernelErrorCode>;

    /// Snapshot live health & error counters without side effects.
    fn health_digest(&self) -> DriverHealthDigest;

    /// Quiesce queues and prepare for clean detach or restart.
    fn quiesce_host(&mut self) -> Result<(), KernelErrorCode>;
}
