//! Fault endpoint: bounded ring of deterministic `FaultFrameV2` records (no panic paths).

use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::ipc::FaultFrameV2;

const EMPTY_FAULT_FRAME: FaultFrameV2 = FaultFrameV2 {
    magic: ABI_FAULT_MAGIC,
    abi_version: ABI_VERSION,
    fault_code: 0,
    faulting_tcb_id: 0,
    reserved0: 0,
    flags: 0,
    faulting_badge: 0,
    addr_or_detail_hash: 0,
    policy_epoch: 0,
    reserved1: [0; 20],
    crc32c: 0,
};

#[derive(Debug, Clone)]
pub struct FaultEndpoint<const CAP: usize> {
    ring: FixedRing<FaultFrameV2, CAP>,
    pub bound_tcb_id: u32,
}

impl<const CAP: usize> Default for FaultEndpoint<CAP> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const CAP: usize> FaultEndpoint<CAP> {
    #[must_use]
    pub const fn new(bound_tcb_id: u32) -> Self {
        Self {
            ring: FixedRing::new_filled(EMPTY_FAULT_FRAME),
            bound_tcb_id,
        }
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.ring.len()
    }

    /// Queue a fault frame (bounded; returns `BackpressureFull` when saturated).
    pub fn report(&mut self, mut frame: FaultFrameV2) -> Result<(), KernelErrorCode> {
        if self.ring.is_full() {
            return Err(KernelErrorCode::BackpressureFull);
        }
        if frame.magic != ABI_FAULT_MAGIC || frame.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::InvalidMagic);
        }
        frame.faulting_tcb_id = if frame.faulting_tcb_id == 0 {
            self.bound_tcb_id
        } else {
            frame.faulting_tcb_id
        };
        self.ring.push(frame)
    }

    pub fn take(&mut self) -> Option<FaultFrameV2> {
        self.ring.pop()
    }
}
