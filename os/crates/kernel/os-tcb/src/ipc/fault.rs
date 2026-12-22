//! Fault endpoint: bounded ring of deterministic `FaultFrame` records (no panic paths).

use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::ipc::FaultFrame;

const EMPTY_FAULT_FRAME: FaultFrame = FaultFrame {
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
    ring: FixedRing<FaultFrame, CAP>,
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
    pub fn report(&mut self, mut frame: FaultFrame) -> Result<(), KernelErrorCode> {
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

    pub fn take(&mut self) -> Option<FaultFrame> {
        self.ring.pop()
    }
}
