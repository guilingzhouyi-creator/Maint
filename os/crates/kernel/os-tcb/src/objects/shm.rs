//! SHM ring kernel binding wrapping the ABI `ShmRingHeader` poison/recovery state machine
//! with terminal `CLOSED` irreversibility and capability generation checks.

use os_abi::error::KernelErrorCode;
use os_abi::shm_ring::{
    ABI_SHM_STATE_CLOSED, ABI_SHM_STATE_QUARANTINED, ABI_SHM_STATE_READY, ShmRingHeader,
};

/// Kernel binding for one validated SHM SPSC ring header.
pub struct ShmRingBinding {
    pub owner_domain_id: u32,
    pub producer_cap_id: u32,
    pub producer_cap_gen: u32,
    pub consumer_cap_id: u32,
    pub consumer_cap_gen: u32,
    pub state: u8,
    header: ShmRingHeader,
}

impl ShmRingBinding {
    /// Bind a shared-memory ring after full ABI header validation (default generation 1).
    pub fn bind(
        header: ShmRingHeader,
        owner_domain_id: u32,
        producer_cap_id: u32,
        consumer_cap_id: u32,
    ) -> Result<Self, KernelErrorCode> {
        Self::bind_with_generations(
            header,
            owner_domain_id,
            producer_cap_id,
            1,
            consumer_cap_id,
            1,
        )
    }

    /// Bind a shared-memory ring with explicit `(cap_id, generation)` pairs.
    pub fn bind_with_generations(
        header: ShmRingHeader,
        owner_domain_id: u32,
        producer_cap_id: u32,
        producer_cap_gen: u32,
        consumer_cap_id: u32,
        consumer_cap_gen: u32,
    ) -> Result<Self, KernelErrorCode> {
        header.validate()?;
        if owner_domain_id == 0
            || producer_cap_id == 0
            || producer_cap_gen == 0
            || consumer_cap_id == 0
            || consumer_cap_gen == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            owner_domain_id,
            producer_cap_id,
            producer_cap_gen,
            consumer_cap_id,
            consumer_cap_gen,
            state: ABI_SHM_STATE_READY,
            header,
        })
    }

    #[must_use]
    pub const fn header(&self) -> &ShmRingHeader {
        &self.header
    }

    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.state == ABI_SHM_STATE_READY
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.state == ABI_SHM_STATE_CLOSED
    }

    #[must_use]
    pub const fn max_frame_count(&self) -> u32 {
        self.header.config.max_frame_count
    }

    /// Quarantine the ring on detected corruption. `CLOSED` is strictly terminal and can
    /// never transition back to `QUARANTINED` or `READY`.
    pub fn quarantine(&mut self, bad_seq: u64, skip_seq: u64) {
        if self.state == ABI_SHM_STATE_CLOSED {
            return;
        }
        self.header.mark_poisoned(bad_seq, skip_seq);
        self.state = ABI_SHM_STATE_QUARANTINED;
    }

    /// Recover only from `QUARANTINED` (never resurrects a `CLOSED` ring).
    pub fn recover(&mut self) -> Result<(), KernelErrorCode> {
        if self.state == ABI_SHM_STATE_CLOSED {
            return Err(KernelErrorCode::CapRetired);
        }
        if self.state != ABI_SHM_STATE_QUARANTINED {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.header.recover_consumer()?;
        if self.header.validate().is_err() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        self.state = ABI_SHM_STATE_READY;
        Ok(())
    }

    pub fn close(&mut self) {
        self.state = ABI_SHM_STATE_CLOSED;
    }

    /// Revoke by cap id (closes ring irreversibly).
    pub fn on_cap_revoked(&mut self, cap_id: u32) -> bool {
        if cap_id == self.producer_cap_id || cap_id == self.consumer_cap_id {
            self.close();
            true
        } else {
            false
        }
    }

    /// Generation-checked capability revocation linkage.
    pub fn on_cap_revoked_gen(&mut self, cap_id: u32, generation: u32) -> bool {
        let match_prod = cap_id == self.producer_cap_id && generation == self.producer_cap_gen;
        let match_cons = cap_id == self.consumer_cap_id && generation == self.consumer_cap_gen;
        if match_prod || match_cons {
            self.close();
            true
        } else {
            false
        }
    }
}
