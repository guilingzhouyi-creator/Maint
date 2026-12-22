//! Notification object: monotonic signal bitmap with one-shot wait-clear semantics.

use os_abi::error::KernelErrorCode;
use os_abi::ipc::NotificationDesc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notification {
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub badge_word: u64,
    pub signal_bitmap: u64,
    pending: u64,
}

impl Notification {
    pub fn new(
        cap_id: u32,
        generation: u32,
        owner_domain_id: u32,
        badge_word: u64,
        signal_bitmap: u64,
    ) -> Result<Self, KernelErrorCode> {
        if cap_id == 0 || generation == 0 || owner_domain_id == 0 || signal_bitmap == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id,
            generation,
            owner_domain_id,
            badge_word,
            signal_bitmap,
            pending: 0,
        })
    }

    pub fn from_desc(desc: &NotificationDesc) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        Ok(Self {
            cap_id: desc.cap_id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            badge_word: desc.badge_word,
            signal_bitmap: desc.signal_bitmap,
            pending: 0,
        })
    }

    pub fn signal(&mut self, mask: u64) -> Result<u64, KernelErrorCode> {
        if mask == 0 || (mask & !self.signal_bitmap) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.pending |= mask;
        Ok(self.pending)
    }

    #[must_use]
    pub const fn poll(&self) -> u64 {
        self.pending
    }

    /// Atomically observe and clear the requested bits (returns the observed subset).
    pub fn wait_clear(&mut self, mask: u64) -> Result<u64, KernelErrorCode> {
        if mask == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let observed = self.pending & mask;
        if observed == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.pending &= !mask;
        Ok(observed)
    }

    pub fn cancel(&mut self, mask: u64) -> Result<(), KernelErrorCode> {
        if mask == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.pending &= !mask;
        Ok(())
    }
}
