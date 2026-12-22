//! Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`).

use crate::bitset_pool::valid_mask_u64;
use crate::error::KernelErrorCode;

/// Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`, `1 <= N <= 64`).
#[derive(Debug, Clone)]
pub struct FocusLeaseTable<const N: usize = 16> {
    human_focused_window: Option<u32>,
    occupied_mask: u64,
    object_ids: [u64; N],
    agent_ids: [u32; N],
}

impl<const N: usize> Default for FocusLeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FocusLeaseTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            human_focused_window: None,
            occupied_mask: 0,
            object_ids: [0u64; N],
            agent_ids: [0u32; N],
        }
    }

    pub fn set_human_focus(&mut self, window_id: u32) {
        self.human_focused_window = Some(window_id);
    }

    #[must_use]
    pub const fn human_focused_window(&self) -> Option<u32> {
        self.human_focused_window
    }

    pub fn acquire_background_agent_edit(
        &mut self,
        agent_id: u32,
        object_id: u64,
    ) -> Result<(), KernelErrorCode> {
        if agent_id == 0 || object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.object_ids[i] == object_id {
                if self.agent_ids[i] != agent_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                return Ok(());
            }
        }
        let free = (!self.occupied_mask) & valid_mask_u64(N);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let slot = free.trailing_zeros() as usize;
        self.occupied_mask |= 1u64 << slot;
        self.object_ids[slot] = object_id;
        self.agent_ids[slot] = agent_id;
        Ok(())
    }

    pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
        let mut m = self.occupied_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.object_ids[i] == object_id && self.agent_ids[i] == agent_id {
                self.occupied_mask &= !(1u64 << i);
                self.object_ids[i] = 0;
                self.agent_ids[i] = 0;
                return;
            }
        }
    }
}
