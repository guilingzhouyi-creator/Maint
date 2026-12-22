//! Ring 0 exclusive display surface & focus-generation-gated input router kernel objects
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{
    KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DISPLAY_SURFACE,
    KERN_OBJ_INPUT_QUEUE, UI_MAX_DIRTY_RECTS,
};
use os_abi::display_abi::{DirtyRectV2, DisplaySurfaceGrantV2, SurfaceCommitReqV2};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::input_abi::{InputQueueGrantV2, KeyEventV2};

use crate::cspace::CapSpace;

const EMPTY_GRANT: DisplaySurfaceGrantV2 = DisplaySurfaceGrantV2 {
    magic: 0,
    abi_version: 0,
    pixel_format: 0,
    owner_domain_id: 0,
    surface_cap_slot: 0,
    surface_cap_gen: 0,
    revocation_epoch: 0,
    width: 0,
    height: 0,
    stride_pixels: 0,
    flags: 0,
    reserved0: 0,
    fb_virt_base: 0,
    fb_size_bytes: 0,
    reserved1: 0,
    crc32c: 0,
};

/// Exclusive Ring 0 display surface registry enforcing capability + owner + dirty-rect bounds
/// (SoA `active_mask + grants + counters`, `1 <= N <= 64`, `80 B/slot` vs `128 B` AoS).
#[derive(Debug, Clone)]
pub struct DisplaySurfaceTable<const N: usize = 4> {
    active_mask: u64,
    grants: [DisplaySurfaceGrantV2; N],
    committed_frames: [u64; N],
    committed_rects: [u64; N],
}

impl<const N: usize> Default for DisplaySurfaceTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DisplaySurfaceTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            active_mask: 0,
            grants: [EMPTY_GRANT; N],
            committed_frames: [0u64; N],
            committed_rects: [0u64; N],
        }
    }

    pub fn bind_surface(&mut self, grant: DisplaySurfaceGrantV2) -> Result<usize, KernelErrorCode> {
        grant.validate()?;
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.grants[i].surface_cap_slot == grant.surface_cap_slot {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.active_mask) & valid_mask_u64(N);
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        self.active_mask |= 1u64 << idx;
        self.grants[idx] = grant;
        self.committed_frames[idx] = 0;
        self.committed_rects[idx] = 0;
        Ok(idx)
    }

    /// Validate a batched dirty-rect commit against CNode capability rights and surface geometry.
    pub fn validate_and_record_commit<const CAPS: usize>(
        &mut self,
        cspace: &CapSpace<CAPS>,
        caller_domain_id: u32,
        req: &SurfaceCommitReqV2,
    ) -> Result<(DisplaySurfaceGrantV2, usize), KernelErrorCode> {
        let count = usize::from(req.rect_count);
        if count == 0 || count > UI_MAX_DIRTY_RECTS {
            return Err(KernelErrorCode::InvalidLength);
        }
        let _ = cspace.verify_hot_access(
            req.surface_cap_slot,
            req.surface_cap_gen,
            KERN_OBJ_DISPLAY_SURFACE,
            caller_domain_id,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_INVOKE,
        )?;
        let mut found = None;
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let g = &self.grants[i];
            if g.owner_domain_id == caller_domain_id
                && g.surface_cap_slot == req.surface_cap_slot
                && g.surface_cap_gen == req.surface_cap_gen
            {
                found = Some(i);
                break;
            }
        }
        let Some(idx) = found else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let grant = self.grants[idx];
        let max_w = grant.width.min(u32::from(u16::MAX)) as u16;
        let max_h = grant.height.min(u32::from(u16::MAX)) as u16;
        let mut valid_rects = 0usize;
        for rect in &req.rects[..count] {
            let clipped: DirtyRectV2 = rect.clip(max_w, max_h);
            if !clipped.is_empty() {
                valid_rects += 1;
            }
        }
        self.committed_frames[idx] = self.committed_frames[idx].saturating_add(1);
        self.committed_rects[idx] = self.committed_rects[idx].saturating_add(valid_rects as u64);
        Ok((grant, valid_rects))
    }

    pub fn revoke_by_owner(&mut self, owner_domain_id: u32) -> usize {
        let mut removed = 0usize;
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.grants[i].owner_domain_id == owner_domain_id {
                self.active_mask &= !(1u64 << i);
                self.grants[i] = EMPTY_GRANT;
                self.committed_frames[i] = 0;
                self.committed_rects[i] = 0;
                removed += 1;
            }
        }
        removed
    }

    #[must_use]
    pub fn total_committed_frames(&self) -> u64 {
        let mut total = 0u64;
        let mut m = self.active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            total = total.saturating_add(self.committed_frames[i]);
        }
        total
    }
}

/// Focus-generation-enforced Ring 0 input queue router (defends against focus stealing and
/// stale-Enter accidental approvals; memory blueprint D1 #102).
#[derive(Debug, Clone)]
pub struct InputFocusRouter<const Q: usize = 64> {
    grant: Option<InputQueueGrantV2>,
    queue: FixedRing<KeyEventV2, Q>,
    focus_generation: u64,
    focused_domain_id: u32,
    approval_modal_domain_id: Option<u32>,
    dropped_overflow: u64,
}

impl<const Q: usize> Default for InputFocusRouter<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> InputFocusRouter<Q> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grant: None,
            queue: FixedRing::new_filled(KeyEventV2::empty()),
            focus_generation: 1,
            focused_domain_id: 0,
            approval_modal_domain_id: None,
            dropped_overflow: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn focus_generation(&self) -> u64 {
        self.focus_generation
    }

    #[inline(always)]
    #[must_use]
    pub const fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    pub fn bind_queue(
        &mut self,
        grant: InputQueueGrantV2,
        initial_focus_domain: u32,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        self.grant = Some(grant);
        self.focused_domain_id = initial_focus_domain;
        Ok(())
    }

    /// Switch focus or activate/deactivate the trusted Approval Modal.
    /// ALWAYS increments `focus_generation` and flushes stale queued keystrokes!
    pub fn switch_focus(
        &mut self,
        new_domain_id: u32,
        is_approval_modal: bool,
    ) -> Result<u64, KernelErrorCode> {
        if new_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let next = self
            .focus_generation
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.focus_generation = next;
        if is_approval_modal {
            self.approval_modal_domain_id = Some(new_domain_id);
        } else {
            self.approval_modal_domain_id = None;
            self.focused_domain_id = new_domain_id;
        }
        // Flush stale keystrokes so an earlier Enter can NEVER leak into a newly focused surface.
        while self.queue.pop().is_some() {}
        Ok(next)
    }

    /// Enqueue a hardware-decoded event stamped with the live `focus_generation`.
    pub fn push_event(&mut self, mut ev: KeyEventV2) -> Result<(), KernelErrorCode> {
        ev.focus_generation = self.focus_generation;
        ev.validate()?;
        if self.queue.push(ev).is_err() {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            return Err(KernelErrorCode::Overrun);
        }
        Ok(())
    }

    /// Capability-gated poll for the currently focused domain (or trusted approval modal owner).
    pub fn poll_for_domain<const CAPS: usize>(
        &mut self,
        cspace: &CapSpace<CAPS>,
        caller_domain_id: u32,
        queue_cap_slot: u32,
        queue_cap_gen: u32,
        out: &mut [KeyEventV2],
    ) -> Result<(usize, u64), KernelErrorCode> {
        let _ = cspace.verify_hot_access(
            queue_cap_slot,
            queue_cap_gen,
            KERN_OBJ_INPUT_QUEUE,
            caller_domain_id,
            KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_INVOKE,
        )?;
        let active_target = self
            .approval_modal_domain_id
            .unwrap_or(self.focused_domain_id);
        if caller_domain_id != active_target {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut drained = 0usize;
        while drained < out.len() {
            let Some(ev) = self.queue.pop() else {
                break;
            };
            if ev.focus_generation == self.focus_generation {
                out[drained] = ev;
                drained += 1;
            }
        }
        Ok((drained, self.focus_generation))
    }
}
