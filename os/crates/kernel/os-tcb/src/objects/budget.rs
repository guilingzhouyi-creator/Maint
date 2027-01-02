//! MCS `BudgetContext` (strictly conserved delegation + atomic reclaim) and `SchedulingContext`
//! (seL4 MCS time-budgeted scheduling with bounded IPC donation depth `<= 4`).

use os_abi::error::KernelErrorCode;
use os_abi::policy::BudgetContextDesc;

/// Maximum nested synchronous IPC scheduling-context donation depth.
pub const MAX_IPC_DONATION_DEPTH: u8 = 4;

/// Deterministic blast-radius budget context bound to a domain/TCB.
///
/// Conservation invariant per dimension (`targets`, `bytes`, `deletes`):
/// `consumed + delegated + unallocated == max`, where `remaining == unallocated`.
/// Deriving a child context atomically carves quota from the parent (`delegated += child_max`),
/// preventing sibling oversubscription; reclaiming refunds strictly unused quota once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetContext {
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub parent_id: u32,
    pub parent_generation: u32,
    pub epoch: u64,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub consumed_targets: u64,
    pub consumed_bytes: u64,
    pub consumed_deletes: u64,
    pub consumed_subprocesses: u32,
    pub delegated_targets: u64,
    pub delegated_bytes: u64,
    pub delegated_deletes: u64,
    pub revoked: bool,
    pub reclaimed: bool,
}

impl BudgetContext {
    pub fn from_desc(desc: &BudgetContextDesc) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        let budgets = Self {
            id: desc.id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            parent_id: desc.parent_id,
            parent_generation: desc.parent_generation,
            epoch: desc.epoch,
            max_targets: desc.max_targets,
            max_bytes: desc.max_bytes,
            max_deletes: desc.max_deletes,
            max_subprocesses: desc.max_subprocesses,
            consumed_targets: desc.consumed_targets,
            consumed_bytes: desc.consumed_bytes,
            consumed_deletes: desc.consumed_deletes,
            consumed_subprocesses: desc.consumed_subprocesses,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        };
        if budgets.consumed_subprocesses > 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if !budgets.is_conserved() {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(budgets)
    }

    /// True iff `consumed + delegated <= max` holds across all conserved dimensions without overflow.
    #[must_use]
    pub const fn is_conserved(&self) -> bool {
        let Some(t) = self.consumed_targets.checked_add(self.delegated_targets) else {
            return false;
        };
        let Some(b) = self.consumed_bytes.checked_add(self.delegated_bytes) else {
            return false;
        };
        let Some(d) = self.consumed_deletes.checked_add(self.delegated_deletes) else {
            return false;
        };
        t <= self.max_targets && b <= self.max_bytes && d <= self.max_deletes
    }

    #[must_use]
    pub const fn remaining_targets(&self) -> u64 {
        self.max_targets
            .saturating_sub(self.consumed_targets.saturating_add(self.delegated_targets))
    }

    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.max_bytes
            .saturating_sub(self.consumed_bytes.saturating_add(self.delegated_bytes))
    }

    #[must_use]
    pub const fn remaining_deletes(&self) -> u64 {
        self.max_deletes
            .saturating_sub(self.consumed_deletes.saturating_add(self.delegated_deletes))
    }

    /// Validate without mutating whether `charge` fits within remaining unallocated budget.
    pub const fn can_charge(
        &self,
        targets: u64,
        bytes: u64,
        deletes: u64,
        subprocesses: u32,
    ) -> Result<(), KernelErrorCode> {
        if self.revoked || self.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if subprocesses > 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(next_targets) = self.consumed_targets.checked_add(targets) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(next_bytes) = self.consumed_bytes.checked_add(bytes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(next_deletes) = self.consumed_deletes.checked_add(deletes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_targets) = next_targets.checked_add(self.delegated_targets) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_bytes) = next_bytes.checked_add(self.delegated_bytes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_deletes) = next_deletes.checked_add(self.delegated_deletes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        if total_targets > self.max_targets
            || total_bytes > self.max_bytes
            || total_deletes > self.max_deletes
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(())
    }

    /// Atomically pre-charge the authoritative `ChargeVector` before side effects.
    /// Zero-PTY is absolute: any subprocess charge is rejected for agent callers.
    pub fn charge(
        &mut self,
        targets: u64,
        bytes: u64,
        deletes: u64,
        subprocesses: u32,
    ) -> Result<(), KernelErrorCode> {
        self.can_charge(targets, bytes, deletes, subprocesses)?;
        self.consumed_targets += targets;
        self.consumed_bytes += bytes;
        self.consumed_deletes += deletes;
        Ok(())
    }

    /// Atomically carve a child budget context from the parent's unallocated remainder.
    /// Sibling children can never oversubscribe the parent's quota (`consumed + delegated <= max`).
    pub fn derive_child(
        &mut self,
        id: u32,
        generation: u32,
        child_targets: u64,
        child_bytes: u64,
        child_deletes: u64,
    ) -> Result<Self, KernelErrorCode> {
        if self.revoked || self.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if id == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if child_targets > self.remaining_targets()
            || child_bytes > self.remaining_bytes()
            || child_deletes > self.remaining_deletes()
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let next_del_targets = self
            .delegated_targets
            .checked_add(child_targets)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_del_bytes = self
            .delegated_bytes
            .checked_add(child_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_del_deletes = self
            .delegated_deletes
            .checked_add(child_deletes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        self.delegated_targets = next_del_targets;
        self.delegated_bytes = next_del_bytes;
        self.delegated_deletes = next_del_deletes;
        Ok(Self {
            id,
            generation,
            owner_domain_id: self.owner_domain_id,
            parent_id: self.id,
            parent_generation: self.generation,
            epoch: self.epoch,
            max_targets: child_targets,
            max_bytes: child_bytes,
            max_deletes: child_deletes,
            max_subprocesses: 0,
            consumed_targets: 0,
            consumed_bytes: 0,
            consumed_deletes: 0,
            consumed_subprocesses: 0,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        })
    }

    /// Atomically revoke and reclaim a direct child context exactly once, folding the child's
    /// consumed spend into the parent and returning strictly unused quota to parent remainder.
    pub fn reclaim_child(&mut self, child: &mut Self) -> Result<(), KernelErrorCode> {
        if child.parent_id != self.id || child.parent_generation != self.generation {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if child.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if child.delegated_targets != 0
            || child.delegated_bytes != 0
            || child.delegated_deletes != 0
        {
            // All grandchildren must be reclaimed before reclaiming an intermediate node.
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_del_targets = self
            .delegated_targets
            .checked_sub(child.max_targets)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_del_bytes = self
            .delegated_bytes
            .checked_sub(child.max_bytes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_del_deletes = self
            .delegated_deletes
            .checked_sub(child.max_deletes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_targets = self
            .consumed_targets
            .checked_add(child.consumed_targets)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_bytes = self
            .consumed_bytes
            .checked_add(child.consumed_bytes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_deletes = self
            .consumed_deletes
            .checked_add(child.consumed_deletes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        self.delegated_targets = next_del_targets;
        self.delegated_bytes = next_del_bytes;
        self.delegated_deletes = next_del_deletes;
        self.consumed_targets = next_cons_targets;
        self.consumed_bytes = next_cons_bytes;
        self.consumed_deletes = next_cons_deletes;
        child.revoked = true;
        child.reclaimed = true;
        Ok(())
    }

    /// Monotonic revocation: once revoked a context never becomes usable again.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

/// seL4 MCS-inspired periodic CPU scheduling context with bounded synchronous IPC donation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulingContext {
    pub id: u32,
    pub generation: u32,
    pub budget_ticks: u64,
    pub period_ticks: u64,
    pub remaining_ticks: u64,
    pub period_start_tick: u64,
    pub priority_ceiling: u8,
    pub donation_depth: u8,
    pub revoked: bool,
}

impl SchedulingContext {
    pub fn new(
        id: u32,
        generation: u32,
        budget_ticks: u64,
        period_ticks: u64,
        now_tick: u64,
        priority_ceiling: u8,
    ) -> Result<Self, KernelErrorCode> {
        if id == 0 || generation == 0 || budget_ticks == 0 || period_ticks < budget_ticks {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            id,
            generation,
            budget_ticks,
            period_ticks,
            remaining_ticks: budget_ticks,
            period_start_tick: now_tick,
            priority_ceiling,
            donation_depth: 0,
            revoked: false,
        })
    }

    /// Replenish budget when a full period has elapsed; never replenishes early or backward.
    pub fn refill_if_elapsed(&mut self, now_tick: u64) {
        if self.revoked || now_tick < self.period_start_tick {
            return;
        }
        let elapsed = now_tick - self.period_start_tick;
        if elapsed >= self.period_ticks {
            let periods = elapsed / self.period_ticks;
            self.period_start_tick = self
                .period_start_tick
                .saturating_add(periods.saturating_mul(self.period_ticks));
            self.remaining_ticks = self.budget_ticks;
        }
    }

    /// Charge execution ticks against the active period; returns `BudgetExhausted` on overrun.
    pub fn charge_ticks(&mut self, now_tick: u64, ticks: u64) -> Result<u64, KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        self.refill_if_elapsed(now_tick);
        let next = self
            .remaining_ticks
            .checked_sub(ticks)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        self.remaining_ticks = next;
        Ok(next)
    }

    /// Donate remaining scheduling budget across a synchronous IPC hop (`depth <= 4`).
    pub fn donate_to_server(&mut self) -> Result<u8, KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if self.remaining_ticks == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if self.donation_depth >= MAX_IPC_DONATION_DEPTH {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.donation_depth += 1;
        Ok(self.donation_depth)
    }

    /// Return a previously donated scheduling context when a server replies or faults.
    pub fn return_donation(&mut self) -> Result<u8, KernelErrorCode> {
        if self.donation_depth == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.donation_depth -= 1;
        Ok(self.donation_depth)
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
        self.remaining_ticks = 0;
    }
}

// ── Consolidated Submodule: `display_input` ─────────────────────────────────────
/// Ring 0 exclusive display surface & focus-generation-gated input router kernel objects
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod display_input {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::constants::{
        KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DISPLAY_SURFACE,
        KERN_OBJ_INPUT_QUEUE, UI_MAX_DIRTY_RECTS,
    };
    use os_abi::display_abi::{DirtyRect, DisplaySurfaceGrant, SurfaceCommitReq};
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::input_abi::{InputQueueGrant, KeyEvent};

    use crate::cspace::CapSpace;

    const EMPTY_GRANT: DisplaySurfaceGrant = DisplaySurfaceGrant {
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
        grants: [DisplaySurfaceGrant; N],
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

        pub fn bind_surface(
            &mut self,
            grant: DisplaySurfaceGrant,
        ) -> Result<usize, KernelErrorCode> {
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
            req: &SurfaceCommitReq,
        ) -> Result<(DisplaySurfaceGrant, usize), KernelErrorCode> {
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
                let clipped: DirtyRect = rect.clip(max_w, max_h);
                if !clipped.is_empty() {
                    valid_rects += 1;
                }
            }
            self.committed_frames[idx] = self.committed_frames[idx].saturating_add(1);
            self.committed_rects[idx] =
                self.committed_rects[idx].saturating_add(valid_rects as u64);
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
        grant: Option<InputQueueGrant>,
        queue: FixedRing<KeyEvent, Q>,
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
                queue: FixedRing::new_filled(KeyEvent::empty()),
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
            grant: InputQueueGrant,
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
        pub fn push_event(&mut self, mut ev: KeyEvent) -> Result<(), KernelErrorCode> {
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
            out: &mut [KeyEvent],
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
}

// ── Consolidated Submodule: `shm` ─────────────────────────────────────
/// SHM ring kernel binding wrapping the ABI `ShmRingHeader` poison/recovery state machine
/// with terminal `CLOSED` irreversibility and capability generation checks.
pub mod shm {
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
}
