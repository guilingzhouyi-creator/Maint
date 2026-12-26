//! Zero-heap Ring 1 on-demand session service activation coordinator (`SessionActivationTable`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).
//!
//! Strictly separated from `SystemProcManager` (Ring 1 system units) per `SERVICE_ACTIVATION.md`.

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;

use crate::session_activation_types::ActivationWaiter;
pub use crate::session_activation_types::{
    ACT_FLAG_ALLOW_SHARED, ACT_FLAG_PREVIEW_ONLY, ACT_FLAG_PRIVILEGED_UI, ActivationOutcome,
    ActivationRequest, CreateReqDedupKey, SessionInstanceKey, SessionInstanceRecord,
    SessionInstanceState, SessionLeaseHandle, SessionLeaseRecord,
};

/// Fixed-capacity, zero-heap Ring 1 session service activation & lease coordinator.
#[derive(Debug, Clone)]
pub struct SessionActivationTable<
    const INSTANCES: usize = 8,
    const LEASES: usize = 16,
    const WAITERS: usize = 8,
> {
    pub(crate) instances: [SessionInstanceRecord; INSTANCES],
    pub(crate) leases: [SessionLeaseRecord; LEASES],
    pub(crate) waiters: [ActivationWaiter; WAITERS],
    pub(crate) next_instance_gen: u32,
    pub(crate) next_lease_gen: u32,
}

impl<const INSTANCES: usize, const LEASES: usize, const WAITERS: usize> Default
    for SessionActivationTable<INSTANCES, LEASES, WAITERS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const INSTANCES: usize, const LEASES: usize, const WAITERS: usize>
    SessionActivationTable<INSTANCES, LEASES, WAITERS>
{
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        instances: [SessionInstanceRecord::EMPTY; INSTANCES],
        leases: [SessionLeaseRecord::EMPTY; LEASES],
        waiters: [ActivationWaiter::EMPTY; WAITERS],
        next_instance_gen: 0,
        next_lease_gen: 0,
    };

    /// Initialize an all-zero `.bss` table in-place.
    pub fn init_zeroed(&mut self) {
        self.next_instance_gen = 1;
        self.next_lease_gen = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            instances: [SessionInstanceRecord::EMPTY; INSTANCES],
            leases: [SessionLeaseRecord::EMPTY; LEASES],
            waiters: [ActivationWaiter::EMPTY; WAITERS],
            next_instance_gen: 1,
            next_lease_gen: 1,
        }
    }

    #[must_use]
    pub fn instance(&self, slot: usize) -> Option<&SessionInstanceRecord> {
        self.instances.get(slot)
    }

    #[must_use]
    pub fn lease(&self, slot: usize) -> Option<&SessionLeaseRecord> {
        self.leases.get(slot)
    }

    /// Count active leases held by `principal_id` across all live instances.
    #[must_use]
    pub fn principal_lease_count(&self, principal_id: u32) -> usize {
        let mut count = 0usize;
        for l in &self.leases {
            if l.active && l.principal_id == principal_id {
                count += 1;
            }
        }
        count
    }

    fn find_matching_instance(&self, key: &SessionInstanceKey) -> Option<usize> {
        for (idx, inst) in self.instances.iter().enumerate() {
            if matches!(
                inst.state,
                SessionInstanceState::Starting | SessionInstanceState::Ready
            ) && inst.key == *key
            {
                return Some(idx);
            }
        }
        None
    }

    fn check_dedup(
        &self,
        dedup: CreateReqDedupKey,
    ) -> Result<Option<ActivationOutcome>, KernelErrorCode> {
        for (idx, l) in self.leases.iter().enumerate() {
            if l.active
                && l.dedup.caller_channel_gen == dedup.caller_channel_gen
                && l.dedup.req_seq == dedup.req_seq
            {
                if l.dedup.canonical_args_hash != dedup.canonical_args_hash {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                return Ok(Some(ActivationOutcome::LeaseIssued {
                    lease: SessionLeaseHandle {
                        lease_slot: idx as u16,
                        instance_slot: l.instance_slot,
                        lease_gen: l.lease_gen,
                        instance_gen: l.instance_gen,
                    },
                    reused_instance: true,
                    deduplicated: true,
                }));
            }
        }
        for (idx, w) in self.waiters.iter().enumerate() {
            if w.active
                && w.dedup.caller_channel_gen == dedup.caller_channel_gen
                && w.dedup.req_seq == dedup.req_seq
            {
                if w.dedup.canonical_args_hash != dedup.canonical_args_hash {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                return Ok(Some(ActivationOutcome::WaiterQueued {
                    instance_slot: w.instance_slot,
                    instance_gen: w.instance_gen,
                    waiter_slot: idx as u16,
                    deduplicated: true,
                }));
            }
        }
        Ok(None)
    }

    fn alloc_lease(
        &mut self,
        inst_slot: usize,
        dedup: CreateReqDedupKey,
        principal_id: u32,
        allowed_ops_mask: u64,
        expires_tick: u64,
    ) -> Result<SessionLeaseHandle, KernelErrorCode> {
        let Some(lease_slot) = self.leases.iter().position(|l| !l.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let lease_gen = self.next_lease_gen;
        self.next_lease_gen = self
            .next_lease_gen
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let inst = &mut self.instances[inst_slot];
        inst.active_leases = inst.active_leases.saturating_add(1);
        inst.idle_deadline_tick = 0;
        inst.idle_gen = inst.idle_gen.saturating_add(1);
        self.leases[lease_slot] = SessionLeaseRecord {
            active: true,
            lease_gen,
            instance_slot: inst_slot as u16,
            instance_gen: inst.instance_gen,
            dedup,
            principal_id,
            allowed_ops_mask,
            expires_tick,
        };
        Ok(SessionLeaseHandle {
            lease_slot: lease_slot as u16,
            instance_slot: inst_slot as u16,
            lease_gen,
            instance_gen: inst.instance_gen,
        })
    }

    /// Validate, deduplicate, and either preview, queue on `Starting`, or issue a lease on `Ready`.
    pub fn request_activation(
        &mut self,
        req: &ActivationRequest,
    ) -> Result<ActivationOutcome, KernelErrorCode> {
        if !matches!(req.target_realm, ProcessRealm::UserApplication)
            || (req.flags & ACT_FLAG_PRIVILEGED_UI) != 0
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if req.dedup.caller_channel_gen == 0
            || req.dedup.req_seq == 0
            || req.instance_key.service_id == 0
            || req.instance_key.session_gen == 0
            || req.principal_id == 0
            || req.allowed_ops_mask == 0
            || req.lease_ttl_ticks == 0
            || req.idle_ttl_ticks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let wants_shared = req.instance_key.shared || (req.flags & ACT_FLAG_ALLOW_SHARED) != 0;
        if wants_shared && (!req.instance_key.shared || req.common_budget_pages == 0) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if (req.flags & ACT_FLAG_PREVIEW_ONLY) != 0 {
            let would_reuse = self.find_matching_instance(&req.instance_key).is_some();
            return Ok(ActivationOutcome::PreviewEligible { would_reuse });
        }
        if let Some(existing) = self.check_dedup(req.dedup)? {
            return Ok(existing);
        }

        if let Some(inst_slot) = self.find_matching_instance(&req.instance_key) {
            if self.instances[inst_slot].state == SessionInstanceState::Ready {
                let lease = self.alloc_lease(
                    inst_slot,
                    req.dedup,
                    req.principal_id,
                    req.allowed_ops_mask,
                    req.now_tick.saturating_add(req.lease_ttl_ticks),
                )?;
                return Ok(ActivationOutcome::LeaseIssued {
                    lease,
                    reused_instance: true,
                    deduplicated: false,
                });
            }
            return self.enqueue_waiter(inst_slot, req);
        }

        let Some(inst_slot) = self.instances.iter().position(|i| {
            matches!(
                i.state,
                SessionInstanceState::Absent | SessionInstanceState::Reaped
            )
        }) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let Some(waiter_slot) = self.waiters.iter().position(|w| !w.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let inst_gen = self.next_instance_gen;
        self.next_instance_gen = self
            .next_instance_gen
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.instances[inst_slot] = SessionInstanceRecord {
            state: SessionInstanceState::Starting,
            key: req.instance_key,
            instance_gen: inst_gen,
            idle_gen: 1,
            idle_deadline_tick: 0,
            idle_ttl_ticks: req.idle_ttl_ticks,
            active_leases: 0,
            inflight_calls: 0,
            waiter_count: 1,
        };
        self.waiters[waiter_slot] = ActivationWaiter {
            active: true,
            instance_slot: inst_slot as u16,
            instance_gen: inst_gen,
            dedup: req.dedup,
            principal_id: req.principal_id,
            allowed_ops_mask: req.allowed_ops_mask,
            lease_ttl_ticks: req.lease_ttl_ticks,
        };
        Ok(ActivationOutcome::WaiterQueued {
            instance_slot: inst_slot as u16,
            instance_gen: inst_gen,
            waiter_slot: waiter_slot as u16,
            deduplicated: false,
        })
    }

    fn enqueue_waiter(
        &mut self,
        inst_slot: usize,
        req: &ActivationRequest,
    ) -> Result<ActivationOutcome, KernelErrorCode> {
        let Some(waiter_slot) = self.waiters.iter().position(|w| !w.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let inst_gen = self.instances[inst_slot].instance_gen;
        self.instances[inst_slot].waiter_count =
            self.instances[inst_slot].waiter_count.saturating_add(1);
        self.waiters[waiter_slot] = ActivationWaiter {
            active: true,
            instance_slot: inst_slot as u16,
            instance_gen: inst_gen,
            dedup: req.dedup,
            principal_id: req.principal_id,
            allowed_ops_mask: req.allowed_ops_mask,
            lease_ttl_ticks: req.lease_ttl_ticks,
        };
        Ok(ActivationOutcome::WaiterQueued {
            instance_slot: inst_slot as u16,
            instance_gen: inst_gen,
            waiter_slot: waiter_slot as u16,
            deduplicated: false,
        })
    }

    /// Cancel one queued waiter; if it was the LAST waiter on a `Starting` instance, abort launch
    /// (`Starting -> Closing`) so any late ready notification is rejected!
    pub fn cancel_waiter(
        &mut self,
        waiter_slot: usize,
        expected_gen: u32,
    ) -> Result<bool, KernelErrorCode> {
        let Some(w) = self.waiters.get_mut(waiter_slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !w.active || w.instance_gen != expected_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let inst_slot = usize::from(w.instance_slot);
        w.active = false;
        let inst = &mut self.instances[inst_slot];
        inst.waiter_count = inst.waiter_count.saturating_sub(1);
        if inst.state == SessionInstanceState::Starting && inst.waiter_count == 0 {
            inst.state = SessionInstanceState::Closing;
            return Ok(true);
        }
        Ok(false)
    }

    /// Promote a `Starting` instance to `Ready` and atomically convert ALL queued waiters into
    /// active leases (`SERVICE_ACTIVATION.md §4.3` batch pre-check: zero partial mutation on short
    /// output slice, insufficient free lease slots, or generation exhaustion).
    pub fn mark_ready(
        &mut self,
        inst_slot: usize,
        expected_gen: u32,
        now_tick: u64,
        out_leases: &mut [SessionLeaseHandle],
    ) -> Result<usize, KernelErrorCode> {
        let Some(inst) = self.instances.get(inst_slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if inst.state != SessionInstanceState::Starting || inst.instance_gen != expected_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let mut needed = 0usize;
        for w in &self.waiters {
            if w.active
                && usize::from(w.instance_slot) == inst_slot
                && w.instance_gen == expected_gen
            {
                needed += 1;
            }
        }
        if needed > out_leases.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let free_leases = self.leases.iter().filter(|l| !l.active).count();
        if needed > free_leases {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if self.next_lease_gen.checked_add(needed as u32).is_none() {
            return Err(KernelErrorCode::CapRetired);
        }
        self.instances[inst_slot].state = SessionInstanceState::Ready;
        let mut issued = 0usize;
        for w_idx in 0..WAITERS {
            let w = self.waiters[w_idx];
            if w.active
                && usize::from(w.instance_slot) == inst_slot
                && w.instance_gen == expected_gen
            {
                self.waiters[w_idx].active = false;
                self.instances[inst_slot].waiter_count =
                    self.instances[inst_slot].waiter_count.saturating_sub(1);
                let lh = self.alloc_lease(
                    inst_slot,
                    w.dedup,
                    w.principal_id,
                    w.allowed_ops_mask,
                    now_tick.saturating_add(w.lease_ttl_ticks),
                )?;
                out_leases[issued] = lh;
                issued += 1;
            }
        }
        self.arm_idle_if_unused(inst_slot, now_tick);
        Ok(issued)
    }
}
