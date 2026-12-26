//! Lease release/renewal, `(instance_gen, idle_gen)` drain timers, scope-narrowing eviction
//! (`SERVICE_ACTIVATION.md §4.1`), reaping, and session logout for [`SessionActivationTable`].

use os_abi::error::KernelErrorCode;

use crate::session_activation::SessionActivationTable;
use crate::session_activation_types::{SessionInstanceState, SessionLeaseHandle};

impl<const INSTANCES: usize, const LEASES: usize, const WAITERS: usize>
    SessionActivationTable<INSTANCES, LEASES, WAITERS>
{
    /// Idempotent single-release per `(lease_slot, lease_gen)`; arms idle timer when last lease drops.
    pub fn release_lease(
        &mut self,
        handle: SessionLeaseHandle,
        now_tick: u64,
    ) -> Result<u32, KernelErrorCode> {
        let idx = usize::from(handle.lease_slot);
        let Some(l) = self.leases.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !l.active || l.lease_gen != handle.lease_gen || l.instance_gen != handle.instance_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let inst_slot = usize::from(l.instance_slot);
        l.active = false;
        let inst = &mut self.instances[inst_slot];
        inst.active_leases = inst.active_leases.saturating_sub(1);
        self.arm_idle_if_unused(inst_slot, now_tick);
        Ok(self.instances[inst_slot].idle_gen)
    }

    /// Renew an active lease before expiration, invalidating any pending idle timer generation.
    pub fn renew_lease(
        &mut self,
        handle: SessionLeaseHandle,
        extra_ttl_ticks: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if extra_ttl_ticks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.lease_slot);
        let Some(l) = self.leases.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !l.active || l.lease_gen != handle.lease_gen || l.instance_gen != handle.instance_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let inst_slot = usize::from(l.instance_slot);
        if self.instances[inst_slot].state != SessionInstanceState::Ready {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let new_exp = now_tick.saturating_add(extra_ttl_ticks);
        l.expires_tick = new_exp;
        self.instances[inst_slot].idle_deadline_tick = 0;
        self.instances[inst_slot].idle_gen = self.instances[inst_slot].idle_gen.saturating_add(1);
        Ok(new_exp)
    }

    pub(crate) fn arm_idle_if_unused(&mut self, inst_slot: usize, now_tick: u64) {
        let inst = &mut self.instances[inst_slot];
        if inst.state == SessionInstanceState::Ready
            && inst.active_leases == 0
            && inst.inflight_calls == 0
            && inst.waiter_count == 0
        {
            inst.idle_gen = inst.idle_gen.saturating_add(1);
            inst.idle_deadline_tick = now_tick.saturating_add(inst.idle_ttl_ticks);
        }
    }

    /// Fire an idle drain timer strictly matching `(inst_slot, instance_gen, idle_gen)`.
    pub fn fire_idle_timer(
        &mut self,
        inst_slot: usize,
        expected_instance_gen: u32,
        expected_idle_gen: u32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(inst) = self.instances.get_mut(inst_slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if inst.state != SessionInstanceState::Ready
            || inst.instance_gen != expected_instance_gen
            || inst.idle_gen != expected_idle_gen
            || inst.active_leases > 0
            || inst.inflight_calls > 0
            || inst.idle_deadline_tick == 0
            || now_tick < inst.idle_deadline_tick
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        inst.state = SessionInstanceState::Closing;
        Ok(())
    }

    /// Handle scope narrowing (`SERVICE_ACTIVATION.md §4.1`): revokes `principal_id`'s leases and,
    /// when `shared_data_tainted` is true, immediately evicts the shared generation (`Closing`).
    pub fn narrow_principal_scope(
        &mut self,
        inst_slot: usize,
        expected_gen: u32,
        principal_id: u32,
        shared_data_tainted: bool,
        now_tick: u64,
    ) -> Result<usize, KernelErrorCode> {
        let Some(inst) = self.instances.get(inst_slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if inst.instance_gen != expected_gen || inst.state != SessionInstanceState::Ready {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let mut revoked = 0usize;
        for l in &mut self.leases {
            if l.active
                && usize::from(l.instance_slot) == inst_slot
                && l.instance_gen == expected_gen
                && (shared_data_tainted || l.principal_id == principal_id)
            {
                l.active = false;
                revoked += 1;
            }
        }
        let inst = &mut self.instances[inst_slot];
        inst.active_leases = inst.active_leases.saturating_sub(revoked as u16);
        if shared_data_tainted {
            inst.state = SessionInstanceState::Closing;
        } else {
            self.arm_idle_if_unused(inst_slot, now_tick);
        }
        Ok(revoked)
    }

    /// Complete physical teardown (`Closing -> Reaped`) or quarantine on teardown failure.
    pub fn complete_reap(
        &mut self,
        inst_slot: usize,
        expected_gen: u32,
        teardown_ok: bool,
    ) -> Result<SessionInstanceState, KernelErrorCode> {
        let Some(inst) = self.instances.get_mut(inst_slot) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if inst.instance_gen != expected_gen || inst.state != SessionInstanceState::Closing {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        inst.state = if teardown_ok {
            SessionInstanceState::Reaped
        } else {
            SessionInstanceState::Quarantined
        };
        Ok(inst.state)
    }

    /// Count live (`Starting` or `Ready`) instances and active leases across the table.
    #[must_use]
    pub fn active_counts(&self) -> (u32, u32) {
        let mut insts = 0u32;
        for inst in &self.instances {
            if matches!(
                inst.state,
                SessionInstanceState::Starting | SessionInstanceState::Ready
            ) {
                insts = insts.saturating_add(1);
            }
        }
        let mut leases = 0u32;
        for l in &self.leases {
            if l.active {
                leases = leases.saturating_add(1);
            }
        }
        (insts, leases)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn clear_slot_leases_waiters(&mut self, idx: usize) {
        for l in &mut self.leases {
            if l.active && usize::from(l.instance_slot) == idx {
                l.active = false;
            }
        }
        for w in &mut self.waiters {
            if w.active && usize::from(w.instance_slot) == idx {
                w.active = false;
            }
        }
    }

    /// Release all leases held by `(owner_key, owner_gen)` (when `owner_gen != 0`, requires matching
    /// `workspace_gen` so a recycled PID cannot clobber a newer generation's activation slot).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn release_and_reap_by_owner_gen(
        &mut self,
        owner_key: u32,
        owner_gen: u32,
        teardown_ok: bool,
    ) -> u32 {
        let mut reaped = 0u32;
        for idx in 0..INSTANCES {
            let inst = &mut self.instances[idx];
            if inst.key.isolation_owner_or_group == owner_key
                && (owner_gen == 0 || inst.key.workspace_gen == owner_gen)
                && matches!(
                    inst.state,
                    SessionInstanceState::Starting
                        | SessionInstanceState::Ready
                        | SessionInstanceState::Closing
                )
            {
                inst.active_leases = 0;
                inst.waiter_count = 0;
                inst.state = if teardown_ok {
                    SessionInstanceState::Reaped
                } else {
                    SessionInstanceState::Quarantined
                };
                self.clear_slot_leases_waiters(idx);
                reaped = reaped.saturating_add(1);
            }
        }
        reaped
    }

    /// Release all leases held by `owner_key` and transition any matching instance to `Reaped`/`Quarantined`.
    #[inline]
    pub fn release_and_reap_by_owner(&mut self, owner_key: u32, teardown_ok: bool) -> u32 {
        self.release_and_reap_by_owner_gen(owner_key, 0, teardown_ok)
    }

    /// Register and immediately activate a spawned `UserApplication` client directly into `Ready`
    /// with one active lease (compact Ring 1 fast-path equivalent to `request_activation` + `mark_ready`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn activate_spawned_client(
        &mut self,
        image_id: u16,
        pid: u16,
        instance_gen: u32,
        session_id: u32,
        rights_mask: u32,
        now_tick: u64,
    ) -> bool {
        let Some(inst_slot) = self.instances.iter().position(|i| {
            matches!(
                i.state,
                SessionInstanceState::Absent | SessionInstanceState::Reaped
            )
        }) else {
            return false;
        };
        let Some(lease_slot) = self.leases.iter().position(|l| !l.active) else {
            return false;
        };
        let Some(next_ig) = self.next_instance_gen.checked_add(1) else {
            return false;
        };
        let Some(next_lg) = self.next_lease_gen.checked_add(1) else {
            return false;
        };
        let ig = self.next_instance_gen;
        let lg = self.next_lease_gen;
        self.next_instance_gen = next_ig;
        self.next_lease_gen = next_lg;
        let inst = &mut self.instances[inst_slot];
        inst.state = SessionInstanceState::Ready;
        inst.key.service_id = u32::from(image_id).max(1);
        inst.key.image_sha256_prefix = u64::from(image_id);
        inst.key.session_gen = session_id.max(1);
        inst.key.workspace_gen = instance_gen.max(1);
        inst.key.scope_hash = u64::from(rights_mask);
        inst.key.policy_epoch = 1;
        inst.key.isolation_owner_or_group = u32::from(pid);
        inst.key.shared = false;
        inst.instance_gen = ig;
        inst.idle_gen = 2;
        inst.idle_deadline_tick = 0;
        inst.idle_ttl_ticks = 30_000;
        inst.active_leases = 1;
        inst.inflight_calls = 0;
        inst.waiter_count = 0;
        let lease = &mut self.leases[lease_slot];
        lease.active = true;
        lease.lease_gen = lg;
        lease.instance_slot = inst_slot as u16;
        lease.instance_gen = ig;
        lease.dedup.caller_channel_gen = instance_gen.max(1);
        lease.dedup.req_seq = u32::from(pid).max(1);
        lease.dedup.canonical_args_hash = u64::from(image_id);
        lease.principal_id = u32::from(pid).max(1);
        lease.allowed_ops_mask = u64::from(rights_mask.max(1));
        lease.expires_tick = now_tick.saturating_add(60_000);
        true
    }

    /// Explicit session logout: revoke all leases/waiters in `session_gen` and close its instances.
    pub fn logout_session(&mut self, session_gen: u32) -> usize {
        let mut closed = 0usize;
        for idx in 0..INSTANCES {
            let inst = &mut self.instances[idx];
            if inst.key.session_gen == session_gen
                && matches!(
                    inst.state,
                    SessionInstanceState::Starting | SessionInstanceState::Ready
                )
            {
                inst.state = SessionInstanceState::Closing;
                inst.active_leases = 0;
                inst.waiter_count = 0;
                closed += 1;
                self.clear_slot_leases_waiters(idx);
            }
        }
        closed
    }
}
