//! Generic 5-step Single-Writer Runtime Cutover State Machine (`SingleWriterCutoverFsm`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, `.bss`-safe (`const ZERO`):
//! Enforces `SERVICE_OWNERSHIP.md` anti-split-brain invariants for transferring runtime commit
//! authority from co-located `SYSD.ELF` to an isolated Ring 1 `SystemDaemon` (`LOGD`, `STORAGED`,
//! `COMPD`):
//! 1. `Preflight`: verify isolated daemon slot/PID/generation and strict monotonic `new_gen > old_gen`.
//! 2. `Frozen`: drain & classify all in-flight old-writer work (`inflight_unknown == 0`).
//! 3. `Revoking`: revoke old writer capabilities/channels/mappings/devices (`required_revoke_mask`).
//! 4. `Publishing`: activate `new_write_gen` on daemon, verify live operation + independent readback.
//! 5. `ActiveNewWriter`: sole active writer (`old_write_gen` permanently rejected).
//!
//! Faults before revoke may cancel cleanly to `CoLocatedOldWriter`; faults after revoke or publish
//! enter `ForwardRecovery` and NEVER roll back over new-generation facts.

use os_abi::error::KernelErrorCode;

/// Revocation confirmation bitmask flags for Step 3 (`Revoking`).
pub const REVOKE_BIT_CAP: u8 = 1 << 0;
pub const REVOKE_BIT_CHANNEL: u8 = 1 << 1;
pub const REVOKE_BIT_MAPPING: u8 = 1 << 2;
pub const REVOKE_BIT_DEVICE: u8 = 1 << 3;

/// Required revocation confirmation bitmask for `LOGD.ELF` (logical log sink + channel).
pub const REVOKE_MASK_LOGD: u8 = REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL;
/// Required revocation confirmation bitmask for `STORAGED.ELF` (full cap + channel + map + DMA).
pub const REVOKE_MASK_STORAGED: u8 =
    REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL | REVOKE_BIT_MAPPING | REVOKE_BIT_DEVICE;
/// Required revocation confirmation bitmask for `COMPD.ELF` (cap + channel + surface mapping).
pub const REVOKE_MASK_COMPD: u8 = REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL | REVOKE_BIT_MAPPING;
/// Required revocation confirmation bitmask for `DEVMGRD.ELF` (device tree cap + channel).
pub const REVOKE_MASK_DEVMGRD: u8 = REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL;
/// Required revocation confirmation bitmask for `FONTD.ELF` (read-only asset cap + channel).
pub const REVOKE_MASK_FONTD: u8 = REVOKE_BIT_CAP | REVOKE_BIT_CHANNEL;

/// Target isolated Ring 1 service daemon kind governed by [`SingleWriterCutoverFsm`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverServiceKind {
    Logd = 1,
    Storaged = 2,
    Compd = 3,
    Devmgrd = 4,
    Fontd = 5,
}

impl CutoverServiceKind {
    #[inline]
    #[must_use]
    pub const fn required_revoke_mask(self) -> u8 {
        match self {
            Self::Logd => REVOKE_MASK_LOGD,
            Self::Storaged => REVOKE_MASK_STORAGED,
            Self::Compd => REVOKE_MASK_COMPD,
            Self::Devmgrd => REVOKE_MASK_DEVMGRD,
            Self::Fontd => REVOKE_MASK_FONTD,
        }
    }
}

/// Authoritative 5-step single-writer cutover lifecycle state.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverState {
    CoLocatedOldWriter = 0,
    Preflight = 1,
    Frozen = 2,
    Revoking = 3,
    Publishing = 4,
    ActiveNewWriter = 5,
    Quarantined = 6,
    ForwardRecovery = 7,
}

/// Zero-heap, `.bss`-safe single-writer ownership cutover state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleWriterCutoverFsm {
    pub service_kind: u8,
    pub state: CutoverState,
    pub required_revoke_mask: u8,
    pub revoke_confirmed_mask: u8,
    pub old_writer_revoked: bool,
    pub live_op_verified: bool,
    pub readback_verified: bool,
    pub reserved0: u8,
    pub daemon_slot: u16,
    pub daemon_pid: u16,
    pub daemon_gen: u32,
    pub old_write_gen: u32,
    pub new_write_gen: u32,
    pub last_accepted_seq: u32,
    pub inflight_committed: u32,
    pub inflight_rejected: u32,
    pub inflight_unknown: u32,
    pub dropped_records: u32,
    pub fault_count: u32,
}

impl Default for SingleWriterCutoverFsm {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl SingleWriterCutoverFsm {
    /// All-zero `.bss`-compatible constructor (`CoLocatedOldWriter` with `old_write_gen = 0`).
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            service_kind: 0,
            state: CutoverState::CoLocatedOldWriter,
            required_revoke_mask: 0,
            revoke_confirmed_mask: 0,
            old_writer_revoked: false,
            live_op_verified: false,
            readback_verified: false,
            reserved0: 0,
            daemon_slot: 0,
            daemon_pid: 0,
            daemon_gen: 0,
            old_write_gen: 0,
            new_write_gen: 0,
            last_accepted_seq: 0,
            inflight_committed: 0,
            inflight_rejected: 0,
            inflight_unknown: 0,
            dropped_records: 0,
            fault_count: 0,
        }
    }

    /// Initialize for `service` in `CoLocatedOldWriter` state at generation `old_write_gen >= 1`.
    #[must_use]
    pub const fn new_for(service: CutoverServiceKind, old_write_gen: u32) -> Self {
        Self {
            service_kind: service as u8,
            required_revoke_mask: service.required_revoke_mask(),
            old_write_gen,
            ..Self::new_zero()
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_active_new_writer(&self) -> bool {
        matches!(self.state, CutoverState::ActiveNewWriter)
    }

    #[inline]
    #[must_use]
    pub const fn can_old_writer_commit(&self) -> bool {
        !self.old_writer_revoked
            && matches!(
                self.state,
                CutoverState::CoLocatedOldWriter | CutoverState::Preflight
            )
    }

    #[inline]
    #[must_use]
    pub const fn can_new_writer_commit(&self) -> bool {
        self.old_writer_revoked
            && (self.revoke_confirmed_mask & self.required_revoke_mask) == self.required_revoke_mask
            && self.new_write_gen > self.old_write_gen
            && matches!(
                self.state,
                CutoverState::Publishing | CutoverState::ActiveNewWriter
            )
    }

    /// Step 1 (`Preflight`): bind target daemon slot/PID/gen and strict monotonic `new_write_gen`.
    pub fn begin_preflight(
        &mut self,
        service: CutoverServiceKind,
        daemon_slot: u16,
        daemon_pid: u16,
        daemon_gen: u32,
        old_write_gen: u32,
        new_write_gen: u32,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(self.state, CutoverState::CoLocatedOldWriter) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if daemon_slot == 0 || daemon_pid == 0 || daemon_gen == 0 || old_write_gen == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if new_write_gen <= old_write_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.service_kind = service as u8;
        self.required_revoke_mask = service.required_revoke_mask();
        self.revoke_confirmed_mask = 0;
        self.old_writer_revoked = false;
        self.live_op_verified = false;
        self.readback_verified = false;
        self.daemon_slot = daemon_slot;
        self.daemon_pid = daemon_pid;
        self.daemon_gen = daemon_gen;
        self.old_write_gen = old_write_gen;
        self.new_write_gen = new_write_gen;
        self.state = CutoverState::Preflight;
        Ok(())
    }

    /// Step 2 (`Frozen`): freeze old-writer intake and require every in-flight op to be resolved.
    pub fn freeze_old_writer(
        &mut self,
        last_seq: u32,
        inflight_committed: u32,
        inflight_rejected: u32,
        inflight_unknown: u32,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(self.state, CutoverState::Preflight) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.inflight_committed = inflight_committed;
        self.inflight_rejected = inflight_rejected;
        self.inflight_unknown = inflight_unknown;
        if inflight_unknown != 0 {
            return Err(KernelErrorCode::Busy);
        }
        if last_seq > self.last_accepted_seq {
            self.last_accepted_seq = last_seq;
        }
        self.state = CutoverState::Frozen;
        Ok(())
    }

    /// Step 3a (`Revoking`): irreversibly mark old writer revoked before tearing down handles.
    pub fn begin_revoke(&mut self) -> Result<(), KernelErrorCode> {
        if !matches!(self.state, CutoverState::Frozen) || self.inflight_unknown != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.old_writer_revoked = true;
        self.revoke_confirmed_mask = 0;
        self.state = CutoverState::Revoking;
        Ok(())
    }

    /// Step 3b (`Revoking`): record hardware/kernel revocation confirmation bits.
    /// Returns `true` once all required bits for this service kind are confirmed.
    pub fn confirm_revoke_bits(&mut self, bits: u8) -> Result<bool, KernelErrorCode> {
        if !matches!(self.state, CutoverState::Revoking) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.revoke_confirmed_mask |= bits;
        Ok((self.revoke_confirmed_mask & self.required_revoke_mask) == self.required_revoke_mask)
    }

    /// Step 4a (`Publishing`): refuse activation unless every required revocation bit is confirmed.
    pub fn begin_publish(&mut self) -> Result<u32, KernelErrorCode> {
        if !matches!(self.state, CutoverState::Revoking) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if !self.old_writer_revoked
            || (self.revoke_confirmed_mask & self.required_revoke_mask) != self.required_revoke_mask
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.live_op_verified = false;
        self.readback_verified = false;
        self.state = CutoverState::Publishing;
        Ok(self.new_write_gen)
    }

    /// Compact Step 2 -> 3a -> 3b -> 4a sequence when all old-writer ops are already drained.
    pub fn advance_freeze_revoke_publish(
        &mut self,
        last_seq: u32,
        revoke_bits: u8,
    ) -> Result<u32, KernelErrorCode> {
        self.freeze_old_writer(last_seq, last_seq, 0, 0)?;
        self.begin_revoke()?;
        let _ = self.confirm_revoke_bits(revoke_bits)?;
        self.begin_publish()
    }

    /// Step 4b (`Publishing`): record verification of one real live operation on `new_write_gen`.
    pub fn record_live_op_verified(
        &mut self,
        write_gen: u32,
        req_seq: u32,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(self.state, CutoverState::Publishing) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if write_gen != self.new_write_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if req_seq == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if req_seq > self.last_accepted_seq {
            self.last_accepted_seq = req_seq;
        }
        self.live_op_verified = true;
        Ok(())
    }

    /// Step 4c (`Publishing`): record independent readback verification on `new_write_gen`.
    pub fn record_readback_verified(&mut self, write_gen: u32) -> Result<(), KernelErrorCode> {
        if !matches!(self.state, CutoverState::Publishing) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if write_gen != self.new_write_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.readback_verified = true;
        Ok(())
    }

    /// Step 5 (`ActiveNewWriter`): complete cutover only after both live op and readback pass.
    pub fn commit_active(&mut self) -> Result<u32, KernelErrorCode> {
        if !matches!(self.state, CutoverState::Publishing) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if !self.live_op_verified || !self.readback_verified || !self.can_new_writer_commit() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.state = CutoverState::ActiveNewWriter;
        Ok(self.new_write_gen)
    }

    /// Compact Step 4b -> 4c -> 5 sequence after live write + independent readback succeed.
    pub fn complete_publish(
        &mut self,
        write_gen: u32,
        req_seq: u32,
    ) -> Result<u32, KernelErrorCode> {
        self.record_live_op_verified(write_gen, req_seq)?;
        self.record_readback_verified(write_gen)?;
        self.commit_active()
    }

    /// Step 5-alt (clean abort strictly BEFORE revoke): return safely to `CoLocatedOldWriter`.
    pub fn abort_before_revoke(&mut self) -> Result<(), KernelErrorCode> {
        if self.old_writer_revoked
            || !matches!(self.state, CutoverState::Preflight | CutoverState::Frozen)
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.daemon_slot = 0;
        self.daemon_pid = 0;
        self.daemon_gen = 0;
        self.new_write_gen = 0;
        self.revoke_confirmed_mask = 0;
        self.state = CutoverState::CoLocatedOldWriter;
        Ok(())
    }

    /// Record a daemon crash/timeout/corruption fault with fail-closed non-rollback semantics.
    pub fn record_fault(&mut self) -> CutoverState {
        self.fault_count = self.fault_count.saturating_add(1);
        self.state = if self.old_writer_revoked
            || matches!(
                self.state,
                CutoverState::Revoking
                    | CutoverState::Publishing
                    | CutoverState::ActiveNewWriter
                    | CutoverState::ForwardRecovery
            ) {
            CutoverState::ForwardRecovery
        } else {
            CutoverState::Quarantined
        };
        self.state
    }

    /// Validate whether a write stamped with `write_gen` is authorized in the current state.
    pub const fn validate_write_gen(&self, write_gen: u32) -> Result<(), KernelErrorCode> {
        match self.state {
            CutoverState::CoLocatedOldWriter | CutoverState::Preflight => {
                if !self.old_writer_revoked && write_gen != 0 && write_gen == self.old_write_gen {
                    Ok(())
                } else {
                    Err(KernelErrorCode::InvalidGeneration)
                }
            }
            CutoverState::Publishing | CutoverState::ActiveNewWriter => {
                if self.can_new_writer_commit() && write_gen == self.new_write_gen {
                    Ok(())
                } else {
                    Err(KernelErrorCode::InvalidGeneration)
                }
            }
            CutoverState::Frozen
            | CutoverState::Revoking
            | CutoverState::Quarantined
            | CutoverState::ForwardRecovery => Err(KernelErrorCode::Suspended),
        }
    }

    /// Account for a non-blocking diagnostic drop while `LOGD` is in `ForwardRecovery`.
    #[inline]
    pub fn record_dropped(&mut self) {
        self.dropped_records = self.dropped_records.saturating_add(1);
    }
}

// ── Consolidated Submodule: `session_activation_drain` ─────────────────────────────────────
/// Lease release/renewal, `(instance_gen, idle_gen)` drain timers, scope-narrowing eviction
/// (`SERVICE_ACTIVATION.md §4.1`), reaping, and session logout for [`SessionActivationTable`].
pub(super) mod session_activation_drain {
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
            if !l.active || l.lease_gen != handle.lease_gen || l.instance_gen != handle.instance_gen
            {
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
            if !l.active || l.lease_gen != handle.lease_gen || l.instance_gen != handle.instance_gen
            {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let inst_slot = usize::from(l.instance_slot);
            if self.instances[inst_slot].state != SessionInstanceState::Ready {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let new_exp = now_tick.saturating_add(extra_ttl_ticks);
            l.expires_tick = new_exp;
            self.instances[inst_slot].idle_deadline_tick = 0;
            self.instances[inst_slot].idle_gen = self.instances[inst_slot].idle_gen.wrapping_add(1);
            Ok(new_exp)
        }

        pub(crate) fn arm_idle_if_unused(&mut self, inst_slot: usize, now_tick: u64) {
            let inst = &mut self.instances[inst_slot];
            if inst.state == SessionInstanceState::Ready
                && inst.active_leases == 0
                && inst.inflight_calls == 0
                && inst.waiter_count == 0
            {
                inst.idle_gen = inst.idle_gen.wrapping_add(1);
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
                    insts = insts.wrapping_add(1);
                }
            }
            let mut leases = 0u32;
            for l in &self.leases {
                if l.active {
                    leases = leases.wrapping_add(1);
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
                    reaped = reaped.wrapping_add(1);
                }
            }
            reaped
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
}
