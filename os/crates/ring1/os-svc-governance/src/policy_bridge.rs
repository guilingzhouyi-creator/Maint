//! Policy compilation and monotonic anti-downgrade lowering from `maint-governance-core`
//! (`SecurityGovernanceProfileV4`) to fixed-width sealed Ring 0 `StaticPolicyDesc`.

#[cfg(feature = "alloc-bridge")]
mod bridge_impl {
    use alloc::format;
    use alloc::vec::Vec;

    use maint_governance_core::{
        AccessTier, CompiledGovernancePolicy, GovernanceCompileViolation, GovernancePolicyCompiler,
        PolicyChangeVerdict, PrincipalKind, SecurityGovernanceProfileV4, check_anti_downgrade,
    };
    use os_abi::constants::{
        KERN_MAX_BUDGET_DEPTH, SVC_MAX_POLICY_BINDINGS, SVC_MAX_POLICY_CEILINGS,
        SVC_MAX_POLICY_PREFIXES, SVC_POLICY_ID_BYTES, SVC_PRINCIPAL_AI_AGENT,
        SVC_PRINCIPAL_DAEMON_SYS, SVC_PRINCIPAL_DAEMON_USER, SVC_PRINCIPAL_HUMAN_CLI,
        SVC_PRINCIPAL_KERNEL_SERVICE, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
        SVC_TIER_T2_ELEVATED,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
    use os_abi::policy_desc::StaticPolicyDesc;
    use os_abi::uri::CanonicalUri;

    /// Centralized schema field labels reported in `GovernanceBridgeError::CapacityExceeded`.
    pub const POLICY_FIELD_PROTECTED_URI_PREFIXES: &str = "protected_uri_prefixes";
    pub const POLICY_FIELD_ALLOWED_MUTATION_URI_PREFIXES: &str = "allowed_mutation_uri_prefixes";
    pub const POLICY_FIELD_PRINCIPAL_CEILINGS: &str = "principal_ceilings";
    pub const POLICY_FIELD_NAMESPACE_BINDINGS: &str = "namespace_bindings";

    /// Typed errors emitted when lowering a Ring 1 governance profile into a Ring 0 descriptor.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GovernanceBridgeError {
        CompileViolations(Vec<GovernanceCompileViolation>),
        CapacityExceeded(&'static str),
        InvalidField(KernelErrorCode),
    }

    const fn map_principal_kind(kind: PrincipalKind) -> u8 {
        match kind {
            PrincipalKind::HumanCli => SVC_PRINCIPAL_HUMAN_CLI,
            PrincipalKind::DaemonUser => SVC_PRINCIPAL_DAEMON_USER,
            PrincipalKind::DaemonSys => SVC_PRINCIPAL_DAEMON_SYS,
            PrincipalKind::KernelService => SVC_PRINCIPAL_KERNEL_SERVICE,
            _ => SVC_PRINCIPAL_AI_AGENT,
        }
    }

    const fn map_access_tier(tier: AccessTier) -> u8 {
        match tier {
            AccessTier::ReadOnly => SVC_TIER_T0_READ_ONLY,
            AccessTier::ReversibleLocal => SVC_TIER_T1_REVERSIBLE,
            AccessTier::ElevatedSystem | AccessTier::ElevatedBatch => SVC_TIER_T2_ELEVATED,
        }
    }

    fn to_static_prefix(raw: &str) -> Result<StaticUriPrefix, GovernanceBridgeError> {
        let canonical = CanonicalUri::from_raw(raw).map_err(GovernanceBridgeError::InvalidField)?;
        StaticUriPrefix::from_canonical(&canonical).map_err(GovernanceBridgeError::InvalidField)
    }

    fn to_provider_scheme(raw_domain: &str) -> Result<StaticUriPrefix, GovernanceBridgeError> {
        let trimmed = raw_domain.trim();
        if trimmed.ends_with("://") {
            to_static_prefix(trimmed)
        } else {
            let formatted = format!("{trimmed}://");
            to_static_prefix(&formatted)
        }
    }

    fn lower_profile_to_desc(
        profile: &SecurityGovernanceProfileV4,
    ) -> Result<StaticPolicyDesc, GovernanceBridgeError> {
        if profile.protected_uri_prefixes.len() > SVC_MAX_POLICY_PREFIXES {
            return Err(GovernanceBridgeError::CapacityExceeded(
                POLICY_FIELD_PROTECTED_URI_PREFIXES,
            ));
        }
        if profile.allowed_mutation_uri_prefixes.len() > SVC_MAX_POLICY_PREFIXES {
            return Err(GovernanceBridgeError::CapacityExceeded(
                POLICY_FIELD_ALLOWED_MUTATION_URI_PREFIXES,
            ));
        }
        if profile.principal_ceilings.len() > SVC_MAX_POLICY_CEILINGS {
            return Err(GovernanceBridgeError::CapacityExceeded(
                POLICY_FIELD_PRINCIPAL_CEILINGS,
            ));
        }
        if profile.namespace_bindings.len() > SVC_MAX_POLICY_BINDINGS {
            return Err(GovernanceBridgeError::CapacityExceeded(
                POLICY_FIELD_NAMESPACE_BINDINGS,
            ));
        }
        let pid_bytes = profile.profile_id.as_bytes();
        if pid_bytes.is_empty() || pid_bytes.len() > SVC_POLICY_ID_BYTES {
            return Err(GovernanceBridgeError::InvalidField(
                KernelErrorCode::InvalidPolicy,
            ));
        }
        let Ok(ttl_u32) = u32::try_from(profile.default_permit_ttl_secs) else {
            return Err(GovernanceBridgeError::InvalidField(
                KernelErrorCode::InvalidPolicy,
            ));
        };

        let mut desc = StaticPolicyDesc::zeroed();
        desc.deny_agent_subprocesses = u8::from(profile.deny_agent_subprocesses);
        desc.fail_closed_ledger = u8::from(profile.fail_closed_ledger);
        desc.default_permit_ttl_secs = ttl_u32;
        desc.max_delegation_depth = profile.max_delegation_depth;
        desc.max_budget_depth = profile.max_delegation_depth.min(KERN_MAX_BUDGET_DEPTH);
        desc.profile_id_len = pid_bytes.len() as u16;
        desc.profile_id[..pid_bytes.len()].copy_from_slice(pid_bytes);

        for (idx, p) in profile.protected_uri_prefixes.iter().enumerate() {
            desc.protected_uri_prefixes[idx] = to_static_prefix(p)?;
        }
        desc.protected_count = profile.protected_uri_prefixes.len() as u16;

        for (idx, a) in profile.allowed_mutation_uri_prefixes.iter().enumerate() {
            desc.allowed_mutation_prefixes[idx] = to_static_prefix(a)?;
        }
        desc.allowed_count = profile.allowed_mutation_uri_prefixes.len() as u16;

        for (idx, c) in profile.principal_ceilings.iter().enumerate() {
            desc.ceilings[idx] = PrincipalCeiling {
                kind: map_principal_kind(c.kind),
                max_tier: map_access_tier(c.max_tier),
                require_elicitation_for_t2: u8::from(c.require_elicitation_for_t2),
                allow_subprocesses: u8::from(c.allow_subprocesses),
                max_targets: c.max_budget.max_targets as u64,
                max_bytes: c.max_budget.max_bytes,
                max_deletes: c.max_budget.max_deletes as u64,
                max_subprocesses: c.max_budget.max_subprocesses,
                reserved: 0,
            };
        }
        desc.ceiling_count = profile.principal_ceilings.len() as u16;

        for (idx, b) in profile.namespace_bindings.iter().enumerate() {
            let mount_prefix = to_static_prefix(&b.mount_prefix)?;
            let provider_scheme = to_provider_scheme(&b.provider_domain)?;
            desc.bindings[idx] = StaticNamespaceBinding {
                mount_prefix,
                provider_scheme,
                target_root: mount_prefix,
                read_only: u8::from(b.read_only),
                flags: 0,
                reserved: 0,
            };
        }
        desc.binding_count = profile.namespace_bindings.len() as u16;

        desc.seal();
        desc.validate()
            .map_err(GovernanceBridgeError::InvalidField)?;
        Ok(desc)
    }

    /// Compile a Ring 1 `SecurityGovernanceProfileV4` via `maint-governance-core` and lower it into
    /// a cryptographically sealed fixed-width Ring 0 `StaticPolicyDesc`.
    pub fn compile_profile_to_ring0(
        profile: &SecurityGovernanceProfileV4,
        next_epoch: u64,
    ) -> Result<(CompiledGovernancePolicy, StaticPolicyDesc), GovernanceBridgeError> {
        let compiled = GovernancePolicyCompiler::compile(profile, next_epoch)
            .map_err(GovernanceBridgeError::CompileViolations)?;
        let desc = lower_profile_to_desc(&compiled.profile)?;
        Ok((compiled, desc))
    }

    /// Verify monotonic tightening in `maint-governance-core` BEFORE lowering to a sealed Ring 0
    /// `StaticPolicyDesc`, ensuring Ring 1 and Ring 0 enforce the exact same anti-downgrade order.
    pub fn verify_anti_downgrade_dual(
        active: &CompiledGovernancePolicy,
        candidate: &SecurityGovernanceProfileV4,
    ) -> Result<(PolicyChangeVerdict, StaticPolicyDesc), GovernanceBridgeError> {
        let verdict = check_anti_downgrade(active, candidate)
            .map_err(GovernanceBridgeError::CompileViolations)?;
        let desc = lower_profile_to_desc(candidate)?;
        Ok((verdict, desc))
    }
}
#[cfg(feature = "alloc-bridge")]
pub use bridge_impl::*;

// ── Consolidated Submodule: `async_approval` ─────────────────────────────────────
/// Ring 1 Asynchronous Deferrable T2 Approval Queue (`PendingAsyncApprovalQueue<8>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, `.data == 0 B`, zero heap).
///
/// Complements synchronous blocking Layer 2 modals (`ApprovalCardOverlay`):
/// - Background, scheduled, or Agent-initiated reversible T2 operations enqueue here without
///   stealing human keyboard/display focus.
/// - Every entry binds a [`StateObjectRef`] (`object_id`, `expected_version`, `policy_epoch`)
///   so any state drift between enqueue and human approval fails closed with `Conflict` (anti-TOCTOU).
pub mod async_approval {
    use os_abi::error::KernelErrorCode;

    /// Maximum concurrently queued asynchronous T2 approval intents.
    pub const ASYNC_APPROVAL_QUEUE_CAP: usize = 8;

    /// Immutable target-state version anchor bound at enqueue time to defeat TOCTOU drift.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct StateObjectRef {
        pub object_id: u64,
        pub expected_version: u64,
        pub policy_epoch: u64,
    }

    impl StateObjectRef {
        pub const ZERO: Self = Self {
            object_id: 0,
            expected_version: 0,
            policy_epoch: 0,
        };
    }

    /// Lifecycle state of one asynchronous T2 approval ticket.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AsyncApprovalState {
        Empty = 0,
        Pending = 1,
        Approved = 2,
        Denied = 3,
        StaleConflict = 4,
        Expired = 5,
    }

    impl AsyncApprovalState {
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Empty => "empty",
                Self::Pending => "pending",
                Self::Approved => "approved",
                Self::Denied => "denied",
                Self::StaleConflict => "stale-conflict",
                Self::Expired => "expired",
            }
        }
    }

    /// Single fixed-size `.bss`-safe asynchronous T2 approval ticket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AsyncApprovalEntry {
        pub id: u64,
        pub domain_id: u16,
        pub operation_id: u32,
        pub caller_pid: u16,
        pub state: AsyncApprovalState,
        pub object_ref: StateObjectRef,
        pub enqueued_tick: u64,
        pub deadline_tick: u64,
        pub decided_tick: u64,
        pub summary_len: u8,
        pub summary: [u8; 40],
    }

    impl AsyncApprovalEntry {
        pub const EMPTY: Self = Self {
            id: 0,
            domain_id: 0,
            operation_id: 0,
            caller_pid: 0,
            state: AsyncApprovalState::Empty,
            object_ref: StateObjectRef::ZERO,
            enqueued_tick: 0,
            deadline_tick: 0,
            decided_tick: 0,
            summary_len: 0,
            summary: [0; 40],
        };

        #[must_use]
        pub fn summary_str(&self) -> &str {
            let n = usize::from(self.summary_len).min(self.summary.len());
            core::str::from_utf8(&self.summary[..n]).unwrap_or("")
        }
    }

    /// Verified outcome returned by [`PendingAsyncApprovalQueue::decide`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AsyncApprovalDecision {
        pub id: u64,
        pub domain_id: u16,
        pub operation_id: u32,
        pub approved: bool,
        pub object_ref: StateObjectRef,
    }

    /// Zero-heap `.bss` queue for non-focus-stealing asynchronous T2 approvals.
    #[derive(Debug, Clone)]
    pub struct PendingAsyncApprovalQueue<const N: usize = ASYNC_APPROVAL_QUEUE_CAP> {
        next_id: u64,
        entries: [AsyncApprovalEntry; N],
        enqueued_total: u64,
        approved_total: u64,
        denied_total: u64,
        stale_rejected_total: u64,
    }

    impl<const N: usize> Default for PendingAsyncApprovalQueue<N> {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl<const N: usize> PendingAsyncApprovalQueue<N> {
        pub const ZERO: Self = Self {
            next_id: 0,
            entries: [AsyncApprovalEntry::EMPTY; N],
            enqueued_total: 0,
            approved_total: 0,
            denied_total: 0,
            stale_rejected_total: 0,
        };

        #[inline]
        #[must_use]
        pub fn entries(&self) -> &[AsyncApprovalEntry] {
            &self.entries
        }

        /// Number of currently `Pending` tickets.
        #[must_use]
        pub fn pending_count(&self) -> u16 {
            let mut n = 0u16;
            for e in &self.entries {
                if e.state == AsyncApprovalState::Pending {
                    n = n.wrapping_add(1);
                }
            }
            n
        }

        /// Expire any pending ticket whose `deadline_tick` has passed.
        pub fn sweep_expired(&mut self, now_tick: u64) -> usize {
            let mut count = 0usize;
            for e in &mut self.entries {
                if e.state == AsyncApprovalState::Pending
                    && e.deadline_tick != u64::MAX
                    && now_tick >= e.deadline_tick
                {
                    e.state = AsyncApprovalState::Expired;
                    e.decided_tick = now_tick;
                    count += 1;
                }
            }
            count
        }

        /// Enqueue a deferrable T2 approval ticket bound to `object_ref`.
        // ALLOW_REASON: zero-heap bare-metal queue enqueue takes scalar fields directly.
        #[allow(clippy::too_many_arguments)]
        pub fn enqueue(
            &mut self,
            domain_id: u16,
            operation_id: u32,
            caller_pid: u16,
            object_ref: StateObjectRef,
            summary: &[u8],
            now_tick: u64,
            ttl_ticks: u64,
        ) -> Result<u64, KernelErrorCode> {
            let _ = self.sweep_expired(now_tick);
            let slot = self
                .entries
                .iter()
                .position(|e| e.state == AsyncApprovalState::Empty)
                .or_else(|| {
                    self.entries
                        .iter()
                        .position(|e| e.state != AsyncApprovalState::Pending)
                })
                .ok_or(KernelErrorCode::ApprovalQueueFull)?;

            self.next_id = self.next_id.wrapping_add(1).max(1);
            let id = self.next_id;
            let mut buf = [0u8; 40];
            let slen = summary.len().min(buf.len());
            let mut i = 0usize;
            while i < slen {
                buf[i] = os_abi::color_abi::sanitize_display_byte(summary[i]);
                i += 1;
            }
            self.entries[slot] = AsyncApprovalEntry {
                id,
                domain_id,
                operation_id,
                caller_pid,
                state: AsyncApprovalState::Pending,
                object_ref,
                enqueued_tick: now_tick,
                deadline_tick: if ttl_ticks == 0 {
                    u64::MAX
                } else {
                    now_tick.saturating_add(ttl_ticks)
                },
                decided_tick: 0,
                summary_len: slen as u8,
                summary: buf,
            };
            self.enqueued_total = self.enqueued_total.wrapping_add(1);
            Ok(id)
        }

        /// Decide on a pending ticket with strict anti-TOCTOU version & policy-epoch revalidation.
        pub fn decide(
            &mut self,
            id: u64,
            approve: bool,
            live_object_version: u64,
            live_policy_epoch: u64,
            now_tick: u64,
        ) -> Result<AsyncApprovalDecision, KernelErrorCode> {
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.id == id && e.state == AsyncApprovalState::Pending)
                .ok_or(KernelErrorCode::ResourceNotFound)?;

            if entry.deadline_tick != u64::MAX && now_tick >= entry.deadline_tick {
                entry.state = AsyncApprovalState::Expired;
                entry.decided_tick = now_tick;
                return Err(KernelErrorCode::ApprovalExpired);
            }
            if approve {
                let policy_drifted = entry.object_ref.policy_epoch != 0
                    && live_policy_epoch != entry.object_ref.policy_epoch;
                let obj_drifted = entry.object_ref.object_id != 0
                    && live_object_version != entry.object_ref.expected_version;
                if policy_drifted || obj_drifted {
                    entry.state = AsyncApprovalState::StaleConflict;
                    entry.decided_tick = now_tick;
                    self.stale_rejected_total = self.stale_rejected_total.wrapping_add(1);
                    return Err(KernelErrorCode::ApprovalConflict);
                }
                entry.state = AsyncApprovalState::Approved;
                self.approved_total = self.approved_total.wrapping_add(1);
            } else {
                entry.state = AsyncApprovalState::Denied;
                self.denied_total = self.denied_total.wrapping_add(1);
            }
            entry.decided_tick = now_tick;
            Ok(AsyncApprovalDecision {
                id: entry.id,
                domain_id: entry.domain_id,
                operation_id: entry.operation_id,
                approved: approve,
                object_ref: entry.object_ref,
            })
        }

        #[inline]
        #[must_use]
        pub const fn counters(&self) -> (u64, u64, u64, u64) {
            (
                self.enqueued_total,
                self.approved_total,
                self.denied_total,
                self.stale_rejected_total,
            )
        }
    }
}

// ── Consolidated Submodule: `client_watchdog` ─────────────────────────────────────
/// Per-client isolated O(1) Ring 1 render watchdog table (`ClientWatchdogTable<N>`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, `.bss`-safe) with bounded 3-strike cooldown breaker.
pub mod client_watchdog {
    use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};

    use crate::render_watchdog::{
        RenderLivenessWatchdog, RenderWatchdogConfig, RenderWatchdogDirective, RenderWatchdogStats,
    };

    const WATCHDOG_CB_MAX_STRIKES: u8 = 3;
    const WATCHDOG_CB_COOLDOWN_TICKS: u64 = 15_000_000_000;

    #[derive(Debug, Clone)]
    struct ClientWatchdogSlot {
        active: bool,
        pid: u16,
        generation: u32,
        l3_strikes: u8,
        cooldown_until_tick: u64,
        wd: RenderLivenessWatchdog,
    }

    impl ClientWatchdogSlot {
        const EMPTY: Self = Self {
            active: false,
            pid: 0,
            generation: 0,
            l3_strikes: 0,
            cooldown_until_tick: 0,
            wd: RenderLivenessWatchdog::ZERO,
        };
    }

    /// Direct slot-indexed O(1) Ring 1 per-client watchdog supervisor (`1 <= N <= 16`, `.bss`-safe).
    #[derive(Debug, Clone)]
    pub struct ClientWatchdogTable<const N: usize = 16> {
        cfg: RenderWatchdogConfig,
        slots: [ClientWatchdogSlot; N],
    }

    impl<const N: usize> Default for ClientWatchdogTable<N> {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl<const N: usize> ClientWatchdogTable<N> {
        pub const ZERO: Self = Self {
            cfg: RenderWatchdogConfig {
                l1_stall_ticks: 0,
                l2_stall_ticks: 0,
                l3_stall_ticks: 0,
                max_consecutive_l2: 0,
            },
            slots: [const { ClientWatchdogSlot::EMPTY }; N],
        };

        pub fn set_config(&mut self, cfg: RenderWatchdogConfig) {
            self.cfg = cfg;
        }

        fn bind_slot(
            &mut self,
            slot_idx: u16,
            pid: u16,
            generation: u32,
            now_tick: u64,
        ) -> Option<&mut ClientWatchdogSlot> {
            let s = self.slots.get_mut(usize::from(slot_idx))?;
            if !s.active || s.pid != pid || s.generation != generation {
                s.active = true;
                s.pid = pid;
                s.generation = generation;
                s.l3_strikes = 0;
                s.cooldown_until_tick = 0;
                s.wd.reset_for_client(now_tick);
            }
            Some(s)
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn reset_client_grace(
            &mut self,
            slot_idx: u16,
            pid: u16,
            generation: u32,
            now_tick: u64,
        ) {
            if let Some(s) = self.bind_slot(slot_idx, pid, generation, now_tick) {
                s.wd.reset_for_client(now_tick);
            }
        }

        pub fn remove_client(&mut self, slot_idx: u16) {
            if let Some(s) = self.slots.get_mut(usize::from(slot_idx)) {
                s.active = false;
                s.pid = 0;
                s.generation = 0;
            }
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn poll_client(
            &mut self,
            slot_idx: u16,
            pid: u16,
            generation: u32,
            hb: &StreamRenderHeartbeat,
            now_tick: u64,
        ) -> RenderWatchdogDirective {
            let cfg = self.cfg;
            let Some(s) = self.bind_slot(slot_idx, pid, generation, now_tick) else {
                return RenderWatchdogDirective {
                    state: RenderWatchdogState::Healthy,
                    action: RenderWatchdogAction::None,
                    target_render_epoch: 1,
                    stall_ticks: 0,
                    pending_stream_depth: 0,
                };
            };
            let dir = s.wd.poll_heartbeat_with_cfg(&cfg, hb, now_tick);
            if dir.action == RenderWatchdogAction::RestartTerminalAndRerender {
                s.l3_strikes = s.l3_strikes.wrapping_add(1);
                if s.l3_strikes >= WATCHDOG_CB_MAX_STRIKES {
                    s.cooldown_until_tick = now_tick.saturating_add(WATCHDOG_CB_COOLDOWN_TICKS);
                }
            } else if dir.state == RenderWatchdogState::Healthy
                && s.l3_strikes > 0
                && now_tick >= s.cooldown_until_tick
            {
                s.l3_strikes = 0;
            }
            dir
        }

        #[must_use]
        pub fn can_auto_restart(&mut self, slot_idx: u16, now_tick: u64) -> bool {
            let Some(s) = self.slots.get_mut(usize::from(slot_idx)) else {
                return true;
            };
            if !s.active || s.l3_strikes < WATCHDOG_CB_MAX_STRIKES {
                return true;
            }
            if now_tick >= s.cooldown_until_tick {
                s.l3_strikes = WATCHDOG_CB_MAX_STRIKES - 1;
                return true;
            }
            false
        }

        #[must_use]
        pub fn worst_state(&self) -> RenderWatchdogState {
            let mut worst = RenderWatchdogState::Healthy;
            for s in &self.slots {
                if s.active && (s.wd.state() as u8) > (worst as u8) {
                    worst = s.wd.state();
                }
            }
            worst
        }

        #[must_use]
        pub fn aggregate_stats(&self) -> RenderWatchdogStats {
            let mut out = RenderWatchdogStats::default();
            for s in &self.slots {
                let st = s.wd.stats();
                out.l1_throttles = out.l1_throttles.saturating_add(st.l1_throttles);
                out.l2_forced_rerenders = out
                    .l2_forced_rerenders
                    .saturating_add(st.l2_forced_rerenders);
                out.l3_terminal_restarts = out
                    .l3_terminal_restarts
                    .saturating_add(st.l3_terminal_restarts);
                out.recoveries_completed = out
                    .recoveries_completed
                    .saturating_add(st.recoveries_completed);
            }
            out
        }
    }
}

// ── Consolidated Submodule: `loop_engine` ─────────────────────────────────────
/// Standardized 5-stage Ring 1 Governance & Audit Sealer Loop (`GovAuditLoop`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, bounded per-tick admission & Merkle sealing quanta).
pub mod loop_engine {
    use os_abi::arch_port::ArchPort;
    use os_abi::audit::MacAuditEntry;
    use os_abi::constants::SVC_MAX_GOV_ADMISSIONS;
    use os_abi::device_abi::DeviceAdmissionPort;
    use os_abi::error::KernelErrorCode;
    use os_abi::procmgr_abi::{DeviceAdmissionReq, DeviceAdmissionVerdict};
    use os_abi::service_channel::DigestAccelPort;

    use crate::audit_seal::AuditBatchSealer;
    use crate::dev_policy::DevicePolicyAdmission;

    /// Structured report emitted by one bounded 5-stage `GovAuditLoop` tick (`G0..=G4`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct GovAuditTickReport {
        pub ticks_executed: u64,
        pub admissions_processed: usize,
        pub admitted: usize,
        pub denied: usize,
        pub audit_entries_sealed: usize,
        pub acked_last_seq: u64,
        pub merkle_root: [u8; 32],
        pub should_park: bool,
    }

    /// Ring 1 Governance Policy Admission & Hardware-Accelerated Audit Sealing Loop (`G0..=G4`).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct GovAuditLoop {
        ticks_executed: u64,
    }

    impl GovAuditLoop {
        #[must_use]
        pub const fn new() -> Self {
            Self { ticks_executed: 0 }
        }

        #[must_use]
        pub const fn ticks_executed(&self) -> u64 {
            self.ticks_executed
        }

        /// Record one live Ring 1 watchdog supervisor heartbeat tick.
        pub fn record_watchdog_tick(&mut self) {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
        }

        /// Execute Stages `G0..=G4`: evaluate bounded device admissions, seal borrowed Ring 0 MAC
        /// entries into RFC 6962 `FlatMerkleTree`, extend PCR via `ArchPort`, and report ACK sequence.
        // ALLOW_REASON: zero-copy governance loop borrows policy, sealer, arch, accel, and I/O slices.
        #[allow(clippy::too_many_arguments)]
        pub fn step_tick<const RULES: usize, P: ArchPort, D: DigestAccelPort>(
            &mut self,
            policy: &mut DevicePolicyAdmission<RULES>,
            sealer: &mut AuditBatchSealer,
            arch: &mut P,
            accel: &D,
            pending_reqs: &[DeviceAdmissionReq],
            verdicts_out: &mut [DeviceAdmissionVerdict],
            borrowed_audit: &[MacAuditEntry],
        ) -> Result<GovAuditTickReport, KernelErrorCode> {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
            let mut report = GovAuditTickReport {
                ticks_executed: self.ticks_executed,
                merkle_root: sealer.merkle_root(),
                ..GovAuditTickReport::default()
            };

            // G0..G1: Evaluate bounded device admission requests against declarative policy.
            let req_limit = pending_reqs
                .len()
                .min(verdicts_out.len())
                .min(SVC_MAX_GOV_ADMISSIONS);
            let mut i = 0usize;
            while i < req_limit {
                let verdict = policy.evaluate_device_admission(&pending_reqs[i])?;
                verdicts_out[i] = verdict;
                report.admissions_processed += 1;
                if verdict.is_admitted() {
                    report.admitted += 1;
                } else {
                    report.denied += 1;
                }
                i += 1;
            }

            // G2..G4: Seal Ring 0 SipHash MAC audit batch into RFC 6962 Merkle frontier + extend PCR.
            if !borrowed_audit.is_empty() {
                let summary = sealer.seal_batch_with_accel(borrowed_audit, Some(arch), accel)?;
                report.audit_entries_sealed = summary.sealed_count as usize;
                report.acked_last_seq = summary.last_seq;
                report.merkle_root = summary.merkle_root;
            }

            report.should_park =
                report.admissions_processed == 0 && report.audit_entries_sealed == 0;
            Ok(report)
        }
    }
}
