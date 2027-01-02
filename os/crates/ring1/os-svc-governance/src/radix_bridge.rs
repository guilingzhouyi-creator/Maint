//! Whitelisted Ring 1 `alloc-bridge` integration reusing host `maint-primitives` and
//! `maint-governance-core` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, strictly gated behind
//! `feature = "alloc-bridge"` so bare-metal `--no-default-features` stays dependency-free).
//!
//! - `CompiledUriPrefixPolicy` — `maint_primitives::KleenePrefixPolicy` (`CompactUriRadixTrie`)
//!   with Forbid-Overrides-Permit semantics and monotonic lowering to Ring 0 `StaticPolicyDesc`.
//! - `RevocationPrefilter` — `maint_primitives::BinaryFuse8` O(1) revoked-ID / denylist prefilter.
//! - `AuditInclusionSlab` — `maint_governance_core::FlatMerkleTree` O(log N) RFC 6962 inclusion proofs.

#[cfg(feature = "alloc-bridge")]
mod bridge_impl {
    use alloc::vec::Vec;

    use maint_governance_core::{
        FlatMerkleTree, Hash32, MerkleInclusionProof, hash_leaf, verify_inclusion_proof,
    };
    use maint_primitives::{BinaryFuse8, KleenePrefixPolicy, KleeneVerdict, PathStyle};
    use os_abi::error::KernelErrorCode;
    use os_abi::policy_desc::StaticPolicyDesc;

    use crate::policy_bridge::{GovernanceBridgeError, compile_profile_to_ring0};
    use maint_governance_core::SecurityGovernanceProfileV4;

    /// Compiled O(L) Kleene 3-valued URI prefix policy paired with its sealed Ring 0 `StaticPolicyDesc`.
    #[derive(Debug, Clone)]
    pub struct CompiledUriPrefixPolicy {
        policy: KleenePrefixPolicy,
    }

    impl CompiledUriPrefixPolicy {
        #[must_use]
        pub fn compile<S: AsRef<str>>(protected_prefixes: &[S], allowed_prefixes: &[S]) -> Self {
            let style = PathStyle::for_separator('/');
            Self {
                policy: KleenePrefixPolicy::compile(protected_prefixes, allowed_prefixes, style),
            }
        }

        /// Compile both a Ring 1 `CompiledUriPrefixPolicy` (`CompactUriRadixTrie`) and a sealed Ring 0
        /// `StaticPolicyDesc` from a single `SecurityGovernanceProfileV4` source of truth.
        pub fn compile_and_lower(
            profile: &SecurityGovernanceProfileV4,
            next_epoch: u64,
        ) -> Result<(Self, StaticPolicyDesc), GovernanceBridgeError> {
            let (compiled, desc) = compile_profile_to_ring0(profile, next_epoch)?;
            let radix = Self::compile(
                &compiled.profile.protected_uri_prefixes,
                &compiled.profile.allowed_mutation_uri_prefixes,
            );
            Ok((radix, desc))
        }

        #[inline]
        #[must_use]
        pub fn evaluate(&self, uri: &str) -> KleeneVerdict {
            self.policy.evaluate(uri)
        }

        #[inline]
        #[must_use]
        pub fn is_protected(&self, uri: &str) -> bool {
            self.policy.is_protected(uri)
        }
    }

    /// Compact `BinaryFuse8` revocation/denylist prefilter (`~9 bits/entry`, zero false negatives).
    #[derive(Debug, Clone)]
    pub struct RevocationPrefilter {
        filter: Option<BinaryFuse8>,
    }

    impl RevocationPrefilter {
        pub fn build(revoked_ids: &[u64]) -> Result<Self, KernelErrorCode> {
            if revoked_ids.is_empty() {
                return Ok(Self { filter: None });
            }
            let mut keys = revoked_ids.to_vec();
            keys.sort_unstable();
            keys.dedup();
            let filter =
                BinaryFuse8::build_from_unique(&keys).ok_or(KernelErrorCode::QuotaExceeded)?;
            Ok(Self {
                filter: Some(filter),
            })
        }

        #[inline]
        #[must_use]
        pub fn may_be_revoked(&self, id: u64) -> bool {
            self.filter.as_ref().is_some_and(|f| f.contains(id))
        }
    }

    /// RFC 6962 `FlatMerkleTree` slab generating and verifying `O(log N)` audit inclusion proofs.
    #[derive(Debug, Clone)]
    pub struct AuditInclusionSlab {
        tree: FlatMerkleTree,
    }

    impl AuditInclusionSlab {
        #[must_use]
        pub fn from_raw_entries(entries: &[&[u8]]) -> Self {
            let leaves: Vec<Hash32> = entries.iter().map(|b| hash_leaf(b)).collect();
            Self {
                tree: FlatMerkleTree::from_leaves(&leaves),
            }
        }

        #[must_use]
        pub const fn root(&self) -> Hash32 {
            self.tree.root()
        }

        #[must_use]
        pub const fn leaf_count(&self) -> usize {
            self.tree.leaf_count()
        }

        #[must_use]
        pub fn prove(&self, leaf_index: usize) -> Option<MerkleInclusionProof> {
            self.tree.generate_inclusion_proof(leaf_index)
        }

        #[must_use]
        pub fn verify(raw_entry: &[u8], proof: &MerkleInclusionProof) -> bool {
            verify_inclusion_proof(raw_entry, proof)
        }
    }
}
#[cfg(feature = "alloc-bridge")]
pub use bridge_impl::*;

// ── Consolidated Submodule: `approval_channel` ─────────────────────────────────────
/// Ring 1 Governance isolated T2 approval channel & exact one-shot permit verification
/// (`Ring1ApprovalChannel<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Enforces:
/// - Hardware entropy nonce health (`is_entropy_healthy`) and non-zero SHA-256 plan hashes.
/// - Constant-time verification (`ct_eq`) of `(action, uri, args, profile, nonce, policy_epoch)`.
/// - Single-use consumption (replay returns `ApprovalConsumed`).
/// - Exact `power.halt` binding (`DOMAIN_CONSOLE` + `OP_CONSOLE_POWER_HALT` + Ring 1 realm):
///   approving any non-halt T2 action can NEVER trigger machine power-halt.
pub mod approval_channel {
    use os_abi::bus_payload::ElicitationRespondPayload;
    use os_abi::codec::is_all_zero;
    use os_abi::constants::SVC_APPROVAL_DECISION_APPROVE;
    use os_abi::crypto::{ct_eq, is_entropy_healthy};
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::approval_action_sha256;
    use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};

    /// Staged T2 approval intent anchored to a kernel-verified caller & session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StagedApprovalIntent {
        pub active: bool,
        pub consumed: bool,
        pub approval_id: u64,
        pub policy_epoch: u64,
        pub session_id: u32,
        pub caller_pid: u16,
        pub domain_id: u16,
        pub operation_id: u32,
        pub expires_tick: u64,
        pub bound_uri_sha256: [u8; 32],
        pub bound_args_sha256: [u8; 32],
        pub bound_profile_sha256: [u8; 32],
        pub nonce: [u8; 16],
    }

    impl StagedApprovalIntent {
        const fn empty() -> Self {
            Self {
                active: false,
                consumed: false,
                approval_id: 0,
                policy_epoch: 0,
                session_id: 0,
                caller_pid: 0,
                domain_id: 0,
                operation_id: 0,
                expires_tick: 0,
                bound_uri_sha256: [0; 32],
                bound_args_sha256: [0; 32],
                bound_profile_sha256: [0; 32],
                nonce: [0; 16],
            }
        }
    }

    /// Request specification for staging a Ring 1 T2 approval challenge.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StageApprovalSpec {
        pub peer: AuthenticatedPeer,
        pub domain_id: u16,
        pub operation_id: u32,
        pub policy_epoch: u64,
        pub bound_uri_sha256: [u8; 32],
        pub bound_args_sha256: [u8; 32],
        pub bound_profile_sha256: [u8; 32],
        pub hw_nonce: [u8; 16],
        pub now_tick: u64,
        pub ttl_ticks: u64,
    }

    /// One-shot verified approval permit bound to a single `(domain_id, operation_id, session_id)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ConsumedApprovalPermit {
        pub approval_id: u64,
        pub session_id: u32,
        pub domain_id: u16,
        pub operation_id: u32,
        pub policy_epoch: u64,
    }

    /// Fixed-capacity Ring 1 governance approval verification channel (`0` heap).
    #[derive(Debug, Clone)]
    pub struct Ring1ApprovalChannel<const N: usize = 8> {
        next_approval_id: u64,
        slots: [StagedApprovalIntent; N],
    }

    impl<const N: usize> Default for Ring1ApprovalChannel<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> Ring1ApprovalChannel<N> {
        pub const ZERO: Self = Self {
            next_approval_id: 0,
            slots: [const { StagedApprovalIntent::empty() }; N],
        };

        pub fn init_zeroed(&mut self) {
            self.next_approval_id = 1;
        }

        #[must_use]
        pub const fn new() -> Self {
            Self {
                next_approval_id: 1,
                slots: [const { StagedApprovalIntent::empty() }; N],
            }
        }

        #[must_use]
        pub fn pending_count(&self) -> usize {
            self.slots
                .iter()
                .filter(|s| s.active && !s.consumed)
                .count()
        }

        /// Returns `true` when an unconsumed approval challenge is pending for `(session, domain, op)`.
        #[must_use]
        pub fn has_pending_for(&self, session_id: u32, domain_id: u16, operation_id: u32) -> bool {
            self.slots.iter().any(|s| {
                s.active
                    && !s.consumed
                    && s.session_id == session_id
                    && (domain_id == 0 || s.domain_id == domain_id)
                    && (operation_id == 0 || s.operation_id == operation_id)
            })
        }

        /// Returns `true` iff `approval_id` was independently verified & consumed by Ring 1 for the exact
        /// `(session_id, domain_id, operation_id, current_policy_epoch, bound_args_sha256)` binding.
        #[must_use]
        pub fn has_consumed_permit(
            &self,
            approval_id: u64,
            session_id: u32,
            domain_id: u16,
            operation_id: u32,
            current_policy_epoch: u64,
            expected_args_sha256: &[u8; 32],
        ) -> bool {
            approval_id != 0
                && self.slots.iter().any(|s| {
                    s.active
                        && s.consumed
                        && s.approval_id == approval_id
                        && s.session_id == session_id
                        && s.domain_id == domain_id
                        && s.operation_id == operation_id
                        && s.policy_epoch == current_policy_epoch
                        && ct_eq(&s.bound_args_sha256, expected_args_sha256)
                })
        }

        /// Stage a new T2 approval intent; rejects weak entropy or zeroed plan digests.
        pub fn stage_t2_plan(
            &mut self,
            spec: StageApprovalSpec,
        ) -> Result<StagedApprovalIntent, KernelErrorCode> {
            if spec.peer.session_id == 0
                || spec.peer.caller_pid == 0
                || spec.domain_id == 0
                || spec.operation_id == 0
                || spec.ttl_ticks == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if !is_entropy_healthy(&spec.hw_nonce) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            if is_all_zero(&spec.bound_uri_sha256)
                || is_all_zero(&spec.bound_args_sha256)
                || is_all_zero(&spec.bound_profile_sha256)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let Some(slot) = self.slots.iter_mut().find(|s| !s.active) else {
                return Err(KernelErrorCode::ApprovalQueueFull);
            };
            let aid = self.next_approval_id;
            self.next_approval_id = self
                .next_approval_id
                .checked_add(1)
                .ok_or(KernelErrorCode::CapRetired)?;
            let intent = StagedApprovalIntent {
                active: true,
                consumed: false,
                approval_id: aid,
                policy_epoch: spec.policy_epoch,
                session_id: spec.peer.session_id,
                caller_pid: spec.peer.caller_pid,
                domain_id: spec.domain_id,
                operation_id: spec.operation_id,
                expires_tick: spec.now_tick.saturating_add(spec.ttl_ticks),
                bound_uri_sha256: spec.bound_uri_sha256,
                bound_args_sha256: spec.bound_args_sha256,
                bound_profile_sha256: spec.bound_profile_sha256,
                nonce: spec.hw_nonce,
            };
            *slot = intent;
            Ok(intent)
        }

        /// Constant-time verification and one-shot consumption of a signed Ring 1 approval response.
        pub fn verify_and_consume(
            &mut self,
            resp: &ElicitationRespondPayload,
            expected_domain_id: u16,
            expected_operation_id: u32,
            current_policy_epoch: u64,
            now_tick: u64,
        ) -> Result<ConsumedApprovalPermit, KernelErrorCode> {
            let Some(slot) = self
                .slots
                .iter_mut()
                .find(|s| s.active && s.approval_id == resp.approval_id)
            else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if slot.consumed {
                return Err(KernelErrorCode::ApprovalConsumed);
            }
            if now_tick > slot.expires_tick {
                slot.consumed = true;
                return Err(KernelErrorCode::ApprovalExpired);
            }
            if slot.policy_epoch != current_policy_epoch
                || resp.policy_epoch != current_policy_epoch
            {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if slot.domain_id != expected_domain_id || slot.operation_id != expected_operation_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            let expected_action = approval_action_sha256(expected_domain_id, expected_operation_id);
            let hashes_ok = ct_eq(&resp.bound_action_sha256, &expected_action)
                & ct_eq(&resp.bound_uri_sha256, &slot.bound_uri_sha256)
                & ct_eq(&resp.bound_args_sha256, &slot.bound_args_sha256)
                & ct_eq(&resp.bound_profile_sha256, &slot.bound_profile_sha256)
                & ct_eq(&resp.nonce, &slot.nonce);
            if !hashes_ok {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            slot.consumed = true;
            if resp.decision != SVC_APPROVAL_DECISION_APPROVE {
                return Err(KernelErrorCode::PermissionDenied);
            }
            Ok(ConsumedApprovalPermit {
                approval_id: slot.approval_id,
                session_id: slot.session_id,
                domain_id: slot.domain_id,
                operation_id: slot.operation_id,
                policy_epoch: slot.policy_epoch,
            })
        }

        /// Generic constant-time binding verification for a consumed T2 permit against an expected
        /// `(domain_id, operation_id)` and Ring 1 privileged caller realm (zero op-specific hardcoding).
        pub const fn verify_permit_binding(
            permit: &ConsumedApprovalPermit,
            caller_realm: ProcessRealm,
            expected_domain_id: u16,
            expected_operation_id: u32,
        ) -> Result<(), KernelErrorCode> {
            if !matches!(
                caller_realm,
                ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon
            ) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if permit.domain_id != expected_domain_id
                || permit.operation_id != expected_operation_id
            {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            Ok(())
        }

        /// Revoke all pending staged approvals bound to a terminating Ring 2 terminal session.
        pub fn expire_for_session(&mut self, session_id: u32) -> usize {
            let mut count = 0usize;
            for slot in &mut self.slots {
                if slot.active && slot.session_id == session_id {
                    *slot = StagedApprovalIntent::empty();
                    count += 1;
                }
            }
            count
        }
    }
}

// ── Consolidated Submodule: `render_watchdog` ─────────────────────────────────────
/// Ring 1 Governance Render Liveness Watchdog (`RenderLivenessWatchdog`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, 0 heap).
///
/// Runs inside Ring 1 (`SYSD.ELF`), woken periodically by Ring 0 timer preemption so a frozen or
/// flooded Ring 2 console process can NEVER lock up the screen or stall governance monitoring.
/// Inspects [`StreamRenderHeartbeat`] with zero syscalls on healthy frames and escalates cleanly:
/// - L1 (`ThrottleAndResync`): switches stream ring to non-blocking `DropOldestWithGapMarker`.
/// - L2 (`ForceFullRerender`): bumps `watchdog_requested_epoch` and triggers full viewport redraw.
/// - L3 (`RestartTerminalAndRerender`): restarts `CONSOLE.ELF` via `TerminalLifecycleAnchor` while
///   preserving Ring 1 session state and mounts, then replays the last viewport snapshot.
pub mod render_watchdog {
    use core::sync::atomic::Ordering;

    use os_abi::constants::{
        SVC_WATCHDOG_DEFAULT_TSC_KHZ, SVC_WATCHDOG_L1_STALL_MS, SVC_WATCHDOG_L1_STALL_TICKS,
        SVC_WATCHDOG_L2_STALL_MS, SVC_WATCHDOG_L2_STALL_TICKS, SVC_WATCHDOG_L3_RESTART_MS,
        SVC_WATCHDOG_L3_RESTART_TICKS, SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
    };
    use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};

    /// Tunable tick thresholds for the 3-level governance render-liveness watchdog.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RenderWatchdogConfig {
        pub l1_stall_ticks: u64,
        pub l2_stall_ticks: u64,
        pub l3_stall_ticks: u64,
        pub max_consecutive_l2: u16,
    }

    impl Default for RenderWatchdogConfig {
        fn default() -> Self {
            Self::DEFAULT_INTERACTIVE
        }
    }

    impl RenderWatchdogConfig {
        pub const DEFAULT_INTERACTIVE: Self = Self {
            l1_stall_ticks: SVC_WATCHDOG_L1_STALL_TICKS,
            l2_stall_ticks: SVC_WATCHDOG_L2_STALL_TICKS,
            l3_stall_ticks: SVC_WATCHDOG_L3_RESTART_TICKS,
            max_consecutive_l2: SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
        };

        /// Calibrate stall thresholds to real milliseconds using measured/conservative `tsc_khz`
        /// so 4–5 GHz CPUs never falsely trip L3 after 3 seconds.
        #[must_use]
        pub const fn for_tsc_khz(tsc_khz: u64) -> Self {
            let khz = if tsc_khz == 0 {
                SVC_WATCHDOG_DEFAULT_TSC_KHZ
            } else {
                tsc_khz
            };
            Self {
                l1_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L1_STALL_MS),
                l2_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L2_STALL_MS),
                l3_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L3_RESTART_MS),
                max_consecutive_l2: SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
            }
        }
    }

    /// Structured verdict returned by [`RenderLivenessWatchdog::poll_heartbeat`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RenderWatchdogDirective {
        pub state: RenderWatchdogState,
        pub action: RenderWatchdogAction,
        pub target_render_epoch: u32,
        pub stall_ticks: u64,
        pub pending_stream_depth: u16,
    }

    /// Live watchdog health counters for `sys.status` / `gov.policy.inspect`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RenderWatchdogStats {
        pub l1_throttles: u64,
        pub l2_forced_rerenders: u64,
        pub l3_terminal_restarts: u64,
        pub recoveries_completed: u64,
    }

    /// Stateful Ring 1 governance monitor detecting render stalls and commanding automatic rerender.
    #[derive(Debug, Clone)]
    pub struct RenderLivenessWatchdog {
        cfg: RenderWatchdogConfig,
        state: RenderWatchdogState,
        consecutive_l2: u16,
        last_observed_frame_seq: u64,
        last_progress_tick: u64,
        stats: RenderWatchdogStats,
    }

    impl Default for RenderLivenessWatchdog {
        fn default() -> Self {
            Self::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE)
        }
    }

    impl RenderLivenessWatchdog {
        pub const ZERO: Self = Self::new(RenderWatchdogConfig {
            l1_stall_ticks: 0,
            l2_stall_ticks: 0,
            l3_stall_ticks: 0,
            max_consecutive_l2: 0,
        });

        pub fn set_config(&mut self, cfg: RenderWatchdogConfig) {
            self.cfg = cfg;
        }

        #[must_use]
        pub const fn new(cfg: RenderWatchdogConfig) -> Self {
            Self {
                cfg,
                state: RenderWatchdogState::Healthy,
                consecutive_l2: 0,
                last_observed_frame_seq: 0,
                last_progress_tick: 0,
                stats: RenderWatchdogStats {
                    l1_throttles: 0,
                    l2_forced_rerenders: 0,
                    l3_terminal_restarts: 0,
                    recoveries_completed: 0,
                },
            }
        }

        #[must_use]
        pub const fn state(&self) -> RenderWatchdogState {
            self.state
        }

        #[must_use]
        pub const fn stats(&self) -> RenderWatchdogStats {
            self.stats
        }

        /// Inspect shared atomic [`StreamRenderHeartbeat`] using an external [`RenderWatchdogConfig`].
        pub fn poll_heartbeat_with_cfg(
            &mut self,
            cfg: &RenderWatchdogConfig,
            hb: &StreamRenderHeartbeat,
            now_tick: u64,
        ) -> RenderWatchdogDirective {
            let loop_tick = hb.loop_heartbeat_tick.load(Ordering::Acquire);
            let commit_tick = hb.last_commit_tick.load(Ordering::Acquire);
            let frame_seq = hb.last_committed_frame_seq.load(Ordering::Acquire);
            let cur_epoch = hb.render_epoch.load(Ordering::Acquire).max(1);
            let pending = hb.pending_stream_depth.load(Ordering::Acquire);

            if frame_seq > self.last_observed_frame_seq {
                self.last_observed_frame_seq = frame_seq;
                self.last_progress_tick = self.last_progress_tick.max(commit_tick);
            } else if self.last_progress_tick == 0 {
                self.last_progress_tick = loop_tick.max(commit_tick);
            }

            let effective_loop_tick = loop_tick.max(self.last_progress_tick);
            let loop_age = now_tick.saturating_sub(effective_loop_tick);
            let commit_age = now_tick.saturating_sub(commit_tick.max(self.last_progress_tick));
            let stalled_loop = !hb.is_idle_sleeping()
                && loop_tick > 0
                && loop_age >= cfg.l1_stall_ticks
                && (pending > 0
                    || hb.requested_rerender_epoch() > cur_epoch
                    || loop_age >= cfg.l2_stall_ticks);
            let stalled_stream = pending > 0 && commit_age >= cfg.l1_stall_ticks;

            if !stalled_loop && !stalled_stream {
                if self.state != RenderWatchdogState::Healthy {
                    self.stats.recoveries_completed =
                        self.stats.recoveries_completed.wrapping_add(1);
                }
                self.state = RenderWatchdogState::Healthy;
                self.consecutive_l2 = 0;
                hb.stall_flags.store(0, Ordering::Release);
                return RenderWatchdogDirective {
                    state: RenderWatchdogState::Healthy,
                    action: RenderWatchdogAction::None,
                    target_render_epoch: cur_epoch,
                    stall_ticks: 0,
                    pending_stream_depth: pending,
                };
            }

            let stall_ticks = if stalled_loop && stalled_stream {
                loop_age.max(commit_age)
            } else if stalled_loop {
                loop_age
            } else {
                commit_age
            };

            let base_ep = hb.requested_rerender_epoch().max(cur_epoch);
            let (state, action, target_render_epoch, flag) = if stall_ticks >= cfg.l3_stall_ticks
                || self.consecutive_l2 >= cfg.max_consecutive_l2
            {
                let next_ep = base_ep.wrapping_add(1);
                hb.request_rerender_epoch(next_ep);
                self.stats.l3_terminal_restarts = self.stats.l3_terminal_restarts.wrapping_add(1);
                (
                    RenderWatchdogState::L3RestartRequired,
                    RenderWatchdogAction::RestartTerminalAndRerender,
                    next_ep,
                    3u16,
                )
            } else if stall_ticks >= cfg.l2_stall_ticks {
                let next_ep = base_ep.wrapping_add(1);
                hb.request_rerender_epoch(next_ep);
                self.consecutive_l2 = self.consecutive_l2.wrapping_add(1);
                self.stats.l2_forced_rerenders = self.stats.l2_forced_rerenders.wrapping_add(1);
                (
                    RenderWatchdogState::L2RerenderForced,
                    RenderWatchdogAction::ForceFullRerender,
                    next_ep,
                    2u16,
                )
            } else {
                self.stats.l1_throttles = self.stats.l1_throttles.wrapping_add(1);
                (
                    RenderWatchdogState::L1Throttled,
                    RenderWatchdogAction::ThrottleAndResync,
                    base_ep,
                    1u16,
                )
            };
            hb.stall_flags.store(flag, Ordering::Release);
            self.state = state;
            RenderWatchdogDirective {
                state,
                action,
                target_render_epoch,
                stall_ticks,
                pending_stream_depth: pending,
            }
        }

        /// Inspect shared atomic [`StreamRenderHeartbeat`] and emit a deterministic recovery directive.
        pub fn poll_heartbeat(
            &mut self,
            hb: &StreamRenderHeartbeat,
            now_tick: u64,
        ) -> RenderWatchdogDirective {
            let cfg = self.cfg;
            self.poll_heartbeat_with_cfg(&cfg, hb, now_tick)
        }

        /// Reset watchdog state cleanly when Ring 1 spawns, reaps, or switches the focused client.
        pub fn reset_for_client(&mut self, now_tick: u64) {
            self.state = RenderWatchdogState::Healthy;
            self.consecutive_l2 = 0;
            self.last_observed_frame_seq = 0;
            self.last_progress_tick = now_tick;
        }

        /// Reset escalation counters after Ring 1 successfully restarts `CONSOLE.ELF`.
        pub fn acknowledge_terminal_restart(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64) {
            self.state = RenderWatchdogState::Healthy;
            self.consecutive_l2 = 0;
            self.last_progress_tick = now_tick;
            hb.pulse_loop(now_tick, 0);
            hb.stall_flags.store(0, Ordering::Release);
            self.stats.recoveries_completed = self.stats.recoveries_completed.wrapping_add(1);
        }
    }
}

// ── Consolidated Submodule: `meta_bridge` ─────────────────────────────────────
/// Lossless Ring 1 bridge between `maint_data_core::ObjectMetaV1` and `os_abi::ZnsObjectZoneHint`.
///
/// Relocates storage placement translation strictly into CPL3 Ring 1 so host `maint-data-core`
/// maintains zero dependency on any `os-*` crate.
#[cfg(feature = "alloc-bridge")]
pub mod meta_bridge {
    use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
    use os_abi::codec::crc32c_abi;
    use os_abi::constants::{ABI_NVME_FDP_MAGIC, ABI_VERSION};
    use os_abi::error::KernelErrorCode;
    use os_abi::nvme::ZnsObjectZoneHint;

    /// Convert a validated `ObjectMetaV1` into a CRC32C-sealed 32-byte Ring 0 `ZnsObjectZoneHint`.
    pub fn object_meta_to_zns_hint(
        meta: &ObjectMetaV1,
        zone_hint: u32,
    ) -> Result<ZnsObjectZoneHint, KernelErrorCode> {
        if !meta.is_valid() || meta.placement.placement_handle > 0x0FFF {
            return Err(KernelErrorCode::InvalidField);
        }
        let object_id_hash_prefix = u64::from_le_bytes([
            meta.blake3_oid[0],
            meta.blake3_oid[1],
            meta.blake3_oid[2],
            meta.blake3_oid[3],
            meta.blake3_oid[4],
            meta.blake3_oid[5],
            meta.blake3_oid[6],
            meta.blake3_oid[7],
        ]);
        let mut hint = ZnsObjectZoneHint {
            magic: ABI_NVME_FDP_MAGIC,
            abi_version: ABI_VERSION,
            mutability: meta.placement.mutability.as_u8(),
            replica_tier: meta.placement.replica_tier.as_u8(),
            object_id_hash_prefix,
            zone_hint,
            placement_handle: meta.placement.placement_handle,
            flags: 0,
            crc32c: 0,
            reserved0: 0,
        };
        let wire = hint.to_le_bytes();
        hint.crc32c = crc32c_abi(&wire[..24]);
        hint.validate()?;
        Ok(hint)
    }

    /// Extract a validated `ZnsPlacementHint` from a Ring 0 `ZnsObjectZoneHint` and apply it
    /// to an existing `ObjectMetaV1` only when the 64-bit OID prefix matches.
    pub fn apply_zns_hint_to_meta(
        meta: &mut ObjectMetaV1,
        hint: &ZnsObjectZoneHint,
    ) -> Result<u32, KernelErrorCode> {
        hint.validate()?;
        let expected_prefix = u64::from_le_bytes([
            meta.blake3_oid[0],
            meta.blake3_oid[1],
            meta.blake3_oid[2],
            meta.blake3_oid[3],
            meta.blake3_oid[4],
            meta.blake3_oid[5],
            meta.blake3_oid[6],
            meta.blake3_oid[7],
        ]);
        if hint.object_id_hash_prefix != expected_prefix {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let mutability =
            ObjectMutability::from_u8(hint.mutability).ok_or(KernelErrorCode::InvalidField)?;
        let replica_tier =
            ReplicaTier::from_u8(hint.replica_tier).ok_or(KernelErrorCode::InvalidField)?;
        meta.placement = ZnsPlacementHint {
            placement_handle: hint.placement_handle,
            replica_tier,
            mutability,
        };
        Ok(hint.zone_hint)
    }

    /// Verify lossless consistency between `ObjectMetaV1` and a Ring 0 `ZnsObjectZoneHint`.
    pub fn verify_meta_hint_consistency(
        meta: &ObjectMetaV1,
        hint: &ZnsObjectZoneHint,
    ) -> Result<(), KernelErrorCode> {
        let rebuilt = object_meta_to_zns_hint(meta, hint.zone_hint)?;
        if rebuilt == *hint {
            Ok(())
        } else {
            Err(KernelErrorCode::IdentityMismatch)
        }
    }
}
