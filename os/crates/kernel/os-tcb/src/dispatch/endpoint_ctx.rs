//! Kernel-authoritative trusted endpoint registry and role-isolated event queues.
//!
//! Enforces strict separation between:
//! - Principal identity (`NativePrincipalRole`)
//! - Presentation frontend (`FrontendKind`)
//! - Approval authority (`ApprovalAuthority` — held exclusively by `EndpointRole::Approver`)
//!
//! Wire headers can never escalate role or claim approval authority; the kernel binds every
//! invocation exclusively from its registered endpoint record.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};

/// Kernel endpoint privilege role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    Caller = 1,
    Service = 2,
    Approver = 3,
    ControlPlane = 4,
}

/// Unforgeable handle (zero-ABA `(slot, generation)`) referencing a registered kernel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrustedEndpointHandle {
    pub slot: u16,
    pub generation: u32,
}

/// Kernel-registered endpoint metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredEndpoint {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub role: EndpointRole,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    pub approval_authority: ApprovalAuthority,
}

impl RegisteredEndpoint {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.session_badge == 0 || self.owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        match self.role {
            EndpointRole::Approver => {
                if self.approval_authority == ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
            EndpointRole::Caller | EndpointRole::Service | EndpointRole::ControlPlane => {
                if self.approval_authority != ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    /// Strict policy principal mapping: returns `PrincipalDenied` for unmapped roles
    /// (`UserApp` / `Automation` never silently alias `DAEMON_USER` or borrow `KERNEL_SERVICE`).
    pub const fn policy_principal_kind(&self) -> Result<u8, KernelErrorCode> {
        match self.principal_role.policy_principal_kind() {
            Some(kind) => Ok(kind),
            None => Err(KernelErrorCode::PrincipalDenied),
        }
    }

    #[must_use]
    pub const fn can_approve(&self) -> bool {
        matches!(self.role, EndpointRole::Approver)
            && !matches!(self.approval_authority, ApprovalAuthority::None)
    }
}

const fn empty_endpoint() -> RegisteredEndpoint {
    RegisteredEndpoint {
        session_badge: 0,
        owner_domain_id: 0,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }
}

/// Fixed-capacity SoA kernel endpoint registry (`N <= 64`, zero heap, O(1) bitset alloc).
#[derive(Debug, Clone)]
pub struct EndpointRegistry<const N: usize> {
    badges: [u64; N],
    generations: [u32; N],
    live_mask: u64,
    retired_mask: u64,
    endpoints: [RegisteredEndpoint; N],
}

impl<const N: usize> Default for EndpointRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EndpointRegistry<N> {
    const VALID_MASK: u64 = valid_mask_u64(N);

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            badges: [0u64; N],
            generations: [0u32; N],
            live_mask: 0,
            retired_mask: 0,
            endpoints: [const { empty_endpoint() }; N],
        }
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Register a new trusted endpoint; rejects duplicate badges across live endpoints so
    /// an ordinary caller badge can never collide with an approver or service badge.
    pub fn register(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        endpoint.validate()?;
        if self.find_by_badge(endpoint.session_badge).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        loop {
            let free = (!(self.live_mask | self.retired_mask)) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = free.trailing_zeros() as usize;
            let bit = 1u64 << idx;
            let Some(next_gen) = self.generations[idx].checked_add(1) else {
                self.retired_mask |= bit;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.badges[idx] = endpoint.session_badge;
            self.generations[idx] = next_gen;
            self.endpoints[idx] = endpoint;
            self.live_mask |= bit;
            return Ok(TrustedEndpointHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
    }

    /// Authenticate an invocation by kernel-issued endpoint handle.
    #[inline]
    pub fn authenticate(
        &self,
        handle: TrustedEndpointHandle,
    ) -> Result<&RegisteredEndpoint, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.retired_mask & bit) != 0 {
            return Err(KernelErrorCode::CapRetired);
        }
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(&self.endpoints[idx])
    }

    /// Lookup a live registered endpoint strictly by its kernel-bound badge (hot SoA scan).
    #[inline]
    #[must_use]
    pub fn find_by_badge(&self, session_badge: u64) -> Option<&RegisteredEndpoint> {
        if session_badge == 0 {
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.badges[idx] == session_badge {
                return Some(&self.endpoints[idx]);
            }
        }
        None
    }

    /// Revoke an endpoint handle; slot generation advances on next reuse (zero ABA).
    pub fn revoke(&mut self, handle: TrustedEndpointHandle) -> Result<(), KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask &= !bit;
        self.badges[idx] = 0;
        if self.generations[idx] == u32::MAX {
            self.retired_mask |= bit;
        }
        Ok(())
    }
}

/// Fixed encoded event frame size (`16 B`, matching `KernelEvent` wire layout).
pub const KERNEL_EVENT_FRAME_BYTES: usize = 16;

/// Exact 16-byte typed kernel event (4 events / 64 B cache line; replaces 128 B raw byte buffers).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelEvent {
    pub kind: u16,
    pub flags: u16,
    pub detail: u32,
    pub subject_id: u64,
}

const _: () = {
    assert!(core::mem::size_of::<KernelEvent>() == KERNEL_EVENT_FRAME_BYTES);
    assert!(core::mem::align_of::<KernelEvent>() == 8);
};

impl KernelEvent {
    #[inline(always)]
    #[must_use]
    pub const fn new(kind: u16, flags: u16, detail: u32, subject_id: u64) -> Self {
        Self {
            kind,
            flags,
            detail,
            subject_id,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; KERNEL_EVENT_FRAME_BYTES] {
        let k = self.kind.to_le_bytes();
        let f = self.flags.to_le_bytes();
        let d = self.detail.to_le_bytes();
        let s = self.subject_id.to_le_bytes();
        [
            k[0], k[1], f[0], f[1], d[0], d[1], d[2], d[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_le_bytes(raw: &[u8; KERNEL_EVENT_FRAME_BYTES]) -> Self {
        Self {
            kind: u16::from_le_bytes([raw[0], raw[1]]),
            flags: u16::from_le_bytes([raw[2], raw[3]]),
            detail: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            subject_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        }
    }
}

/// Bounded zero-alloc FIFO typed event queue (`16 B/slot`, power-of-two mask wrap).
/// Short output buffers fail closed with `BufferTooSmall` without dropping items.
#[derive(Debug, Clone)]
pub struct IsolatedEventQueue<const N: usize> {
    ring: FixedRing<KernelEvent, N>,
}

impl<const N: usize> Default for IsolatedEventQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IsolatedEventQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: FixedRing::new_filled(KernelEvent::new(0, 0, 0, 0)),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline]
    pub fn push_event(&mut self, event: KernelEvent) -> Result<(), KernelErrorCode> {
        self.ring.push(event)
    }

    pub fn push_bytes(&mut self, frame: &[u8]) -> Result<(), KernelErrorCode> {
        if frame.len() != KERNEL_EVENT_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut raw = [0u8; KERNEL_EVENT_FRAME_BYTES];
        raw.copy_from_slice(frame);
        self.push_event(KernelEvent::from_le_bytes(&raw))
    }

    /// Pop the next 16 B event into `out_frame`; if `out_frame.len() < 16`, returns
    /// `BufferTooSmall` WITHOUT popping or discarding the event.
    pub fn pop_into(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        if self.ring.is_empty() {
            return Ok(None);
        }
        if out_frame.len() < KERNEL_EVENT_FRAME_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(ev) = self.ring.pop_scrub(KernelEvent::new(0, 0, 0, 0)) else {
            return Ok(None);
        };
        let bytes = ev.to_le_bytes();
        out_frame[..KERNEL_EVENT_FRAME_BYTES].copy_from_slice(&bytes);
        Ok(Some(KERNEL_EVENT_FRAME_BYTES))
    }
}

// ── Consolidated Submodule: `fastpath` ─────────────────────────────────────
/// Path 0 (Zero-Hash Fastpath) and Path 1 (Single-Pass SipHash Transition) Ring 0 dispatcher.
///
/// Enforces full capability mediation (`CNode` generation, owner domain, rights bitmask,
/// O(1) principal ceiling LUT) with ZERO SHA-256, ZERO CRC32C, and ZERO URI parsing:
/// - Path 0 (authorized read/query): 0× SHA-256, 0× SipHash, 0× permanent audit append
///   (denials/faults are still audited via single-pass SipHash-128).
/// - Path 1 (mutating state transition): 0× SHA-256, budget pre-charge + 1× single-pass
///   SipHash-128 over fixed 80-byte integer metadata into `SeqMacAuditRing`.
pub mod fastpath {
    use os_abi::arch_port::ArchPort;
    use os_abi::codec::pack_u64_pair;
    use os_abi::constants::SVC_TIER_T1_REVERSIBLE;
    use os_abi::error::KernelErrorCode;
    use os_abi::fast_ipc::{FastIpcCapCall, FastIpcReply};

    use crate::cspace::CapEntry;
    use crate::endpoint_ctx::TrustedEndpointHandle;
    use crate::state::{AuditRecordInput, KernelState};

    impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
        KernelState<P, CAPS, AUDIT, APPROVALS>
    {
        /// Invoke a same-host integer capability call on the Zero-Hash Fastpath (Path 0) or
        /// Single-Pass SipHash State-Transition Path (Path 1).
        pub fn invoke_fast_cap_call(
            &mut self,
            caller: TrustedEndpointHandle,
            call: &FastIpcCapCall,
            exec_fn: impl FnOnce(&CapEntry) -> Result<[u64; 2], KernelErrorCode>,
        ) -> Result<FastIpcReply, KernelErrorCode> {
            call.validate()?;
            let endpoint = *self.endpoints.authenticate(caller)?;
            if endpoint.can_approve() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let policy_epoch = self.policy.epoch();
            let principal_kind = endpoint.policy_principal_kind()?;
            let ceiling = match self.policy.ceiling_for(principal_kind) {
                Ok(c) => *c,
                Err(err) => {
                    return Err(self.audit_fast_reject(call, err, policy_epoch));
                }
            };
            let hot = match self.cspace.verify_hot_access(
                call.cap_slot,
                call.cap_generation,
                call.object_kind,
                endpoint.owner_domain_id,
                call.required_rights,
            ) {
                Ok(h) => h,
                Err(err) => return Err(self.audit_fast_reject(call, err, policy_epoch)),
            };
            let entry = hot.to_fast_cap_entry(call.cap_slot);

            if !call.is_mutating() {
                // Path 0: zero SHA-256, zero SipHash, zero CRC32C, zero permanent audit append on Ok.
                let words = match exec_fn(&entry) {
                    Ok(w) => w,
                    Err(err) => {
                        return Err(self.audit_fast_reject(call, err, policy_epoch));
                    }
                };
                return Ok(FastIpcReply::ok(call.request_id, policy_epoch, 0, words));
            }

            // Path 1: mutating state transition — tier ceiling + budget pre-charge + 1x SipHash-128.
            if ceiling.max_tier < SVC_TIER_T1_REVERSIBLE {
                return Err(self.audit_fast_reject(
                    call,
                    KernelErrorCode::TierDenied,
                    policy_epoch,
                ));
            }
            let charge_bytes = u64::from(call.budget_charge_bytes);
            if charge_bytes > ceiling.max_bytes {
                return Err(self.audit_fast_reject(
                    call,
                    KernelErrorCode::BudgetExhausted,
                    policy_epoch,
                ));
            }
            if !self.audit.can_append() {
                return Err(KernelErrorCode::ReceiptSeqOverflow);
            }
            if let Err(err) = self.budget.charge(1, charge_bytes, 0, 0) {
                return Err(self.audit_fast_reject(call, err, policy_epoch));
            }
            let words = match exec_fn(&entry) {
                Ok(w) => w,
                Err(err) => {
                    return Err(self.audit_fast_reject(call, err, policy_epoch));
                }
            };
            let args_prefix = pack_u64_pair(call.words[0], call.words[1]);
            let uri_prefix = pack_u64_pair(entry.object_ref, call.words[2]);
            let (seq, _) = self.record_audit(AuditRecordInput {
                domain_id: call.domain_id,
                manifest_id: call.operation_id,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch,
                args_prefix,
                uri_prefix,
            })?;
            Ok(FastIpcReply::ok(call.request_id, policy_epoch, seq, words))
        }

        /// Amortized single-trap vectorized capability batch dispatcher:
        /// authenticates `caller` & principal ceiling ONCE per batch, executes all Path-0/Path-1 items
        /// with per-item CSpace + budget enforcement, and folds all mutating items into ONE single-pass
        /// SipHash-128 batch audit entry (reducing audit hashing from `O(N)` to `O(1)`).
        pub fn invoke_fast_cap_batch(
            &mut self,
            caller: TrustedEndpointHandle,
            calls: &[FastIpcCapCall],
            replies_out: &mut [FastIpcReply],
            mut exec_fn: impl FnMut(&CapEntry, &FastIpcCapCall) -> Result<[u64; 2], KernelErrorCode>,
        ) -> Result<usize, KernelErrorCode> {
            if calls.is_empty() || replies_out.len() < calls.len() {
                return Err(KernelErrorCode::InvalidLength);
            }
            let endpoint = *self.endpoints.authenticate(caller)?;
            if endpoint.can_approve() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let policy_epoch = self.policy.epoch();
            let principal_kind = endpoint.policy_principal_kind()?;
            let ceiling = *self.policy.ceiling_for(principal_kind)?;

            let mut succeeded = 0usize;
            let mut mutated_count = 0u64;
            let mut fold_args = 0u64;
            let mut fold_uri = 0u64;
            let mut last_mut_domain = 0u16;
            let mut last_mut_op = 0u32;

            let mut i = 0usize;
            while i < calls.len() {
                let call = &calls[i];
                let err_reply = |code: KernelErrorCode| FastIpcReply {
                    magic: os_abi::constants::ABI_FAST_REPLY_MAGIC,
                    abi_version: os_abi::constants::ABI_VERSION,
                    status: code as u16,
                    request_id: call.request_id,
                    policy_epoch,
                    audit_seq: 0,
                    words: [0, 0],
                };
                if let Err(err) = call.validate() {
                    replies_out[i] = err_reply(err);
                    i += 1;
                    continue;
                }
                let hot = match self.cspace.verify_hot_access(
                    call.cap_slot,
                    call.cap_generation,
                    call.object_kind,
                    endpoint.owner_domain_id,
                    call.required_rights,
                ) {
                    Ok(h) => h,
                    Err(err) => {
                        let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                        replies_out[i] = err_reply(e);
                        i += 1;
                        continue;
                    }
                };
                let entry = hot.to_fast_cap_entry(call.cap_slot);

                if !call.is_mutating() {
                    match exec_fn(&entry, call) {
                        Ok(words) => {
                            replies_out[i] =
                                FastIpcReply::ok(call.request_id, policy_epoch, 0, words);
                            succeeded += 1;
                        }
                        Err(err) => {
                            let e =
                                self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                            replies_out[i] = err_reply(e);
                        }
                    }
                    i += 1;
                    continue;
                }

                if ceiling.max_tier < SVC_TIER_T1_REVERSIBLE {
                    let e = self.audit_batch_reject(
                        call,
                        KernelErrorCode::TierDenied,
                        policy_epoch,
                        mutated_count > 0,
                    );
                    replies_out[i] = err_reply(e);
                    i += 1;
                    continue;
                }
                let charge_bytes = u64::from(call.budget_charge_bytes);
                if charge_bytes > ceiling.max_bytes {
                    let e = self.audit_batch_reject(
                        call,
                        KernelErrorCode::BudgetExhausted,
                        policy_epoch,
                        mutated_count > 0,
                    );
                    replies_out[i] = err_reply(e);
                    i += 1;
                    continue;
                }
                if mutated_count == 0 && !self.audit.can_append() {
                    replies_out[i] = err_reply(KernelErrorCode::ReceiptSeqOverflow);
                    i += 1;
                    continue;
                }
                if let Err(err) = self.budget.charge(1, charge_bytes, 0, 0) {
                    let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                    replies_out[i] = err_reply(e);
                    i += 1;
                    continue;
                }
                match exec_fn(&entry, call) {
                    Ok(words) => {
                        fold_args = fold_args.rotate_left(7)
                            ^ call.words[0]
                            ^ call.words[1].rotate_left(13);
                        fold_uri = fold_uri.rotate_left(11) ^ entry.object_ref ^ call.words[2];
                        last_mut_domain = call.domain_id;
                        last_mut_op = call.operation_id;
                        mutated_count = mutated_count.saturating_add(1);
                        replies_out[i] = FastIpcReply::ok(call.request_id, policy_epoch, 0, words);
                        succeeded += 1;
                    }
                    Err(err) => {
                        let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                        replies_out[i] = err_reply(e);
                    }
                }
                i += 1;
            }

            if mutated_count > 0 {
                let (seq, _) = self.record_audit(AuditRecordInput {
                    domain_id: last_mut_domain,
                    manifest_id: last_mut_op,
                    decision: 1,
                    error_code: KernelErrorCode::Ok,
                    policy_epoch,
                    args_prefix: pack_u64_pair(mutated_count, fold_args),
                    uri_prefix: pack_u64_pair(succeeded as u64, fold_uri),
                })?;
                for (r, call) in replies_out.iter_mut().zip(calls.iter()) {
                    if r.status == 0 && call.is_mutating() {
                        r.audit_seq = seq;
                    }
                }
            }
            Ok(succeeded)
        }

        #[cold]
        fn audit_batch_reject(
            &mut self,
            call: &FastIpcCapCall,
            err: KernelErrorCode,
            policy_epoch: u64,
            reserve_folded_slot: bool,
        ) -> KernelErrorCode {
            if reserve_folded_slot && self.audit.remaining_normal_slots() <= 1 {
                return err;
            }
            self.audit_fast_reject(call, err, policy_epoch)
        }

        #[cold]
        fn audit_fast_reject(
            &mut self,
            call: &FastIpcCapCall,
            err: KernelErrorCode,
            policy_epoch: u64,
        ) -> KernelErrorCode {
            let cap_word = (u64::from(call.cap_slot) << 32) | u64::from(call.cap_generation);
            let args_prefix = pack_u64_pair(cap_word, call.words[0]);
            let uri_prefix = pack_u64_pair(call.request_id, call.words[2]);
            self.audit_reject_raw(
                call.domain_id,
                call.operation_id,
                err,
                policy_epoch,
                args_prefix,
                uri_prefix,
            )
        }
    }
}

// ── Consolidated Submodule: `native_receipt` ─────────────────────────────────────
/// Native receipt lookup and cancellation state-machine helpers for `KernelState`
/// (`#![no_std]`, zero-alloc, `#![forbid(unsafe_code)]`).
pub(crate) mod native_receipt {
    use os_abi::arch_port::ArchPort;
    use os_abi::bus_frame::OperationManifest;
    use os_abi::constants::{ABI_DOM_ARGS_V1, ABI_DOM_INTENT_V1, SVC_TIER_T0_READ_ONLY};
    use os_abi::crypto::{domain_hash, sha256_one_block};
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{NativeCapRef, NativeOpKind, NativeReply, OperationPhase};
    use os_abi::uri::CanonicalUri;

    use crate::cspace::CapSpace;
    use crate::governance::receipt::{ReceiptEntry, ReceiptKey};
    use crate::manifest::{manifest_is_public_discovery, manifest_required_cap_rights};
    use crate::state::KernelState;

    /// Domain-separated SHA-256 of kernel-visible canonical TLV args.
    #[must_use]
    pub fn args_sha256(args_tlv: &[u8]) -> [u8; 32] {
        domain_hash(ABI_DOM_ARGS_V1, args_tlv)
    }

    /// First 16 bytes of a 32-byte digest for compact audit summaries.
    #[must_use]
    pub fn prefix16(hash: &[u8; 32]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash[..16]);
        out
    }

    /// Dispatch options distinguishing native endpoint-bound calls from framed port adapters.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct NativeDispatchOpts {
        pub(crate) expected_owner: Option<u32>,
        pub(crate) require_mutating_idempotency_key: bool,
        pub(crate) confirm_delivery: bool,
    }

    /// Compute deterministic intent hash binding args, expected CAS version, and mode (1 SHA-256 block).
    #[must_use]
    pub const fn compute_intent_sha256(
        args_hash: &[u8; 32],
        expected_version: u64,
        mode: u8,
    ) -> [u8; 32] {
        let mut buf = [0u8; 50];
        let mut i = 0usize;
        while i < 9 {
            buf[i] = ABI_DOM_INTENT_V1[i];
            i += 1;
        }
        let mut j = 0usize;
        while j < 32 {
            buf[9 + j] = args_hash[j];
            j += 1;
        }
        let vb = expected_version.to_le_bytes();
        let mut k = 0usize;
        while k < 8 {
            buf[41 + k] = vb[k];
            k += 1;
        }
        buf[49] = mode;
        sha256_one_block(&buf)
    }

    /// Validate EVERY capability reference carried by a request; if ANY slot fails (including
    /// secondary slots after slot 0), the entire frame is rejected fail-closed.
    pub(crate) fn validate_all_cap_slots<const CAPS: usize>(
        cspace: &CapSpace<CAPS, CAPS>,
        caps: &[NativeCapRef],
        expected_owner_domain: Option<u32>,
        manifest: &OperationManifest,
    ) -> Result<bool, KernelErrorCode> {
        if caps.len() > usize::from(manifest.max_cap_slots) {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if caps.is_empty() {
            return if manifest_is_public_discovery(manifest) {
                Ok(true)
            } else {
                Err(KernelErrorCode::PermissionDenied)
            };
        }
        let required_primary = manifest_required_cap_rights(manifest);
        for (idx, cap) in caps.iter().enumerate() {
            cap.validate()?;
            let Some(entry) = cspace.lookup_hot(cap.slot, cap.generation) else {
                return Err(KernelErrorCode::InvalidGeneration);
            };
            if entry.kind != cap.object_kind {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            if let Some(owner) = expected_owner_domain
                && entry.owner_domain_id != owner
            {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if (entry.rights & cap.rights_mask) != cap.rights_mask {
                return Err(KernelErrorCode::InvalidRights);
            }
            if idx == 0 && manifest.required_tier != SVC_TIER_T0_READ_ONLY {
                let has_required = (cap.rights_mask & required_primary) == required_primary
                    && (entry.rights & required_primary) == required_primary;
                if !has_required {
                    return Err(KernelErrorCode::InvalidRights);
                }
            }
        }
        Ok(true)
    }

    /// Zero-copy borrowed request view shared by native and framed dispatchers (eliminates 512 B
    /// `args_tlv` copy and duplicate manifest/hash passes).
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct NativeRequestView<'a> {
        pub(crate) domain_id: u16,
        pub(crate) operation_id: u32,
        pub(crate) op_kind: NativeOpKind,
        pub(crate) request_id: u64,
        pub(crate) idempotency_key: u64,
        pub(crate) expected_version: u64,
        pub(crate) approval_id: u64,
        pub(crate) target_uri: &'a CanonicalUri,
        pub(crate) caps: &'a [NativeCapRef],
        pub(crate) args_slice: &'a [u8],
    }

    pub(crate) struct NativeCancelCtx {
        pub(crate) key: ReceiptKey,
        pub(crate) args_hash: [u8; 32],
        pub(crate) args_pfx: [u8; 16],
        pub(crate) uri_pfx: [u8; 16],
    }

    impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
        KernelState<P, CAPS, AUDIT, APPROVALS>
    {
        /// Read-only `NativeOpKind::QueryReceipt` lookup; never consumes budget or triggers side effects.
        pub(crate) fn handle_native_query_receipt(
            &self,
            req: &NativeRequestView<'_>,
            session_badge: u64,
            mut reply: NativeReply,
        ) -> Result<NativeReply, KernelErrorCode> {
            if req.idempotency_key == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let key = ReceiptKey {
                boot_generation: self.boot_generation(),
                session_badge,
                domain_id: req.domain_id,
                tool_id: req.operation_id,
                uri_sha256: req.target_uri.sha256(),
                idempotency_key: req.idempotency_key,
            };
            let Some(found) = self.receipts.lookup(&key).copied() else {
                reply.phase = OperationPhase::Unknown;
                reply.status = KernelErrorCode::ResourceNotFound;
                return Ok(reply);
            };
            reply.status = found.status;
            reply.phase = found.phase;
            reply.receipt_seq = found.receipt_seq;
            reply.audit_chain_prefix = found.audit_chain_prefix;
            reply.approval_id = found.approval_id;
            reply.version_before = found.rev_before;
            reply.version_after = found.rev_after;
            reply.delivery_confirmed = found.delivery_confirmed;
            reply.body[..8].copy_from_slice(&found.permit_id.to_le_bytes());
            Ok(reply)
        }

        /// Handle `NativeOpKind::Cancel` idempotently and fail-closed: committed receipts never
        /// report `Cancelled`, and full unconfirmed receipt tables reject before mutating audit state.
        pub(crate) fn handle_native_cancel(
            &mut self,
            req: &NativeRequestView<'_>,
            ctx: NativeCancelCtx,
            mut reply: NativeReply,
        ) -> Result<NativeReply, KernelErrorCode> {
            if req.idempotency_key != 0 {
                if let Some(existing) = self.receipts.lookup(&ctx.key).copied() {
                    if existing.phase != OperationPhase::Cancelled {
                        let _ = self.record_audit(crate::state::AuditRecordInput {
                            domain_id: req.domain_id,
                            manifest_id: req.operation_id,
                            decision: 0,
                            error_code: KernelErrorCode::ApprovalConflict,
                            policy_epoch: self.policy.epoch(),
                            args_prefix: ctx.args_pfx,
                            uri_prefix: ctx.uri_pfx,
                        })?;
                        reply.status = KernelErrorCode::ApprovalConflict;
                    } else {
                        reply.status = existing.status;
                    }
                    reply.phase = existing.phase;
                    reply.receipt_seq = existing.receipt_seq;
                    reply.audit_chain_prefix = existing.audit_chain_prefix;
                    reply.approval_id = existing.approval_id;
                    reply.version_before = existing.rev_before;
                    reply.version_after = existing.rev_after;
                    reply.delivery_confirmed = existing.delivery_confirmed;
                    return Ok(reply);
                }
                if !self.receipts.can_record(&ctx.key) {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
            }
            if !self.audit.can_append() {
                return Err(KernelErrorCode::ReceiptSeqOverflow);
            }
            let (seq, mac) = self.record_audit(crate::state::AuditRecordInput {
                domain_id: req.domain_id,
                manifest_id: req.operation_id,
                decision: 0,
                error_code: KernelErrorCode::InvalidRequest,
                policy_epoch: self.policy.epoch(),
                args_prefix: ctx.args_pfx,
                uri_prefix: ctx.uri_pfx,
            })?;
            let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            if req.idempotency_key != 0 {
                self.receipts.record(ReceiptEntry {
                    key: ctx.key,
                    intent_sha256: compute_intent_sha256(&ctx.args_hash, req.expected_version, 2),
                    phase: OperationPhase::Cancelled,
                    status: KernelErrorCode::InvalidRequest,
                    receipt_seq: seq,
                    audit_chain_prefix: prefix,
                    approval_id: req.approval_id,
                    permit_id: 0,
                    rev_before: req.expected_version,
                    rev_after: req.expected_version,
                    delivery_confirmed: true,
                    updated_tick: self.tick(),
                })?;
            }
            reply.status = KernelErrorCode::InvalidRequest;
            reply.phase = OperationPhase::Cancelled;
            reply.receipt_seq = seq;
            reply.audit_chain_prefix = prefix;
            Ok(reply)
        }
    }
}
