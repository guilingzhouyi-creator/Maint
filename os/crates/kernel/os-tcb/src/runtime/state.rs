//! Kernel state root: strict boot initialization, CSPRNG audit key, trusted endpoint
//! registry, isolated caller/approval event queues, receipt/reply tables, Ring0ClientPort.

use os_abi::Ring0ClientPort;
use os_abi::arch_port::ArchPort;
use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::error::KernelErrorCode;

use crate::cspace::{CapEntry, CapSpace};
use crate::endpoint_ctx::{
    EndpointRegistry, IsolatedEventQueue, KernelEvent, RegisteredEndpoint, TrustedEndpointHandle,
};
use crate::governance::AuditRing;
use crate::governance::approval::{ApprovalEndpointProof, ApprovalQueue, ApprovalRecord};
use crate::governance::gate::{GateRequest, KernelPermit};
use crate::governance::receipt::{ReceiptKey, ReceiptTable};
use crate::governance::static_policy::PolicyState;
use crate::ipc::ReplyTable;
use crate::manifest::ManifestTable;
use crate::objects::budget::BudgetContext;

/// Fixed-capacity kernel event queue size for `poll_event` and `poll_approval_event`.
pub const KERNEL_EVENT_SLOTS: usize = 8;
/// Fixed-capacity kernel receipt table size (matches 16 registered endpoint capacity).
pub const KERNEL_RECEIPT_SLOTS: usize = 16;
/// Maximum encoded event frame bytes.
pub const KERNEL_EVENT_FRAME_BYTES: usize = crate::endpoint_ctx::KERNEL_EVENT_FRAME_BYTES;

/// Root kernel state holding all TCB tables (hot-first / cold-last layout, zero heap).
#[derive(Debug)]
pub struct KernelState<
    P: ArchPort,
    const CAPS: usize = 64,
    const AUDIT: usize = 32,
    const APPROVALS: usize = 16,
> {
    // Hot Path 0 / Path 1 execution metadata (top cache lines).
    pub(crate) tick: u64,
    pub(crate) boot_generation: u64,
    pub(crate) next_permit_id: u64,
    pub(crate) approval_endpoint_badge_value: u64,
    pub(crate) approver_handle_value: Option<TrustedEndpointHandle>,
    pub(crate) manifests: ManifestTable<'static>,
    pub(crate) budget: BudgetContext,
    pub(crate) endpoints: EndpointRegistry<16>,
    pub(crate) cspace: CapSpace<CAPS, CAPS>,
    pub(crate) policy: PolicyState,
    // Medium/cold state (audit ring, receipts, approvals, replies, isolated event queues).
    pub(crate) audit: AuditRing<AUDIT>,
    pub(crate) receipts: ReceiptTable<KERNEL_RECEIPT_SLOTS>,
    pub(crate) approvals: ApprovalQueue<APPROVALS>,
    pub(crate) replies: ReplyTable<16>,
    pub(crate) caller_events: IsolatedEventQueue<KERNEL_EVENT_SLOTS>,
    pub(crate) approval_events: IsolatedEventQueue<KERNEL_EVENT_SLOTS>,
    pub(crate) arch: P,
}

const _: () = {
    assert!(core::mem::size_of::<KernelState<os_abi::arch_port::ArchStub, 64, 32, 16>>() <= 19_456);
};

/// Canonical audit log entry input passed into [`KernelState::record_audit`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditRecordInput {
    pub(crate) domain_id: u16,
    pub(crate) manifest_id: u32,
    pub(crate) decision: u8,
    pub(crate) error_code: KernelErrorCode,
    pub(crate) policy_epoch: u64,
    pub(crate) args_prefix: [u8; 16],
    pub(crate) uri_prefix: [u8; 16],
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    pub fn advance_tick(&mut self, delta: u64) -> Result<u64, KernelErrorCode> {
        let next = self
            .tick
            .checked_add(delta)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        self.tick = next;
        Ok(next)
    }

    #[must_use]
    pub const fn approval_endpoint_badge(&self) -> u64 {
        self.approval_endpoint_badge_value
    }

    #[must_use]
    pub const fn approver_handle(&self) -> Option<TrustedEndpointHandle> {
        self.approver_handle_value
    }

    #[must_use]
    pub const fn policy(&self) -> &PolicyState {
        &self.policy
    }

    #[must_use]
    pub const fn audit(&self) -> &AuditRing<AUDIT> {
        &self.audit
    }

    /// Non-destructively borrow oldest unsealed Ring 0 MAC audit entries for Ring 1 sealing.
    #[must_use]
    pub fn borrow_audit_batch(
        &self,
        out: &mut [os_abi::audit::MacAuditEntry],
    ) -> Option<crate::governance::AuditBatchLease> {
        self.audit.borrow_batch(out)
    }

    /// Release borrowed Ring 0 audit slots after Ring 1 confirms contiguous durable sealing.
    pub fn ack_audit_batch(
        &mut self,
        first_seq: u64,
        last_seq_inclusive: u64,
    ) -> Result<usize, os_abi::error::KernelErrorCode> {
        self.audit.ack_batch(first_seq, last_seq_inclusive)
    }

    #[must_use]
    pub const fn budget(&self) -> &BudgetContext {
        &self.budget
    }

    pub fn budget_mut(&mut self) -> &mut BudgetContext {
        &mut self.budget
    }

    #[must_use]
    pub const fn cspace(&self) -> &CapSpace<CAPS, CAPS> {
        &self.cspace
    }

    pub fn cspace_mut(&mut self) -> &mut CapSpace<CAPS, CAPS> {
        &mut self.cspace
    }

    #[must_use]
    pub const fn receipts(&self) -> &ReceiptTable<KERNEL_RECEIPT_SLOTS> {
        &self.receipts
    }

    pub fn replies_mut(&mut self) -> &mut ReplyTable<16> {
        &mut self.replies
    }

    #[must_use]
    pub const fn approvals_len(&self) -> usize {
        APPROVALS
    }

    pub fn approval_record(
        &self,
        approver: TrustedEndpointHandle,
        approval_id: u64,
    ) -> Result<&ApprovalRecord, KernelErrorCode> {
        let ep = self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.approvals
            .find(approval_id)
            .ok_or(KernelErrorCode::ResourceNotFound)
    }

    /// Register a trusted kernel endpoint (Caller / Service / ControlPlane / Approver).
    pub fn register_endpoint(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        self.endpoints.register(endpoint)
    }

    /// Authenticate a trusted caller endpoint handle (fail closed on stale/revoked generation).
    pub fn authenticate_endpoint(
        &self,
        caller: TrustedEndpointHandle,
    ) -> Result<RegisteredEndpoint, KernelErrorCode> {
        self.endpoints.authenticate(caller).copied()
    }

    /// Revoke an existing endpoint handle (bumps generation so stale handles fail closed).
    pub fn revoke_endpoint(
        &mut self,
        handle: TrustedEndpointHandle,
    ) -> Result<(), KernelErrorCode> {
        self.endpoints.revoke(handle)
    }

    /// Confirm reply delivery for an existing receipt belonging to `caller`.
    pub fn confirm_receipt_delivery(
        &mut self,
        caller: TrustedEndpointHandle,
        key: &ReceiptKey,
    ) -> Result<(), KernelErrorCode> {
        let ep = self.endpoints.authenticate(caller)?;
        if ep.session_badge != key.session_badge || key.boot_generation != self.boot_generation {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.receipts.confirm_delivery(key)
    }

    /// Read-only access to the approval queue.
    #[must_use]
    pub const fn approvals(&self) -> &ApprovalQueue<APPROVALS> {
        &self.approvals
    }

    /// Install a root capability (kernel retype / initial CSpace setup).
    pub fn install_root_cap(&mut self, entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        self.cspace.install_root(entry)
    }

    /// Native full-binding approval response using the 184-byte `ElicitationRespondPayload`
    /// authenticated strictly through a registered `Approver` endpoint handle.
    pub fn approval_respond_payload(
        &mut self,
        approver: TrustedEndpointHandle,
        payload: &ElicitationRespondPayload,
    ) -> Result<(), KernelErrorCode> {
        let ep = *self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let proof = ApprovalEndpointProof::issue(ep.session_badge);
        let profile_sha = self.policy.sha256();
        self.approvals
            .respond_payload(&proof, payload, &profile_sha, self.tick)
    }

    /// Request an approval record (kernel CSPRNG nonce); queues event strictly into the
    /// isolated approval event queue (ordinary `poll_event` can never drain it).
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval(
        &mut self,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
    ) -> Result<u64, KernelErrorCode> {
        let record = self.approvals.request(
            &mut self.arch,
            self.tick,
            ttl_ticks,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            self.budget.id,
            self.budget.generation,
        )?;
        self.approval_events
            .push_event(KernelEvent::new(1, 0, 0, record.approval_id))?;
        Ok(record.approval_id)
    }

    /// Poll the isolated approval event queue (strictly restricted to `Approver` endpoints).
    pub fn poll_approval_event(
        &mut self,
        approver: TrustedEndpointHandle,
        out_frame: &mut [u8],
    ) -> Result<Option<usize>, KernelErrorCode> {
        let ep = self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.approval_events.pop_into(out_frame)
    }

    /// Mint a linear permit via the governance gate (public helper for tests/kernel ops).
    pub fn evaluate_gate(
        &mut self,
        req: &GateRequest<'_>,
    ) -> Result<KernelPermit, KernelErrorCode> {
        let now = self.tick;
        crate::governance::gate::evaluate_and_mint(
            &self.policy,
            &mut self.approvals,
            &mut self.budget,
            now,
            &mut self.next_permit_id,
            req,
        )
    }

    /// Record an audit decision; fails closed on sequence or unsealed ring overflow.
    pub(crate) fn record_audit(
        &mut self,
        input: AuditRecordInput,
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        self.audit.append(
            input.domain_id,
            input.manifest_id,
            input.decision,
            input.error_code as u16,
            input.policy_epoch,
            input.args_prefix,
            input.uri_prefix,
        )
    }

    pub(crate) fn audit_reject_raw(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        err: KernelErrorCode,
        policy_epoch: u64,
        args_prefix: [u8; 16],
        uri_prefix: [u8; 16],
    ) -> KernelErrorCode {
        let _ = self.record_audit(AuditRecordInput {
            domain_id,
            manifest_id: tool_id,
            decision: 0,
            error_code: err,
            policy_epoch,
            args_prefix,
            uri_prefix,
        });
        err
    }

    /// Push a bounded ordinary caller event frame (never mixed with approval events).
    pub fn push_event(
        &mut self,
        kind: u16,
        subject_id: u64,
        detail: u32,
    ) -> Result<(), KernelErrorCode> {
        self.caller_events
            .push_event(KernelEvent::new(kind, 0, detail, subject_id))
    }
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize> Ring0ClientPort
    for KernelState<P, CAPS, AUDIT, APPROVALS>
{
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode> {
        self.dispatch_port_frame(request, out_reply)
    }

    /// Polls ONLY the ordinary caller event queue; approval events are isolated and cannot be
    /// read or drained via `poll_event`.
    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        self.caller_events.pop_into(out_frame)
    }
}

// ── Consolidated Submodule: `driver_slots` ─────────────────────────────────────
/// Generalized Ring 0 isolated driver slot registry (`#![no_std]`, `#![forbid(unsafe_code)]`,
/// zero heap, DOD fixed-capacity descriptor array).
///
/// Replaces hardcoded `slot == SLOT_BLKDRV` branching with per-driver lifecycle tracking,
/// independent restart budgets, monotonic grant epochs, and automatic fail-closed quarantine.
pub mod driver_slots {
    use os_abi::error::KernelErrorCode;

    /// Isolated Tier 1 user-space driver class handled by `DriverSlotRegistry`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DriverSlotKind {
        #[default]
        None = 0,
        Block = 1,
        Input = 2,
        Display = 3,
        Network = 4,
    }

    /// Lifecycle state of an isolated `DriverHost` CPL3 slot.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DriverSlotState {
        #[default]
        Unregistered = 0,
        Unbound = 1,
        Bound = 2,
        Crashed = 3,
        Quarantined = 4,
    }

    /// Compact 32-byte per-driver descriptor (4 descriptors = 128 B = 2 cache lines).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DriverSlotDesc {
        pub slot_idx: u8,
        pub kind: DriverSlotKind,
        pub state: DriverSlotState,
        pub restart_count: u8,
        pub max_restarts: u8,
        pub requires_iommu: u8,
        pub reserved0: u16,
        pub domain_id: u32,
        pub grant_epoch: u32,
        pub total_faults: u32,
        pub last_fault_vector: u32,
        pub reserved1: u64,
    }

    const _: () = assert!(core::mem::size_of::<DriverSlotDesc>() == 32);

    impl DriverSlotDesc {
        pub const EMPTY: Self = Self {
            slot_idx: 0,
            kind: DriverSlotKind::None,
            state: DriverSlotState::Unregistered,
            restart_count: 0,
            max_restarts: 0,
            requires_iommu: 0,
            reserved0: 0,
            domain_id: 0,
            grant_epoch: 0,
            total_faults: 0,
            last_fault_vector: 0,
            reserved1: 0,
        };
    }

    /// Fixed-capacity Ring 0 registry for independent CPL3 driver processes (`BLKDRV`, `INPUTDRV`, ...).
    #[derive(Debug, Clone, Copy)]
    pub struct DriverSlotRegistry<const MAX_DRIVERS: usize = 4> {
        entries: [DriverSlotDesc; MAX_DRIVERS],
    }

    impl<const MAX_DRIVERS: usize> Default for DriverSlotRegistry<MAX_DRIVERS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_DRIVERS: usize> DriverSlotRegistry<MAX_DRIVERS> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                entries: [DriverSlotDesc::EMPTY; MAX_DRIVERS],
            }
        }

        fn find_index(&self, slot_idx: usize) -> Option<usize> {
            let mut i = 0usize;
            while i < MAX_DRIVERS {
                let e = &self.entries[i];
                if e.state != DriverSlotState::Unregistered && usize::from(e.slot_idx) == slot_idx {
                    return Some(i);
                }
                i += 1;
            }
            None
        }

        /// Register (or re-register on boot) an isolated driver slot with an explicit restart ceiling.
        #[cold]
        pub fn register_driver(
            &mut self,
            slot_idx: u8,
            kind: DriverSlotKind,
            domain_id: u32,
            requires_iommu: bool,
            max_restarts: u8,
        ) -> Result<(), KernelErrorCode> {
            if kind == DriverSlotKind::None || domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let slot_i = if let Some(idx) = self.find_index(usize::from(slot_idx)) {
                idx
            } else {
                let mut free = MAX_DRIVERS;
                let mut i = 0usize;
                while i < MAX_DRIVERS {
                    if self.entries[i].state == DriverSlotState::Unregistered {
                        free = i;
                        break;
                    }
                    i += 1;
                }
                if free >= MAX_DRIVERS {
                    return Err(KernelErrorCode::CapTableFull);
                }
                free
            };
            self.entries[slot_i] = DriverSlotDesc {
                slot_idx,
                kind,
                state: DriverSlotState::Unbound,
                restart_count: 0,
                max_restarts: max_restarts.max(1),
                requires_iommu: u8::from(requires_iommu),
                reserved0: 0,
                domain_id,
                grant_epoch: 0,
                total_faults: 0,
                last_fault_vector: 0,
                reserved1: 0,
            };
            Ok(())
        }

        #[must_use]
        pub fn lookup(&self, slot_idx: usize) -> Option<&DriverSlotDesc> {
            self.find_index(slot_idx).and_then(|i| self.entries.get(i))
        }

        /// Bind (or rebind after crash within restart budget), returning the new monotonic grant epoch.
        #[cold]
        pub fn bind_slot(&mut self, slot_idx: usize) -> Result<u32, KernelErrorCode> {
            let Some(e) = self
                .find_index(slot_idx)
                .and_then(|i| self.entries.get_mut(i))
            else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            if e.state == DriverSlotState::Quarantined {
                return Err(KernelErrorCode::Suspended);
            }
            if e.state == DriverSlotState::Crashed {
                if e.restart_count >= e.max_restarts {
                    e.state = DriverSlotState::Quarantined;
                    return Err(KernelErrorCode::Suspended);
                }
                e.restart_count += 1;
            }
            e.grant_epoch = e.grant_epoch.wrapping_add(1).max(1);
            e.state = DriverSlotState::Bound;
            Ok(e.grant_epoch)
        }

        /// Record a hardware/protocol fault on one isolated driver slot without affecting any other slot.
        /// Transitions automatically to `Quarantined` once `restart_count >= max_restarts`.
        #[cold]
        pub fn record_fault(
            &mut self,
            slot_idx: usize,
            fault_vector: u32,
        ) -> Result<DriverSlotState, KernelErrorCode> {
            let Some(e) = self
                .find_index(slot_idx)
                .and_then(|i| self.entries.get_mut(i))
            else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            e.total_faults = e.total_faults.wrapping_add(1);
            e.last_fault_vector = fault_vector;
            e.state = if e.restart_count >= e.max_restarts {
                DriverSlotState::Quarantined
            } else {
                DriverSlotState::Crashed
            };
            Ok(e.state)
        }

        /// Revoke an active grant and transition the slot back to `Unbound` (unless quarantined).
        pub fn revoke_slot(&mut self, slot_idx: usize) -> Result<(), KernelErrorCode> {
            let Some(e) = self
                .find_index(slot_idx)
                .and_then(|i| self.entries.get_mut(i))
            else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            if e.state != DriverSlotState::Quarantined {
                e.state = DriverSlotState::Unbound;
            }
            Ok(())
        }

        /// Aggregate `(registered, bound, quarantined, total_restarts)` across isolated driver slots.
        #[must_use]
        pub fn summary(&self) -> (u8, u8, u8, u32) {
            let (mut reg, mut bound, mut quar, mut restarts) = (0u8, 0u8, 0u8, 0u32);
            for e in &self.entries {
                if e.state != DriverSlotState::Unregistered {
                    reg += 1;
                    restarts += u32::from(e.restart_count);
                    bound += u8::from(e.state == DriverSlotState::Bound);
                    quar += u8::from(e.state == DriverSlotState::Quarantined);
                }
            }
            (reg, bound, quar, restarts)
        }

        pub fn clear_all(&mut self) {
            self.entries = [DriverSlotDesc::EMPTY; MAX_DRIVERS];
        }
    }
}

// ── Consolidated Submodule: `untyped` ─────────────────────────────────────
/// Typed untyped memory (retype source) with monotonic allocation and conservation checks.
pub mod untyped {
    use os_abi::error::KernelErrorCode;
    use os_abi::page_grant::UntypedDesc;

    /// One untyped memory region that can be retyped into kernel objects in fixed-size chunks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UntypedRegion {
        pub region_id: u64,
        pub owner_domain_id: u32,
        pub base_offset: u64,
        pub size_bytes: u64,
        pub free_offset: u64,
        pub revocation_epoch: u64,
        pub cap_id: u32,
        pub cap_generation: u32,
    }

    impl UntypedRegion {
        /// Build a region from a canonical ABI descriptor, validating all invariants.
        pub fn from_desc(desc: &UntypedDesc, cap_generation: u32) -> Result<Self, KernelErrorCode> {
            desc.validate()?;
            Ok(Self {
                region_id: desc.region_id,
                owner_domain_id: desc.owner_domain_id,
                base_offset: desc.free_offset,
                size_bytes: desc.size_bytes,
                free_offset: desc.free_offset,
                revocation_epoch: desc.revocation_epoch,
                cap_id: desc.cap_id,
                cap_generation,
            })
        }

        #[must_use]
        pub const fn remaining_bytes(&self) -> u64 {
            self.size_bytes.saturating_sub(self.free_offset)
        }

        /// Retype `bytes` (must be a non-zero power-of-two-aligned page size) from the region.
        /// Uses checked arithmetic and exhausts fail-closed (`QuotaExceeded`).
        pub fn retype(&mut self, bytes: u64, align: u64) -> Result<(u64, u64), KernelErrorCode> {
            if bytes == 0 || align == 0 || !align.is_power_of_two() || !bytes.is_multiple_of(align)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let aligned = self
                .free_offset
                .checked_add(align - 1)
                .ok_or(KernelErrorCode::QuotaExceeded)?
                & !(align - 1);
            let end = aligned
                .checked_add(bytes)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            let limit = self
                .base_offset
                .checked_add(self.size_bytes)
                .ok_or(KernelErrorCode::InternalCorruption)?;
            if end > limit {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.free_offset = end;
            Ok((aligned, bytes))
        }

        /// Conservation invariant: consumed bytes never exceed region size and offsets stay ordered.
        #[must_use]
        pub const fn is_conserved(&self) -> bool {
            self.free_offset >= self.base_offset
                && self.free_offset - self.base_offset <= self.size_bytes
        }
    }
}
