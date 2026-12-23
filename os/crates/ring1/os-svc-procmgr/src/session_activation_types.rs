//! Pure data types for zero-heap Ring 1 on-demand session service activation
//! (`os-svc-procmgr`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::operation_abi::ProcessRealm;

/// Request flags for on-demand session service activation.
pub const ACT_FLAG_ALLOW_SHARED: u16 = 1 << 0;
pub const ACT_FLAG_PREVIEW_ONLY: u16 = 1 << 1;
/// Forbidden privilege escalation flag (foreground input/focus/approval channel).
pub const ACT_FLAG_PRIVILEGED_UI: u16 = 1 << 2;

/// Strict session-scoped service instance lifecycle FSM (`Absent -> Starting -> Ready -> Closing -> Reaped`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionInstanceState {
    #[default]
    Absent = 0,
    Starting = 1,
    Ready = 2,
    Closing = 3,
    Reaped = 4,
    Quarantined = 5,
}

/// Key #1: Create-request deduplication key (decoupled from instance key and business effect key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreateReqDedupKey {
    pub caller_channel_gen: u32,
    pub req_seq: u32,
    pub canonical_args_hash: u64,
}

/// Key #2: Semantic process-instance identity (full field equality; never hash-only collision).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionInstanceKey {
    pub service_id: u32,
    pub image_sha256_prefix: u64,
    pub session_gen: u32,
    pub workspace_gen: u32,
    pub scope_hash: u64,
    pub policy_epoch: u32,
    /// Owner app instance ID when private; authorized shared group ID when `ALLOW_SHARED`.
    pub isolation_owner_or_group: u32,
    pub shared: bool,
}

/// Input specification for one bounded on-demand activation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationRequest {
    pub dedup: CreateReqDedupKey,
    pub instance_key: SessionInstanceKey,
    pub target_realm: ProcessRealm,
    pub principal_id: u32,
    pub allowed_ops_mask: u64,
    pub lease_ttl_ticks: u64,
    pub idle_ttl_ticks: u64,
    pub common_budget_pages: u32,
    pub flags: u16,
    pub now_tick: u64,
}

/// Compact lease handle returned on activation/ready promotion (`16 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionLeaseHandle {
    pub lease_slot: u16,
    pub instance_slot: u16,
    pub lease_gen: u32,
    pub instance_gen: u32,
}

/// Outcome of `request_activation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationOutcome {
    PreviewEligible {
        would_reuse: bool,
    },
    WaiterQueued {
        instance_slot: u16,
        instance_gen: u32,
        waiter_slot: u16,
        deduplicated: bool,
    },
    LeaseIssued {
        lease: SessionLeaseHandle,
        reused_instance: bool,
        deduplicated: bool,
    },
}

/// Per-instance record in `SessionActivationTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInstanceRecord {
    pub state: SessionInstanceState,
    pub key: SessionInstanceKey,
    pub instance_gen: u32,
    pub idle_gen: u32,
    pub idle_deadline_tick: u64,
    pub idle_ttl_ticks: u64,
    pub active_leases: u16,
    pub inflight_calls: u16,
    pub waiter_count: u16,
}

impl SessionInstanceRecord {
    pub(crate) const EMPTY: Self = Self {
        state: SessionInstanceState::Absent,
        key: SessionInstanceKey {
            service_id: 0,
            image_sha256_prefix: 0,
            session_gen: 0,
            workspace_gen: 0,
            scope_hash: 0,
            policy_epoch: 0,
            isolation_owner_or_group: 0,
            shared: false,
        },
        instance_gen: 0,
        idle_gen: 0,
        idle_deadline_tick: 0,
        idle_ttl_ticks: 0,
        active_leases: 0,
        inflight_calls: 0,
        waiter_count: 0,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActivationWaiter {
    pub active: bool,
    pub instance_slot: u16,
    pub instance_gen: u32,
    pub dedup: CreateReqDedupKey,
    pub principal_id: u32,
    pub allowed_ops_mask: u64,
    pub lease_ttl_ticks: u64,
}

impl ActivationWaiter {
    pub(crate) const EMPTY: Self = Self {
        active: false,
        instance_slot: 0,
        instance_gen: 0,
        dedup: CreateReqDedupKey {
            caller_channel_gen: 0,
            req_seq: 0,
            canonical_args_hash: 0,
        },
        principal_id: 0,
        allowed_ops_mask: 0,
        lease_ttl_ticks: 0,
    };
}

/// Bound per-client service lease record (isolated from Ring 0 raw pointers & system channels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLeaseRecord {
    pub active: bool,
    pub lease_gen: u32,
    pub instance_slot: u16,
    pub instance_gen: u32,
    pub dedup: CreateReqDedupKey,
    pub principal_id: u32,
    pub allowed_ops_mask: u64,
    pub expires_tick: u64,
}

impl SessionLeaseRecord {
    pub(crate) const EMPTY: Self = Self {
        active: false,
        lease_gen: 0,
        instance_slot: 0,
        instance_gen: 0,
        dedup: CreateReqDedupKey {
            caller_channel_gen: 0,
            req_seq: 0,
            canonical_args_hash: 0,
        },
        principal_id: 0,
        allowed_ops_mask: 0,
        expires_tick: 0,
    };
}
