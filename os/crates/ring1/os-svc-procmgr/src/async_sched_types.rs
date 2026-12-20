//! Value types for Ring 1 cooperative async task scheduling (`#![no_std]`, zero heap).

use os_abi::async_abi::{AsyncEventKind, AsyncPriorityClass};

/// Live Ring 1 cooperative async scheduler telemetry (zero hardcoded numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AsyncSchedStats {
    pub active_tasks: u16,
    pub ready_foreground: u16,
    pub ready_control: u16,
    pub ready_background: u16,
    pub waiting_io: u16,
    pub pending_cancels: u16,
    pub total_spawned: u64,
    pub total_completed: u64,
    pub total_cancelled: u64,
    pub total_failed: u64,
    pub sqe_batches_staged: u64,
    pub cqe_wakeups: u64,
}

/// Specification for spawning a Ring 1 cooperative async task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncTaskSpec {
    pub domain_id: u32,
    pub task_token: u64,
    pub priority: AsyncPriorityClass,
    pub budget_tokens: u32,
    pub dep_mask: u64,
    pub event_kind: AsyncEventKind,
    pub target_cap_slot: u32,
    pub target_cap_gen: u32,
    pub deadline_or_arg0: u64,
    pub arg2: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingCancel {
    pub(crate) domain_id: u32,
    pub(crate) cancel_epoch: u32,
    pub(crate) task_token: u64,
    pub(crate) event_kind: u16,
    pub(crate) slot_hint: u16,
}

impl PendingCancel {
    pub(crate) const EMPTY: Self = Self {
        domain_id: 0,
        cancel_epoch: 0,
        task_token: 0,
        event_kind: AsyncEventKind::TIMER_ARM.0,
        slot_hint: 0,
    };
}
