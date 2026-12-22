//! Ring 2 User Job descriptor, spawn request, and telemetry types (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::UserJobState;

/// Policy flag forbidding a Ring 2 job (including external `EXT_BASE` kinds) from acquiring foreground focus.
pub const JOB_FLAG_FORBID_FOREGROUND: u16 = 1 << 0;

/// Open Ring 2 user-space job classification (`1..=4` built-in kinds; `>= 0x8000` external extensions).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserJobKind(pub u16);

impl UserJobKind {
    pub const INTERACTIVE_COMMAND: Self = Self(1);
    pub const TYPED_PIPELINE_GROUP: Self = Self(2);
    pub const BACKGROUND_AGENT_TASK: Self = Self(3);
    pub const USER_APPLICATION: Self = Self(4);
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 >= 1 && self.0 <= 4) || self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn default_policy_flags(self) -> u16 {
        if self.0 == Self::BACKGROUND_AGENT_TASK.0 {
            JOB_FLAG_FORBID_FOREGROUND
        } else {
            0
        }
    }
}

/// Receipt returned by [`UserProcBackendPort::drain_session_resources`] during session teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionDrainReceipt {
    pub mounts_unmounted: u32,
    pub approvals_drained: u32,
    pub pending_mounts: u32,
    pub pending_approvals: u32,
}

impl SessionDrainReceipt {
    #[inline(always)]
    #[must_use]
    pub const fn is_fully_drained(&self) -> bool {
        self.pending_mounts == 0 && self.pending_approvals == 0
    }
}

/// Lower-domain execution & session teardown port decoupling Ring 2 `UserProcessManager`
/// from Ring 1/Ring 0 namespace mounts, approval queues, and execution contexts.
pub trait UserProcBackendPort {
    fn on_job_spawned(
        &mut self,
        job_id: u32,
        session_id: u32,
        domain_id: u32,
        kind: UserJobKind,
    ) -> Result<(), KernelErrorCode>;

    fn on_job_cancelled(
        &mut self,
        job_id: u32,
        session_id: u32,
        domain_id: u32,
    ) -> Result<(), KernelErrorCode>;

    fn drain_session_resources(
        &mut self,
        session_id: u32,
    ) -> Result<SessionDrainReceipt, KernelErrorCode>;
}

impl UserProcBackendPort for () {
    #[inline(always)]
    fn on_job_spawned(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
        _kind: UserJobKind,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    #[inline(always)]
    fn on_job_cancelled(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    #[inline(always)]
    fn drain_session_resources(
        &mut self,
        _session_id: u32,
    ) -> Result<SessionDrainReceipt, KernelErrorCode> {
        Ok(SessionDrainReceipt::default())
    }
}

/// Request specification to launch one Ring 2 user job inside an authenticated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobSpawnSpec<'a> {
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub policy_flags: u16,
    pub foreground: bool,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub requested_rights: u32,
    pub mem_pages_quota: u64,
    pub stage_count: u8,
    pub label: &'a str,
}

/// Stored metadata for one Ring 2 user job slot (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobRecord {
    pub job_id: u32,
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub policy_flags: u16,
    pub state: UserJobState,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub stage_count: u8,
    pub mem_pages_quota: u64,
    pub started_tick: u64,
    pub finished_tick: u64,
    pub exit_code: i32,
    pub receipt_id: u64,
    pub completed_stages: u8,
    pub label: [u8; 96],
    pub label_len: u8,
}

impl UserJobRecord {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; overwritten by `reset()`.
    pub(crate) const ZERO: Self = Self {
        job_id: 0,
        session_id: 0,
        group_id: 0,
        kind: UserJobKind(0),
        policy_flags: 0,
        state: UserJobState::Queued,
        target_user_domain: 0,
        requested_tier: 0,
        stage_count: 0,
        mem_pages_quota: 0,
        started_tick: 0,
        finished_tick: 0,
        exit_code: 0,
        receipt_id: 0,
        completed_stages: 0,
        label: [0u8; 96],
        label_len: 0,
    };

    pub(crate) const fn empty() -> Self {
        Self {
            job_id: 0,
            session_id: 0,
            group_id: 0,
            kind: UserJobKind::INTERACTIVE_COMMAND,
            policy_flags: 0,
            state: UserJobState::Queued,
            target_user_domain: 0,
            requested_tier: 0,
            stage_count: 1,
            mem_pages_quota: 0,
            started_tick: 0,
            finished_tick: 0,
            exit_code: 0,
            receipt_id: 0,
            completed_stages: 0,
            label: [0u8; 96],
            label_len: 0,
        }
    }

    #[must_use]
    pub fn label_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(&self.label, usize::from(self.label_len))
    }
}

/// Snapshot counters for Ring 2 user process manager telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserProcStats {
    pub live_sessions: usize,
    pub active_jobs: usize,
    pub foreground_jobs: usize,
    pub background_jobs: usize,
    pub total_spawned: u64,
    pub total_cancelled: u64,
    pub total_completed: u64,
}
