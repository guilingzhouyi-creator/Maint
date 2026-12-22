//! Authoritative 18-state interactive/plan operation lifecycle FSM (`#![no_std]`, 0 unsafe).

use crate::state_machine::ConstFsm;

/// Authoritative 18-state interactive/plan operation lifecycle (`CONSOLE_ARCHITECTURE.md` §4.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlanLifecyclePhase {
    #[default]
    Draft = 0,
    Invalid = 1,
    Blocked = 2,
    ReadResult = 3,
    Preview = 4,
    AwaitApproval = 5,
    CommitReady = 6,
    Running = 7,
    CancelRequested = 8,
    UnknownOutcome = 9,
    Succeeded = 10,
    Failed = 11,
    Cancelled = 12,
    Partial = 13,
    NeedsRecovery = 14,
    Denied = 15,
    Expired = 16,
    Stale = 17,
}

impl PlanLifecyclePhase {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Draft),
            1 => Some(Self::Invalid),
            2 => Some(Self::Blocked),
            3 => Some(Self::ReadResult),
            4 => Some(Self::Preview),
            5 => Some(Self::AwaitApproval),
            6 => Some(Self::CommitReady),
            7 => Some(Self::Running),
            8 => Some(Self::CancelRequested),
            9 => Some(Self::UnknownOutcome),
            10 => Some(Self::Succeeded),
            11 => Some(Self::Failed),
            12 => Some(Self::Cancelled),
            13 => Some(Self::Partial),
            14 => Some(Self::NeedsRecovery),
            15 => Some(Self::Denied),
            16 => Some(Self::Expired),
            17 => Some(Self::Stale),
            _ => None,
        }
    }
}

const fn pbit(p: PlanLifecyclePhase) -> u32 {
    1u32 << (p as u8)
}

/// Compile-time 18-state authoritative plan/operation lifecycle transition matrix.
///
/// Terminal outcomes (`Invalid`, `Blocked`, `ReadResult`, `Succeeded`, `Failed`, `Cancelled`,
/// `Denied`, `Expired`, `Stale`) are strictly absorbing. `Partial` and `NeedsRecovery` are
/// recoverable reconciliation states that permit per-target forward progress without blind
/// whole-group re-execution.
pub const PLAN_LIFECYCLE_FSM: ConstFsm<18> = ConstFsm::new(
    [
        // 0: Draft -> Invalid | Blocked | ReadResult | Preview
        pbit(PlanLifecyclePhase::Invalid)
            | pbit(PlanLifecyclePhase::Blocked)
            | pbit(PlanLifecyclePhase::ReadResult)
            | pbit(PlanLifecyclePhase::Preview),
        0, // 1: Invalid (absorbing)
        0, // 2: Blocked (absorbing)
        0, // 3: ReadResult (absorbing)
        // 4: Preview -> AwaitApproval | CommitReady | Blocked | Stale
        pbit(PlanLifecyclePhase::AwaitApproval)
            | pbit(PlanLifecyclePhase::CommitReady)
            | pbit(PlanLifecyclePhase::Blocked)
            | pbit(PlanLifecyclePhase::Stale),
        // 5: AwaitApproval -> CommitReady | Denied | Expired | Stale
        pbit(PlanLifecyclePhase::CommitReady)
            | pbit(PlanLifecyclePhase::Denied)
            | pbit(PlanLifecyclePhase::Expired)
            | pbit(PlanLifecyclePhase::Stale),
        // 6: CommitReady -> Running | Denied | Stale
        pbit(PlanLifecyclePhase::Running)
            | pbit(PlanLifecyclePhase::Denied)
            | pbit(PlanLifecyclePhase::Stale),
        // 7: Running -> CancelRequested | UnknownOutcome | Succeeded | Failed | Partial | NeedsRecovery
        pbit(PlanLifecyclePhase::CancelRequested)
            | pbit(PlanLifecyclePhase::UnknownOutcome)
            | pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed)
            | pbit(PlanLifecyclePhase::Partial)
            | pbit(PlanLifecyclePhase::NeedsRecovery),
        // 8: CancelRequested -> Cancelled | Succeeded | Failed | Partial | NeedsRecovery | UnknownOutcome
        pbit(PlanLifecyclePhase::Cancelled)
            | pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed)
            | pbit(PlanLifecyclePhase::Partial)
            | pbit(PlanLifecyclePhase::NeedsRecovery)
            | pbit(PlanLifecyclePhase::UnknownOutcome),
        // 9: UnknownOutcome -> Succeeded | Failed | Cancelled | Partial | NeedsRecovery
        pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed)
            | pbit(PlanLifecyclePhase::Cancelled)
            | pbit(PlanLifecyclePhase::Partial)
            | pbit(PlanLifecyclePhase::NeedsRecovery),
        0, // 10: Succeeded (absorbing)
        0, // 11: Failed (absorbing)
        0, // 12: Cancelled (absorbing)
        // 13: Partial -> NeedsRecovery | Succeeded | Failed (per-target reconciliation)
        pbit(PlanLifecyclePhase::NeedsRecovery)
            | pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed),
        // 14: NeedsRecovery -> Succeeded | Failed | Cancelled | Partial
        pbit(PlanLifecyclePhase::Succeeded)
            | pbit(PlanLifecyclePhase::Failed)
            | pbit(PlanLifecyclePhase::Cancelled)
            | pbit(PlanLifecyclePhase::Partial),
        0, // 15: Denied (absorbing)
        0, // 16: Expired (absorbing)
        0, // 17: Stale (absorbing)
    ],
    pbit(PlanLifecyclePhase::Invalid)
        | pbit(PlanLifecyclePhase::Blocked)
        | pbit(PlanLifecyclePhase::ReadResult)
        | pbit(PlanLifecyclePhase::Succeeded)
        | pbit(PlanLifecyclePhase::Failed)
        | pbit(PlanLifecyclePhase::Cancelled)
        | pbit(PlanLifecyclePhase::Denied)
        | pbit(PlanLifecyclePhase::Expired)
        | pbit(PlanLifecyclePhase::Stale),
);
