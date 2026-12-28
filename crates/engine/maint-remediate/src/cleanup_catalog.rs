//! Platform-independent cleanup descriptors. Execution remains Windows-only.
use maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL;

#[derive(Clone, Copy)]
pub enum CleanupHandler {
    UserTemp,
    CrashDumps,
    Declarative,
    PackageCaches,
    WorkspaceCaches,
}

/// Declarative safe cleanup rule descriptor matching category codes in `policy.json`.
#[derive(Clone, Copy)]
pub struct CleanupRuleSpec {
    pub id: &'static str,
    pub action_tier: &'static str,
    pub handler: CleanupHandler,
}

pub const CLEANUP_RULES: &[CleanupRuleSpec] = &[
    CleanupRuleSpec {
        id: "os.user_temp",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::UserTemp,
    },
    CleanupRuleSpec {
        id: "os.user_crash_dumps",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::CrashDumps,
    },
    CleanupRuleSpec {
        id: "os.wer_user_archive",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::Declarative,
    },
    CleanupRuleSpec {
        id: "os.wer_user_queue",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::Declarative,
    },
    CleanupRuleSpec {
        id: "os.package_manager_temp",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::PackageCaches,
    },
    CleanupRuleSpec {
        id: "storage.workspace_caches",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        handler: CleanupHandler::WorkspaceCaches,
    },
];
