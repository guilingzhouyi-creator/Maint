//! Zero-dependency Cedar policy syntax exporter for declarative `Maint` governance profiles.

use maint_governance_core::{AccessTier, PrincipalKind, SecurityGovernanceProfileV4};
use std::fmt::Write as _;

fn principal_label(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::HumanCli => "HumanCli",
        PrincipalKind::DaemonUser => "DaemonUser",
        PrincipalKind::DaemonSys => "DaemonSys",
        PrincipalKind::KernelService => "KernelService",
        _ => "AiAgent",
    }
}

fn tier_label(tier: AccessTier) -> &'static str {
    match tier {
        AccessTier::ReadOnly => "read_only",
        AccessTier::ReversibleLocal => "reversible_local",
        AccessTier::ElevatedSystem => "elevated_system",
        AccessTier::ElevatedBatch => "elevated_batch",
    }
}

fn escape_cedar_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Export a governance profile as human- and verifier-auditable AWS Cedar policy statements.
///
/// The emitted rules preserve fail-closed forbid-overrides semantics: protected URI prefixes
/// emit explicit `forbid` statements, while allowed mutation prefixes and principal ceilings
/// emit scoped `permit` statements.
#[must_use]
pub fn export_cedar_policy_text(profile: &SecurityGovernanceProfileV4) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "// Generated from Maint governance profile `{}` (schemaVersion = {})",
        profile.profile_id, profile.schema_version
    );
    let _ = writeln!(
        out,
        "// denyAgentSubprocesses = {}, failClosedLedger = {}, defaultPermitTtlSecs = {}",
        profile.deny_agent_subprocesses,
        profile.fail_closed_ledger,
        profile.default_permit_ttl_secs
    );

    if profile.deny_agent_subprocesses {
        let _ = writeln!(
            out,
            "\nforbid (\n  principal is Maint::Principal::\"AiAgent\",\n  action == Maint::Action::\"spawn_subprocess\",\n  resource\n);"
        );
    }

    for prefix in &profile.protected_uri_prefixes {
        let escaped = escape_cedar_str(prefix);
        let _ = writeln!(
            out,
            "\nforbid (\n  principal,\n  action in [Maint::Action::\"mutate\", Maint::Action::\"delete\"],\n  resource\n) when {{\n  resource.uri like \"{escaped}*\"\n}};"
        );
    }

    for rule in &profile.principal_ceilings {
        let p_kind = principal_label(rule.kind);
        let tier = tier_label(rule.max_tier);
        let _ = writeln!(
            out,
            "\npermit (\n  principal is Maint::Principal::\"{p_kind}\",\n  action == Maint::Action::\"{tier}\",\n  resource\n) when {{\n  context.requireElicitation == {}\n}};",
            rule.require_elicitation_for_t2
        );
    }

    for allowed in &profile.allowed_mutation_uri_prefixes {
        let escaped = escape_cedar_str(allowed);
        let _ = writeln!(
            out,
            "\npermit (\n  principal,\n  action == Maint::Action::\"mutate\",\n  resource\n) when {{\n  resource.uri like \"{escaped}*\"\n}};"
        );
    }

    out
}
