//! Unit tests for `export_cedar_policy_text`.

use maint_governance::{GovernancePresetId, SecurityGovernanceProfileV4, export_cedar_policy_text};

#[test]
fn cedar_export_emits_forbid_and_permit_rules() {
    let profile = SecurityGovernanceProfileV4::from_preset(GovernancePresetId::AgentSandbox);
    let cedar = export_cedar_policy_text(&profile);
    assert!(cedar.contains("forbid ("));
    assert!(cedar.contains("permit ("));
    assert!(cedar.contains("spawn_subprocess"));
    assert!(cedar.contains("Maint::Action::"));
    assert!(cedar.contains(&profile.profile_id));
}
