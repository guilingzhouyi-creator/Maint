use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ZonesListReply<'a, Z: Serialize, R: Serialize, A: Serialize, W: Serialize> {
    pub(super) ok: bool,
    pub(super) custom_zones: &'a Z,
    pub(super) custom_rules: &'a R,
    pub(super) custom_reclaim_rules: &'a A,
    pub(super) custom_reclaim_rule_count: usize,
    pub(super) wsl_clean: &'a W,
    pub(super) effective_zone_count: usize,
    pub(super) effective_rule_count: usize,
    pub(super) effective_zone_ids: Vec<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetWslPolicyReply<'a, W: Serialize> {
    pub(super) ok: bool,
    pub(super) wsl_clean: &'a W,
    pub(super) policy_local_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetReclaimPolicyReply<'a, A: Serialize> {
    pub(super) ok: bool,
    pub(super) watermark_mode: &'a str,
    pub(super) reclaim_policy: &'a A,
    pub(super) policy_local_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DiskPresetEntry<A: Serialize> {
    pub(super) id: &'static str,
    pub(super) description: &'static str,
    pub(super) reclaim_policy: A,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListDiskPresetsReply<'a, A: Serialize> {
    pub(super) ok: bool,
    pub(super) current_preset: &'a str,
    pub(super) presets: [DiskPresetEntry<A>; 3],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetGovernancePolicyReply<
    'a,
    CR: Serialize,
    WD: Serialize,
    PP: Serialize,
    HW: Serialize,
    SZ: Serialize,
    TH: Serialize,
    DS: Serialize,
    M: Serialize,
> {
    pub(super) ok: bool,
    pub(super) policy_local_path: String,
    pub(super) reclaim_preset: &'a str,
    pub(super) code_roots: &'a CR,
    pub(super) watched_data_drives: &'a WD,
    pub(super) protected_prefixes: &'a PP,
    pub(super) hardware_guard: &'a HW,
    pub(super) scan_zones: &'a SZ,
    pub(super) thresholds: &'a TH,
    pub(super) daemon_schedule: &'a DS,
    pub(super) mcp: &'a M,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ZonesValidateReply {
    pub(super) ok: bool,
    pub(super) validated: bool,
    pub(super) custom_zone_count: usize,
    pub(super) custom_rule_count: usize,
    pub(super) custom_reclaim_rule_count: usize,
}

#[cfg(not(windows))]
#[derive(Serialize)]
pub(super) struct ProbeUnsupportedReply {
    pub(super) ok: bool,
    pub(super) supported: bool,
    pub(super) platform: &'static str,
    pub(super) reason: &'static str,
}

#[derive(Serialize)]
pub(super) struct ReclaimPathsReply<S: Serialize> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) count: usize,
    pub(super) suggestions: S,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetReclaimPolicyReply<'a, A: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) policy_local_path: String,
    pub(super) preset: &'a str,
    pub(super) watermark_mode: &'a str,
    pub(super) reclaim_policy: &'a A,
    pub(super) hot_reload_signaled: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ApplyDiskPresetReply<'a, A: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) preset: &'a str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) policy_local_path: String,
    pub(super) reclaim_policy: &'a A,
    pub(super) hot_reload_signaled: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetGovernancePolicyReply<
    'a,
    CR: Serialize,
    WD: Serialize,
    PP: Serialize,
    HW: Serialize,
    SZ: Serialize,
    TH: Serialize,
    DS: Serialize,
    M: Serialize,
> {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) policy_local_path: String,
    pub(super) code_roots: &'a CR,
    pub(super) watched_data_drives: &'a WD,
    pub(super) protected_prefixes: &'a PP,
    pub(super) hardware_guard: &'a HW,
    pub(super) scan_zones: &'a SZ,
    pub(super) thresholds: &'a TH,
    pub(super) daemon_schedule: &'a DS,
    pub(super) mcp: &'a M,
    pub(super) hot_reload_signaled: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetWslPolicyReply<'a, W: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) policy_local_path: String,
    pub(super) wsl_clean: &'a W,
    pub(super) hot_reload_signaled: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MutateRegisteredReply<'a, Z: Serialize, R: Serialize, A: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'a str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) policy_local_path: String,
    pub(super) custom_zones: &'a Z,
    pub(super) custom_rules: &'a R,
    pub(super) custom_reclaim_rules: &'a A,
    pub(super) hot_reload_signaled: Value,
}
