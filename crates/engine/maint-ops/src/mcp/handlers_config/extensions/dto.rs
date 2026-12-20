use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PresetItem<A: Serialize> {
    pub(super) id: &'static str,
    pub(super) description: &'static str,
    pub(super) autogc_distill_mode: String,
    pub(super) auto_lifecycle: A,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListSessionPresetsReply<'a, A: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'a str,
    pub(super) current_preset: &'a str,
    pub(super) presets: Vec<PresetItem<A>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PreviewLifecycleReply<'a, R: Serialize> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) action: &'a str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) detected_preset: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) report: Option<R>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PreviewSubagentGcReply<'a, C: Serialize, I: Serialize, W: Serialize> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) action: &'a str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) subagent_gc_config: &'a C,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) subagent_gc_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) subagent_candidate_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) subagent_candidate_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) preview_subagent_items: Option<&'a I>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) warnings: Option<&'a W>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MarkerArtifactOut {
    pub(super) ecosystem: &'static str,
    pub(super) package: String,
    pub(super) path: String,
    pub(super) logical_mb: f64,
    pub(super) reclaimable_mb: f64,
    pub(super) age_days: f64,
    pub(super) cas_hardlinked: bool,
    pub(super) safe_auto: bool,
    pub(super) protected_by: Option<&'static str>,
    pub(super) reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProbeCustomMarkersReply {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) gc_roots_protected: Option<usize>,
    pub(super) custom_marker_count: usize,
    pub(super) count: usize,
    pub(super) artifacts: Vec<MarkerArtifactOut>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExtensionsComponentsOut<
    'a,
    M: Serialize,
    C: Serialize,
    I: Serialize,
    S: Serialize,
    A: Serialize,
    G: Serialize,
    AS: Serialize,
    T: Serialize,
> {
    pub(super) memory_bridge: &'a M,
    pub(super) context_governance: &'a C,
    pub(super) inference_governance: &'a I,
    pub(super) session_governance: &'a S,
    pub(super) session_auto_lifecycle: &'a A,
    pub(super) subagent_gc: &'a G,
    pub(super) agent_storage_governance: &'a AS,
    pub(super) telemetry_digest: &'a T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExtensionsListReply<
    'a,
    E: Serialize,
    A: Serialize,
    M: Serialize,
    K: Serialize,
    B: Serialize,
    D: Serialize,
    C: Serialize,
> {
    pub(super) ok: bool,
    pub(super) extensions_exposure: &'a E,
    pub(super) agent_adapters: &'a A,
    pub(super) custom_measures: &'a M,
    pub(super) custom_project_markers: &'a K,
    pub(super) blindspot_vendor_safelist_extra: &'a B,
    pub(super) dev_drive_skip_dirs_extra: &'a D,
    pub(super) components: C,
    pub(super) detected_preset: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetSessionLifecycleReply<
    'a,
    L: Serialize,
    S: Serialize,
    A: Serialize,
    G: Serialize,
    O: Serialize,
    E: Serialize,
    AS: Serialize,
    M: Serialize,
> {
    pub(super) ok: bool,
    pub(super) action: &'a str,
    pub(super) detected_preset: &'a str,
    pub(super) lifecycle_status: L,
    pub(super) session_governance: &'a S,
    pub(super) auto_lifecycle: &'a A,
    pub(super) subagent_gc: &'a G,
    pub(super) adapter_overrides: &'a O,
    pub(super) effective_adapters: E,
    pub(super) agent_storage_governance: &'a AS,
    pub(super) memory_bridge: &'a M,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetSubagentGcReply<'a, G: Serialize, L: Serialize> {
    pub(super) ok: bool,
    pub(super) action: &'a str,
    pub(super) subagent_gc: &'a G,
    pub(super) resolved_mode: &'a str,
    pub(super) resolved_min_age_days: u32,
    pub(super) lifecycle_status: L,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DiscoverOptionalReply<D: Serialize> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) discovered: D,
    pub(super) configured_adapter_count: usize,
    pub(super) configured_measure_count: usize,
}

#[cfg(windows)]
#[derive(Serialize)]
pub(super) struct ReloadFalse {
    pub(super) user: bool,
    pub(super) sys: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ApplyDiscoveredReply<D: Serialize> {
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supported: Option<bool>,
    pub(super) action: &'static str,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) policy_local_path: Option<String>,
    pub(super) discovered: D,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) hot_reload_signaled: Option<serde_json::Value>,
}
