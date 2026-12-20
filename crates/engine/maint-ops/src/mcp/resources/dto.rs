use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ZonesResource<'a, Z: Serialize> {
    pub(super) ok: bool,
    pub(super) custom_count: usize,
    pub(super) effective_count: usize,
    pub(super) zones: &'a Z,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RulesResource<'a, R: Serialize, A: Serialize> {
    pub(super) ok: bool,
    pub(super) custom_count: usize,
    pub(super) effective_count: usize,
    pub(super) rules: &'a R,
    pub(super) custom_autogc_count: usize,
    pub(super) autogc_rules: &'a A,
}

#[derive(Serialize)]
pub(super) struct SchemaFallbackResource<T: Serialize> {
    pub(super) ok: bool,
    pub(super) tools: T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExtensionsComponents<
    'a,
    M: Serialize,
    C: Serialize,
    I: Serialize,
    S: Serialize,
    T: Serialize,
> {
    pub(super) memory_bridge: &'a M,
    pub(super) context_governance: &'a C,
    pub(super) inference_governance: &'a I,
    pub(super) session_governance: &'a S,
    pub(super) telemetry_digest: &'a T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExtensionsResource<
    'a,
    A: Serialize,
    M: Serialize,
    K: Serialize,
    B: Serialize,
    D: Serialize,
    C: Serialize,
> {
    pub(super) ok: bool,
    pub(super) agent_adapters: &'a A,
    pub(super) effective_adapters_count: usize,
    pub(super) effective_adapter_ids: Vec<&'a str>,
    pub(super) custom_measures: &'a M,
    pub(super) custom_project_markers: &'a K,
    pub(super) blindspot_vendor_safelist_extra: &'a B,
    pub(super) dev_drive_skip_dirs_extra: &'a D,
    pub(super) components: C,
}

#[derive(Serialize)]
pub(super) struct AuditHistoryResource<'a, T: Serialize> {
    pub(super) ok: bool,
    pub(super) count: usize,
    pub(super) rows: &'a [T],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LogHealthResource<T: Serialize> {
    pub(super) ok: bool,
    pub(super) schema_version: &'static str,
    pub(super) log_health: T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SessionLifecycleResource<
    'a,
    D: Serialize,
    S: Serialize,
    G: Serialize,
    A: Serialize,
    M: Serialize,
> {
    pub(super) ok: bool,
    pub(super) detected_preset: &'a str,
    pub(super) lifecycle_status: D,
    pub(super) session_governance: &'a S,
    pub(super) subagent_gc: &'a G,
    pub(super) agent_storage_governance: &'a A,
    pub(super) memory_bridge: &'a M,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GatewayInteropResource<'a, S: Serialize> {
    pub(super) ok: bool,
    pub(super) session_governance: &'a S,
    pub(super) catalog_path: String,
    pub(super) sessions_ir_path: String,
    pub(super) archives_dir: String,
}
