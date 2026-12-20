use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TopLevelDiffEntry<'a> {
    pub(super) key: &'a str,
    pub(super) changed: bool,
    pub(super) had_before: bool,
    pub(super) has_after: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigDomainsReply<'a, G: Serialize, F: Serialize, D: Serialize> {
    pub(super) ok: bool,
    pub(super) main_dir: String,
    pub(super) out_dir: String,
    pub(super) domain_count: usize,
    pub(super) config_targets_count: usize,
    pub(super) extended_targets: [&'static str; 3],
    pub(super) generations: G,
    pub(super) fingerprints: F,
    pub(super) hot_reload_lkg: bool,
    pub(super) last_error: &'a Option<String>,
    pub(super) domains: D,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigInventoryTarget {
    pub(super) target: &'static str,
    pub(super) default_domain: &'static str,
    pub(super) base_path: String,
    pub(super) base_exists: bool,
    pub(super) compiled_ssot: bool,
    pub(super) has_local_overlay: bool,
    pub(super) user_scoped: bool,
    pub(super) local_overlay_path: Option<String>,
    pub(super) local_overlay_exists: bool,
    pub(super) sha256: String,
    pub(super) sections_count: usize,
    pub(super) top_sections: Vec<String>,
    pub(super) hot_reloadable: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigInventoryReply<'a, G: Serialize, F: Serialize> {
    pub(super) ok: bool,
    pub(super) main_dir: String,
    pub(super) generations: Option<G>,
    pub(super) fingerprints: Option<&'a F>,
    pub(super) targets: Vec<ConfigInventoryTarget>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigGetReply<'a> {
    pub(super) ok: bool,
    pub(super) target: &'static str,
    pub(super) domain: &'static str,
    pub(super) view: &'a str,
    pub(super) pointer: &'a str,
    pub(super) base_path: String,
    pub(super) local_overlay_path: Option<String>,
    pub(super) local_overlay_exists: bool,
    pub(super) value: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigPatchReply<'a, P: Serialize> {
    pub(super) ok: bool,
    pub(super) target: &'static str,
    pub(super) domain: &'static str,
    pub(super) pointer: &'a str,
    pub(super) merge_objects: bool,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) local_overlay_path: Option<String>,
    pub(super) diff_count: usize,
    pub(super) diffs: Vec<Value>,
    pub(super) patch_diffs: P,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigResetOverlayReply<'a> {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) target: &'static str,
    pub(super) domain: &'static str,
    pub(super) pointers: &'a [&'a str],
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) changed: bool,
    pub(super) local_overlay_path: String,
}

#[derive(Serialize)]
pub(super) struct ConfigValidateItem {
    pub(super) target: &'static str,
    pub(super) ok: bool,
    pub(super) error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigValidateReply {
    pub(super) ok: bool,
    pub(super) validated_count: usize,
    pub(super) results: Vec<ConfigValidateItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigDiffReply<P: Serialize> {
    pub(super) ok: bool,
    pub(super) target: &'static str,
    pub(super) domain: &'static str,
    pub(super) comparison: &'static str,
    pub(super) diff_count: usize,
    pub(super) diffs: Vec<Value>,
    pub(super) patch_diffs: P,
}

#[derive(Serialize)]
pub(super) struct TopKeyType<'a> {
    pub(super) key: &'a str,
    #[serde(rename = "type")]
    pub(super) kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigSchemaEntry<'a> {
    pub(super) target: &'static str,
    pub(super) default_domain: &'static str,
    pub(super) base_path: String,
    pub(super) local_overlay_path: Option<String>,
    pub(super) json_schema: Value,
    pub(super) top_keys: Vec<TopKeyType<'a>>,
    pub(super) safety_guards: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigSchemaSummaryReply<'a> {
    pub(super) ok: bool,
    pub(super) schema_dialect: &'static str,
    pub(super) targets: Vec<ConfigSchemaEntry<'a>>,
}

#[derive(Serialize)]
pub(super) struct MigratedFileEntry {
    pub(super) path: String,
    pub(super) changes: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigMigrateReply {
    pub(super) ok: bool,
    pub(super) action: &'static str,
    pub(super) config_dir: String,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) used_uac: bool,
    pub(super) migrated_count: usize,
    pub(super) migrated_files: Vec<MigratedFileEntry>,
    pub(super) backups: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfigSplitLocalReply {
    pub(super) ok: bool,
    pub(super) dry_run: bool,
    pub(super) persisted: bool,
    pub(super) used_uac: bool,
    pub(super) requires_approve: bool,
    pub(super) base_path: String,
    pub(super) local_path: String,
    pub(super) moved_keys: Vec<String>,
    pub(super) preserved_local_keys: Vec<String>,
    pub(super) base_changed: bool,
    pub(super) local_changed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DaemonReloadSignalReply {
    pub(super) user: bool,
    pub(super) sys: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) sandbox_skipped: bool,
}

#[derive(Serialize)]
pub(super) struct ConfigMutationEventData<'a, G: Serialize> {
    pub(super) target: &'static str,
    pub(super) domain: &'static str,
    pub(super) pointer: &'a str,
    pub(super) generations: G,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CatalogOverridesView<
    'a,
    A: Serialize,
    M: Serialize,
    E: Serialize,
    P: Serialize,
    R: Serialize,
    T: Serialize,
> {
    pub(super) schema: u32,
    pub(super) updated: &'a str,
    pub(super) agent_catalog: A,
    pub(super) governance_matrix: M,
    pub(super) elevation_registry: E,
    pub(super) proxy_stacks: P,
    pub(super) port_app_rules: R,
    pub(super) toolchain_probes: T,
}
