use crate::config::prefix_trie::PathPrefixTrie;
use crate::config::{
    expand_env_vars, normalize_win_path, or_pos_f64, or_pos_u32, or_pos_u64, or_pos_usize,
};
use crate::error::{MaintError, Result};
use crate::rules::{AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

mod autogc_cfg;
mod companion_cfg;
mod domain_cfgs;
#[doc(hidden)]
pub mod https_probe_cfg;
mod network_profile_cfg;
mod runtime_cfg;
#[doc(hidden)]
pub mod task_catalog_cfg;
mod thresholds;
mod validate;

pub use autogc_cfg::*;
pub use companion_cfg::*;
pub use domain_cfgs::*;
pub use https_probe_cfg::{HttpsProbeCfg, HttpsProbeTarget, parse_https_probe_target};
pub use network_profile_cfg::*;
pub use runtime_cfg::*;
pub use task_catalog_cfg::*;
pub use thresholds::*;
pub use validate::validate_non_neg;

pub type FingerprintCacheSlot = Arc<RwLock<Option<(u64, Arc<str>)>>>;

#[derive(Debug, Clone, Serialize, Default)]
#[serde(default)]
pub struct Policy {
    pub version: String,
    pub manual_path: String,
    pub archive_path: String,
    pub output_dir: String,
    pub system_drive: String,
    pub dev_drive_root: String,
    pub thresholds: ThresholdsCfg,
    pub agent_storage_governance: AgentStorageGovCfg,
    pub session_governance: super::session_cfg::SessionGovernanceCfg,
    pub context_governance: ContextGovCfg,
    pub temp_exclude_regex: String,
    pub exclude_dir_regex: String,
    pub code_roots: Vec<String>,
    pub build_artifact_names: Vec<String>,
    pub protected_prefixes: Vec<String>,
    pub workspace_aliases: Vec<WorkspaceAliasCfg>,
    pub extra_workspace_roots: Vec<String>,
    pub inference_governance: InferenceGovCfg,
    pub wsl_governor: WslGovCfg,
    pub runtime_monitoring: RuntimeMonCfg,
    pub autogc: AutoGcCfg,
    pub scan_zones: ScanZoneCfg,
    pub system_tuning: SystemTuningCfg,
    pub daemon_schedule: DaemonScheduleCfg,
    pub deploy_pipeline: DeployPipelineCfg,
    pub hot_reload: HotReloadCfg,
    pub tasks_catalog: TasksCatalogCfg,
    pub companion_supervisors: Vec<CompanionSupervisorSpec>,
    pub runtime_pools: RuntimePoolsCfg,
    pub hardware_guard: HardwareGuardCfg,
    pub signature_audit: SignatureAuditCfg,
    pub memory_bridge: MemoryBridgeCfg,
    pub agent_adapters: Vec<AgentAdapterSpec>,
    pub custom_measures: Vec<CustomCommandMeasureSpec>,
    pub custom_project_markers: Vec<CustomProjectMarkerSpec>,
    pub custom_ledger_category_rules: Vec<LedgerCategoryRuleSpec>,
    pub blindspot_vendor_safelist_extra: Vec<String>,
    pub dev_drive_skip_dirs_extra: Vec<String>,
    /// Optional additional case-insensitive substrings treated as site/dev path leaks during `verify-prod`.
    pub release_leak_substrings: Vec<String>,
    pub registered_zones: Vec<RecognitionZoneSpec>,
    pub registered_rules: Vec<RegisteredRuleSpec>,
    pub registered_autogc_paths: Vec<AutoGcPathRuleSpec>,
    pub mcp: McpProfileCfg,
    pub wsl_clean: WslCleanCfg,
    pub clean_behavior: CleanBehaviorCfg,
    pub governance_runtime: crate::config::governance_cfg::GovernanceRuntimeCfg,
    pub process_families: BTreeMap<String, String>,
    #[doc(hidden)]
    #[serde(skip)]
    pub protected_trie_cache: Arc<RwLock<Option<Arc<PathPrefixTrie>>>>,
    #[doc(hidden)]
    #[serde(skip)]
    pub fingerprint_cache: FingerprintCacheSlot,
}

impl Policy {
    fn from_json_map(
        map: serde_json::Map<String, serde_json::Value>,
    ) -> std::result::Result<Self, String> {
        use crate::config::compact_de::{assign_field, assign_serde_field};
        let mut out = Self::default();
        for (k, v) in map {
            match k.as_str() {
                "version" => assign_field("version", &mut out.version, v)?,
                "manual_path" => assign_field("manual_path", &mut out.manual_path, v)?,
                "archive_path" => assign_field("archive_path", &mut out.archive_path, v)?,
                "output_dir" => assign_field("output_dir", &mut out.output_dir, v)?,
                "system_drive" => assign_field("system_drive", &mut out.system_drive, v)?,
                "dev_drive_root" => assign_field("dev_drive_root", &mut out.dev_drive_root, v)?,
                "thresholds" => assign_field("thresholds", &mut out.thresholds, v)?,
                "agent_storage_governance" => assign_serde_field(
                    "agent_storage_governance",
                    &mut out.agent_storage_governance,
                    v,
                )?,
                "session_governance" => {
                    assign_field("session_governance", &mut out.session_governance, v)?
                }
                "context_governance" => {
                    assign_field("context_governance", &mut out.context_governance, v)?
                }
                "temp_exclude_regex" => {
                    assign_field("temp_exclude_regex", &mut out.temp_exclude_regex, v)?
                }
                "exclude_dir_regex" => {
                    assign_field("exclude_dir_regex", &mut out.exclude_dir_regex, v)?
                }
                "code_roots" => assign_field("code_roots", &mut out.code_roots, v)?,
                "build_artifact_names" => {
                    assign_field("build_artifact_names", &mut out.build_artifact_names, v)?
                }
                "protected_prefixes" => {
                    assign_field("protected_prefixes", &mut out.protected_prefixes, v)?
                }
                "workspace_aliases" => {
                    assign_serde_field("workspace_aliases", &mut out.workspace_aliases, v)?
                }
                "extra_workspace_roots" => {
                    assign_field("extra_workspace_roots", &mut out.extra_workspace_roots, v)?
                }
                "inference_governance" => {
                    assign_field("inference_governance", &mut out.inference_governance, v)?
                }
                "wsl_governor" => assign_field("wsl_governor", &mut out.wsl_governor, v)?,
                "runtime_monitoring" => {
                    assign_field("runtime_monitoring", &mut out.runtime_monitoring, v)?
                }
                "autogc" => assign_field("autogc", &mut out.autogc, v)?,
                "scan_zones" => assign_serde_field("scan_zones", &mut out.scan_zones, v)?,
                "system_tuning" => assign_serde_field("system_tuning", &mut out.system_tuning, v)?,
                "daemon_schedule" => assign_field("daemon_schedule", &mut out.daemon_schedule, v)?,
                "deploy_pipeline" => assign_field("deploy_pipeline", &mut out.deploy_pipeline, v)?,
                "hot_reload" => assign_serde_field("hot_reload", &mut out.hot_reload, v)?,
                "tasks_catalog" => assign_serde_field("tasks_catalog", &mut out.tasks_catalog, v)?,
                "companion_supervisors" => {
                    assign_field("companion_supervisors", &mut out.companion_supervisors, v)?
                }
                "runtime_pools" => assign_serde_field("runtime_pools", &mut out.runtime_pools, v)?,
                "hardware_guard" => assign_field("hardware_guard", &mut out.hardware_guard, v)?,
                "signature_audit" => {
                    assign_serde_field("signature_audit", &mut out.signature_audit, v)?
                }
                "memory_bridge" => assign_serde_field("memory_bridge", &mut out.memory_bridge, v)?,
                "agent_adapters" => assign_field("agent_adapters", &mut out.agent_adapters, v)?,
                "custom_measures" => assign_field("custom_measures", &mut out.custom_measures, v)?,
                "custom_project_markers" => assign_serde_field(
                    "custom_project_markers",
                    &mut out.custom_project_markers,
                    v,
                )?,
                "custom_ledger_category_rules" => assign_serde_field(
                    "custom_ledger_category_rules",
                    &mut out.custom_ledger_category_rules,
                    v,
                )?,
                "blindspot_vendor_safelist_extra" => assign_field(
                    "blindspot_vendor_safelist_extra",
                    &mut out.blindspot_vendor_safelist_extra,
                    v,
                )?,
                "dev_drive_skip_dirs_extra" => assign_field(
                    "dev_drive_skip_dirs_extra",
                    &mut out.dev_drive_skip_dirs_extra,
                    v,
                )?,
                "release_leak_substrings" => assign_field(
                    "release_leak_substrings",
                    &mut out.release_leak_substrings,
                    v,
                )?,
                "registered_zones" => {
                    assign_serde_field("registered_zones", &mut out.registered_zones, v)?
                }
                "registered_rules" => {
                    assign_field("registered_rules", &mut out.registered_rules, v)?
                }
                "registered_autogc_paths" => assign_field(
                    "registered_autogc_paths",
                    &mut out.registered_autogc_paths,
                    v,
                )?,
                "mcp" => assign_serde_field("mcp", &mut out.mcp, v)?,
                "wsl_clean" => assign_serde_field("wsl_clean", &mut out.wsl_clean, v)?,
                "clean_behavior" => {
                    assign_serde_field("clean_behavior", &mut out.clean_behavior, v)?
                }
                "governance_runtime" => {
                    assign_serde_field("governance_runtime", &mut out.governance_runtime, v)?
                }
                "process_families" => {
                    assign_field("process_families", &mut out.process_families, v)?
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Load and validate policy JSON from `<main_dir>\config\policy.json` (merging optional `policy.local.json`).
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let p = super::HomePaths::new(main_dir).policy();
        let parsed: Self =
            if super::local_overlay_path(&p).is_some_and(|lp| lp.is_file()) {
                let merged = super::load_json_with_local_overlay(&p)?;
                Self::from_json_map(super::compact_de::expect_obj_map(merged).map_err(|e| {
                    MaintError::InvalidConfig(format!("invalid policy.json root: {e}"))
                })?)
                .map_err(MaintError::InvalidConfig)?
            } else {
                crate::sync::read_json_no_bom(&p)?
            };
        parsed.validate()?;
        Ok(parsed)
    }
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        super::compact_de::deserialize_obj_with(deserializer, Self::from_json_map)
    }
}

impl Policy {
    /// Validate structural invariants, numeric ranges, URL schemes, and filter regexes.
    pub fn validate(&self) -> Result<()> {
        validate::validate_policy_body(self)
    }

    #[must_use]
    pub fn resolved_output_dir(&self) -> PathBuf {
        if self.output_dir.trim().is_empty() {
            let default_dir = crate::pal::platform_ports().host_paths.default_data_dir();
            if !default_dir.as_os_str().is_empty() {
                return default_dir;
            }
            return std::env::temp_dir().join("maint");
        }
        PathBuf::from(expand_env_vars(&self.output_dir))
    }

    /// Resolve system root/drive prefix (`"C:"` on Windows, `"/"` on POSIX, or custom OS scheme).
    #[must_use]
    pub fn resolved_system_drive(&self) -> String {
        let host_default_root = || {
            crate::pal::platform_ports()
                .host_paths
                .default_system_root()
        };
        let raw = if !self.system_drive.trim().is_empty() {
            expand_env_vars(self.system_drive.trim())
        } else {
            host_default_root()
        };
        let t = raw.trim();
        if t == "/" {
            return "/".to_owned();
        }
        if let Some((scheme, _)) = t.split_once("://")
            && !scheme.is_empty()
        {
            return format!("{scheme}://");
        }
        let cleaned = t.trim_end_matches(['\\', '/']);
        if cleaned.len() == 1 && cleaned.as_bytes()[0].is_ascii_alphabetic() {
            format!("{}:", cleaned.to_ascii_uppercase())
        } else if cleaned.len() >= 2 && cleaned.as_bytes()[1] == b':' {
            format!("{}:", (cleaned.as_bytes()[0] as char).to_ascii_uppercase())
        } else if t.starts_with('/') {
            "/".to_owned()
        } else {
            host_default_root()
        }
    }

    /// Return configured Dev Drive root ONLY if specified and present on disk.
    #[must_use]
    pub fn resolved_dev_drive(&self) -> Option<PathBuf> {
        let raw = self.dev_drive_root.trim();
        if raw.is_empty() {
            return None;
        }
        let expanded = expand_env_vars(raw);
        let p = PathBuf::from(expanded.trim());
        p.exists().then_some(p)
    }

    /// Return drive prefixes (`"C:"`, plus configured Dev Drive prefix if present) to inspect/summarize.
    #[must_use]
    pub fn monitored_drives(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        out.insert(self.resolved_system_drive());
        if let Some(dev_p) = self.resolved_dev_drive() {
            let s = dev_p.to_string_lossy();
            let b = s.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                out.insert(format!("{}:", (b[0] as char).to_ascii_uppercase()));
            }
        }
        out.into_iter().collect()
    }

    /// Resolve relative config path against `main_dir` when non-empty and not already absolute.
    #[must_use]
    pub fn resolve_cfg_path(&self, raw: &str, main_dir: &Path, fallback_rel: &str) -> PathBuf {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return main_dir.join(fallback_rel);
        }
        let expanded = expand_env_vars(trimmed);
        let p = PathBuf::from(expanded);
        if p.is_absolute() { p } else { main_dir.join(p) }
    }

    /// Extract uppercase `<X>:` drive prefix for the resolved Dev Drive, if present.
    #[must_use]
    pub fn resolved_dev_drive_prefix(&self) -> Option<String> {
        let p = self.resolved_dev_drive()?;
        let s = p.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    }

    /// Collect all core scheduled task paths reserved by `Policy` and optional `NetworkConfig`.
    #[must_use]
    pub fn reserved_core_task_paths(&self, net: Option<&super::NetworkConfig>) -> Vec<String> {
        let mut out = Vec::new();
        for spec in &self.tasks_catalog.specs {
            let p = spec.task_path.trim();
            if !p.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(p)) {
                out.push(p.to_owned());
            }
        }
        let user_t = self.daemon_schedule.user_daemon_task_name.trim();
        if !user_t.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(user_t)) {
            out.push(user_t.to_owned());
        }
        if let Some(n) = net {
            let sup = n.profile.resolved_supervisor_task_name();
            if !sup.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(sup)) {
                out.push(sup.to_owned());
            }
        }
        out
    }

    /// Whether the memory bridge hook is active (`memory_bridge.enabled`).
    #[must_use]
    pub fn memory_bridge_active(&self) -> bool {
        self.memory_bridge.enabled.unwrap_or(false)
    }

    /// Resolve path to optional memory bridge script if enabled, configured, and present on disk.
    #[must_use]
    pub fn resolved_memory_bridge_script(&self, main_dir: &Path) -> Option<PathBuf> {
        if !self.memory_bridge_active() {
            return None;
        }
        let raw = self.memory_bridge.script_path.trim();
        if raw.is_empty() {
            return None;
        }
        let p = self.resolve_cfg_path(raw, main_dir, raw);
        p.is_file().then_some(p)
    }

    #[inline]
    fn with_protected_trie<R>(&self, f: impl FnOnce(&PathPrefixTrie) -> R) -> R {
        if let Ok(guard) = self.protected_trie_cache.read()
            && let Some(ref existing) = *guard
            && existing.matches_current(&self.protected_prefixes)
        {
            return f(existing);
        }
        let compiled = Arc::new(PathPrefixTrie::compile(&self.protected_prefixes));
        if let Ok(mut guard) = self.protected_trie_cache.write() {
            *guard = Some(Arc::clone(&compiled));
        }
        f(&compiled)
    }

    fn resolve_protected_trie(&self) -> Arc<PathPrefixTrie> {
        if let Ok(guard) = self.protected_trie_cache.read()
            && let Some(ref existing) = *guard
            && existing.matches_current(&self.protected_prefixes)
        {
            return Arc::clone(existing);
        }
        let compiled = Arc::new(PathPrefixTrie::compile(&self.protected_prefixes));
        if let Ok(mut guard) = self.protected_trie_cache.write() {
            *guard = Some(Arc::clone(&compiled));
        }
        compiled
    }

    /// Expose compiled `PathPrefixTrie` once for hot directory walkers.
    #[must_use]
    pub fn compiled_protected_trie(&self) -> Arc<PathPrefixTrie> {
        self.resolve_protected_trie()
    }

    /// Compute or return cached length-prefixed SHA-256 fingerprint covering
    /// `version`, `protected_prefixes`, `governance_runtime`, `mcp`, and `custom_measures`.
    #[must_use]
    pub fn cached_fingerprint(&self) -> Arc<str> {
        let content_tag = self.compute_fingerprint_cache_tag();
        if let Ok(guard) = self.fingerprint_cache.read()
            && let Some((cached_tag, ref fp)) = *guard
            && cached_tag == content_tag
        {
            return Arc::clone(fp);
        }
        let mut writer = crate::sync::Sha256Writer::new();
        writer.0.update_len_prefixed(self.version.as_bytes());
        writer
            .0
            .update(&(self.protected_prefixes.len() as u64).to_le_bytes());
        for p in &self.protected_prefixes {
            writer.0.update_len_prefixed(p.as_bytes());
        }
        let dst: &mut dyn std::io::Write = &mut writer;
        let _ = serde_json::to_writer(&mut *dst, &self.governance_runtime);
        let _ = serde_json::to_writer(&mut *dst, &self.mcp);
        let _ = serde_json::to_writer(&mut *dst, &self.custom_measures);
        let arc_fp: Arc<str> = Arc::from(writer.finalize_hex());
        if let Ok(mut guard) = self.fingerprint_cache.write() {
            *guard = Some((content_tag, Arc::clone(&arc_fp)));
        }
        arc_fp
    }

    fn compute_fingerprint_cache_tag(&self) -> u64 {
        let mut writer = Fnv64Writer(maint_primitives::FNV1A_OFFSET_BASIS);
        writer.write_len_prefixed(self.version.as_bytes());
        writer.write_u64(self.protected_prefixes.len() as u64);
        for p in &self.protected_prefixes {
            writer.write_len_prefixed(p.as_bytes());
        }
        let dst: &mut dyn std::io::Write = &mut writer;
        let _ = serde_json::to_writer(&mut *dst, &self.governance_runtime);
        let _ = serde_json::to_writer(&mut *dst, &self.mcp);
        let _ = serde_json::to_writer(&mut *dst, &self.custom_measures);
        writer.0
    }

    /// Check whether `candidate` falls inside any `protected_prefixes` directory or matches one verbatim.
    #[must_use]
    pub fn is_protected_path(&self, candidate: &Path) -> bool {
        if is_candidate_empty_fast(candidate) {
            return true;
        }
        if self.protected_prefixes.is_empty() {
            return false;
        }
        self.with_protected_trie(|trie| trie.contains_or_is_descendant(candidate))
    }

    /// Check whether `candidate` is a parent directory containing any `protected_prefixes` descendant.
    #[must_use]
    pub fn is_ancestor_of_protected(&self, candidate: &Path) -> bool {
        if is_candidate_empty_fast(candidate) {
            return true;
        }
        if self.protected_prefixes.is_empty() {
            return false;
        }
        self.with_protected_trie(|trie| trie.is_ancestor_or_equal(candidate))
    }

    pub fn ensure_unprotected(&self, candidate: &Path) -> Result<()> {
        if self.is_protected_path(candidate) {
            return Err(MaintError::ProtectedPath {
                path: candidate.display().to_string(),
            });
        }
        Ok(())
    }

    /// Single-lock, single-normalization guard against protected targets and ancestors of protected prefixes.
    pub fn ensure_safe_to_delete_tree(&self, candidate: &Path) -> Result<()> {
        if is_candidate_empty_fast(candidate) {
            return Err(MaintError::ProtectedPath {
                path: candidate.display().to_string(),
            });
        }
        if !self.protected_prefixes.is_empty()
            && self
                .resolve_protected_trie()
                .contains_or_is_ancestor(candidate)
        {
            return Err(MaintError::ProtectedPath {
                path: candidate.display().to_string(),
            });
        }
        Ok(())
    }

    /// Fail-closed whitelist guard: refuse any mutation when `protected_prefixes` is empty or unresolved.
    pub fn require_mutation_safelist(&self) -> Result<()> {
        if self.protected_prefixes.is_empty()
            || self.resolve_protected_trie().non_empty_prefix_count() == 0
        {
            return Err(MaintError::InvalidConfig(
                "fail-closed guard refused mutation: policy.protected_prefixes is empty or unresolved"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

struct Fnv64Writer(u64);

impl Fnv64Writer {
    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = crate::fnv1a64_update(self.0, &v.to_le_bytes());
    }

    #[inline]
    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.0 = crate::fnv1a64_update(self.0, bytes);
    }
}

impl std::io::Write for Fnv64Writer {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = crate::fnv1a64_update(self.0, buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[inline]
fn is_candidate_empty_fast(candidate: &Path) -> bool {
    let os = candidate.as_os_str();
    if os.is_empty() {
        return true;
    }
    if let Some(s) = os.to_str() {
        let t = s.trim();
        t.strip_prefix(r"\\?\")
            .or_else(|| t.strip_prefix("//?/"))
            .unwrap_or(t)
            .trim_matches(['\\', '/'])
            .is_empty()
    } else {
        normalize_win_path(candidate).is_empty()
    }
}

impl crate::GovernancePolicyPort for Policy {
    fn policy_fingerprint(&self) -> String {
        self.cached_fingerprint().as_ref().to_owned()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        Cow::Owned(self.cached_fingerprint().as_ref().to_owned())
    }

    fn require_mutation_safelist(&self) -> std::result::Result<(), crate::GovernancePolicyDenial> {
        self.require_mutation_safelist()
            .map_err(|e| crate::GovernancePolicyDenial::SafelistMissing(e.to_string()))
    }

    fn check_safe_to_delete_tree(
        &self,
        path: &std::path::Path,
    ) -> std::result::Result<(), crate::GovernancePolicyDenial> {
        self.ensure_safe_to_delete_tree(path).map_err(|_| {
            crate::GovernancePolicyDenial::ProtectedPath {
                path: path.display().to_string(),
            }
        })
    }

    fn check_unprotected(
        &self,
        path: &std::path::Path,
    ) -> std::result::Result<(), crate::GovernancePolicyDenial> {
        self.ensure_unprotected(path)
            .map_err(|_| crate::GovernancePolicyDenial::ProtectedPath {
                path: path.display().to_string(),
            })
    }
}
