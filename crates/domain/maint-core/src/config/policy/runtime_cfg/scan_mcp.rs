use super::super::*;

pub const DEFAULT_USN_NOISE_SUBSTRINGS: &[&str] = &[
    "/cache_data",
    "/gpucache",
    "/dawngraphitecache",
    "/dawnwebgpucache",
    "/shadercache",
    "/code cache",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanZoneCfg {
    pub interleaved_enabled: bool,
    pub interleaved_max_zones_per_run: usize,
    pub os_temp_ttl_hours: f64,
    pub dev_drive_ttl_hours: f64,
    pub ai_agents_ttl_hours: f64,
    pub caches_blindspot_ttl_hours: f64,
    pub volume_delta_reprobe_gb: f64,
    pub defer_on_battery: bool,
    pub defer_on_active_fullscreen: bool,
    pub usn_noise_substrings: Vec<String>,
}

impl Default for ScanZoneCfg {
    fn default() -> Self {
        Self {
            interleaved_enabled: true,
            interleaved_max_zones_per_run: 1,
            os_temp_ttl_hours: 6.0,
            dev_drive_ttl_hours: 12.0,
            ai_agents_ttl_hours: 12.0,
            caches_blindspot_ttl_hours: 24.0,
            volume_delta_reprobe_gb: 0.5,
            defer_on_battery: true,
            defer_on_active_fullscreen: true,
            usn_noise_substrings: crate::pal::platform_ports()
                .profile
                .usn_noise_substrings()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl ScanZoneCfg {
    #[must_use]
    pub fn resolved_usn_noise_substrings(&self) -> Vec<String> {
        self.usn_noise_substrings
            .iter()
            .filter_map(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_ascii_lowercase())
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryBridgeCfg {
    pub enabled: Option<bool>,
    pub kind: String,
    pub script_path: String,
    pub python_bin: String,
    pub timeout_sec: u64,
    pub min_signal_score: u32,
    pub max_insert_per_run: usize,
    pub projects_dir: String,
    pub core_repos: Vec<String>,
    pub noise_keywords: Vec<String>,
}

impl Default for MemoryBridgeCfg {
    fn default() -> Self {
        Self {
            enabled: None,
            kind: String::new(),
            script_path: String::new(),
            python_bin: "python".to_owned(),
            timeout_sec: 30,
            min_signal_score: 0,
            max_insert_per_run: 0,
            projects_dir: String::new(),
            core_repos: Vec::new(),
            noise_keywords: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(default)]
pub struct AgentAdapterSpec {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub store_paths: Vec<String>,
    pub bin_paths: Vec<String>,
    pub db_rel: String,
    pub db_warn_mb: f64,
    pub extra_cache_dirs: Vec<String>,
    pub log_dirs: Vec<String>,
    pub log_prune_days: u32,
    pub worktree_dirs: Vec<String>,
    pub archive_dirs: Vec<String>,
    pub archive_compact_days: u32,
    pub archive_prune_days: u32,
    pub auth_rel_paths: Vec<String>,
    pub vendor_safelist_names: Vec<String>,
    pub lzx_compress_enabled: bool,
    pub rollout_rel: String,
    pub process_families: Vec<String>,
    pub static_asset_dirs: Vec<String>,
    pub temp_prefixes: Vec<String>,
    pub mcp_schema_subdir: String,
    pub enabled: bool,
    pub parser: Option<crate::config::session_cfg::AgentParserSpec>,
    pub compression: Option<crate::config::session_cfg::AgentTierPolicySpec>,
    pub reclaim_rules: Vec<crate::config::session_cfg::SessionReclaimRuleSpec>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct CustomCommandMeasureSpec {
    pub id: String,
    pub label: String,
    pub zone_id: String,
    pub phase: String,
    pub executable: String,
    pub args: Vec<String>,
    pub dry_run_args: Vec<String>,
    pub working_dir: String,
    pub timeout_sec: u64,
    pub requires_approve: bool,
    pub enabled: bool,
}

impl Default for CustomCommandMeasureSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            zone_id: "caches_blindspot".to_owned(),
            phase: "probe".to_owned(),
            executable: String::new(),
            args: Vec::new(),
            dry_run_args: Vec::new(),
            working_dir: String::new(),
            timeout_sec: 15,
            requires_approve: true,
            enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CustomProjectMarkerSpec {
    pub marker_file: String,
    pub artifact_dir: String,
    pub kind: String,
    pub max_age_days: Option<f64>,
    pub safe_auto: bool,
    pub min_mb: Option<u64>,
    pub protect_if_present: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct PeerNodeSpec {
    pub id: String,
    pub endpoint_url: String,
    pub audience: String,
    pub bearer_env: String,
    pub timeout_ms: u64,
    pub enabled: bool,
    pub async_wake_enabled: bool,
}

impl Default for PeerNodeSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            endpoint_url: String::new(),
            audience: String::new(),
            bearer_env: String::new(),
            timeout_ms: 5_000,
            enabled: false,
            async_wake_enabled: false,
        }
    }
}

impl PeerNodeSpec {
    pub fn validate(&self) -> Result<()> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 64
            || id
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[].id must be 1..=64 ASCII `[a-zA-Z0-9_-]` chars (got `{}`)",
                self.id
            )));
        }
        let url = self.endpoint_url.trim();
        let low = url.to_ascii_lowercase();
        let valid_scheme = low.starts_with("https://")
            || low.starts_with("http://127.0.0.1")
            || low.starts_with("http://localhost")
            || low.starts_with("http://[::1]");
        if self.enabled && !valid_scheme {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[`{id}`].endpointUrl must use `https://` or loopback `http://127.0.0.1|localhost|[::1]` (got `{url}`)"
            )));
        }
        if self.timeout_ms < 100 || self.timeout_ms > 30_000 {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[`{id}`].timeoutMs must be 100..=30000 (got {})",
                self.timeout_ms
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpProfileCfg {
    pub profile: String,
    pub expose_mutation_tools: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub extensions_exposure: String,
    pub workspace_role: crate::platform_dto::WorkspaceRoleScope,
    pub peers: Vec<PeerNodeSpec>,
}

impl Default for McpProfileCfg {
    fn default() -> Self {
        Self {
            profile: "standard".to_owned(),
            expose_mutation_tools: true,
            default_dry_run: true,
            summary_only_plans: true,
            extensions_exposure: "auto".to_owned(),
            workspace_role: crate::platform_dto::WorkspaceRoleScope::Full,
            peers: Vec::new(),
        }
    }
}

impl McpProfileCfg {
    pub fn validate(&self) -> Result<()> {
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct WslCleanRuleSpec {
    pub id: String,
    pub kind: String,
    pub rel_path: String,
    pub keep_count: usize,
    pub max_age_days: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WslCleanCfg {
    #[serde(rename = "includeInClean")]
    pub include_in_clean: bool,
    #[serde(rename = "includeInAutogc")]
    pub include_in_autogc: bool,
    #[serde(rename = "cleanMergedWorktrees")]
    pub clean_merged_worktrees: bool,
    #[serde(rename = "keepVscVersions")]
    pub keep_vsc_versions: usize,
    #[serde(rename = "keepNvmVersions")]
    pub keep_nvm_versions: usize,
    #[serde(rename = "cleanOpencodeEvents")]
    pub clean_opencode_events: bool,
    #[serde(rename = "protectedPrefixes")]
    pub protected_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<WslCleanRuleSpec>,
}

impl Default for WslCleanCfg {
    fn default() -> Self {
        Self {
            include_in_clean: false,
            include_in_autogc: false,
            clean_merged_worktrees: false,
            keep_vsc_versions: 2,
            keep_nvm_versions: 2,
            clean_opencode_events: false,
            protected_prefixes: vec![".ssh".to_owned(), ".gnupg".to_owned()],
            rules: Vec::new(),
        }
    }
}
