//! Unified Config Plane (`ConfigPlanePool`, typed domain projections, and reader provenance registry).
//!
//! Organizes Maint's runtime configuration into **8 orthogonal logical domains** backed by
//! **4 compact config groups + 1 Medium-IL user extension file**:
//! 1. `config/policy(.local).json` -> `core_host`, `storage_gc`, `daemon_runtime`, `sessions_memory`
//! 2. `config/network(.local).json` -> `network` (unifies `profile`, `ports`, `doh`, admin `stacks`)
//! 3. `config/logging-policy(.local).json` -> `observability_logs` (unifies logging, rotation, retention & `telemetryDigest`)
//! 4. `config/catalog-overrides.local.json` -> `governance_ssot` (sparse overrides on compiled-in SSOT catalogs)
//! 5. `<out_dir>/config/third-party-extensions.json` -> `user_extensions` (Medium-IL only; `maintd-sys` never reads)

use crate::config::catalog_overrides::CatalogOverridesDoc;
use crate::config::governance_cfg::{ElevationRegistry, GovernanceMatrix};
use crate::config::logging_cfg::LoggingPolicy;
use crate::config::network_cfg::NetworkConfig;
use crate::config::policy::{
    AgentAdapterSpec, AgentStorageGovCfg, AutoGcCfg, CleanBehaviorCfg, CompanionSupervisorSpec,
    ContextGovCfg, CustomCommandMeasureSpec, CustomProjectMarkerSpec, DaemonScheduleCfg,
    DeployPipelineCfg, HardwareGuardCfg, HotReloadCfg, InferenceGovCfg, LedgerCategoryRuleSpec,
    McpProfileCfg, MemoryBridgeCfg, Policy, RuntimeMonCfg, RuntimePoolsCfg, ScanZoneCfg,
    SystemTuningCfg, TasksCatalogCfg, ThresholdsCfg, WorkspaceAliasCfg, WslCleanCfg, WslGovCfg,
};
use crate::config::session_cfg::{AgentCatalogDoc, SessionGovernanceCfg};
use crate::config::{HomePaths, OutPaths};
use crate::error::{MaintError, Result};
use crate::pool::{ConfigSnapshotCache, PoolStats};
use crate::rules::{AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec};
use crate::sync::sha256_hex_file;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigDomainId {
    CoreHost,
    StorageGc,
    Network,
    ObservabilityLogs,
    DaemonRuntime,
    SessionsMemory,
    GovernanceSsot,
    UserExtensions,
}

impl ConfigDomainId {
    pub const ALL: [Self; 8] = [
        Self::CoreHost,
        Self::StorageGc,
        Self::Network,
        Self::ObservabilityLogs,
        Self::DaemonRuntime,
        Self::SessionsMemory,
        Self::GovernanceSsot,
        Self::UserExtensions,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::CoreHost => "core_host",
            Self::StorageGc => "storage_gc",
            Self::Network => "network",
            Self::ObservabilityLogs => "observability_logs",
            Self::DaemonRuntime => "daemon_runtime",
            Self::SessionsMemory => "sessions_memory",
            Self::GovernanceSsot => "governance_ssot",
            Self::UserExtensions => "user_extensions",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core_host" | "core" | "host" => Ok(Self::CoreHost),
            "storage_gc" | "storage" | "gc" | "autogc" => Ok(Self::StorageGc),
            "network" | "net" => Ok(Self::Network),
            "observability_logs" | "observability" | "logs" | "logging" => {
                Ok(Self::ObservabilityLogs)
            }
            "daemon_runtime" | "daemon" | "daemons" | "runtime" => Ok(Self::DaemonRuntime),
            "sessions_memory" | "sessions" | "memory" | "ai" => Ok(Self::SessionsMemory),
            "governance_ssot" | "governance" | "ssot" | "catalog" => Ok(Self::GovernanceSsot),
            "user_extensions" | "extensions" | "ext" => Ok(Self::UserExtensions),
            other => Err(MaintError::InvalidConfig(format!(
                "unknown config domain `{other}` (expected core_host|storage_gc|network|observability_logs|daemon_runtime|sessions_memory|governance_ssot|user_extensions)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub physical_target: &'static str,
    pub base_file: &'static str,
    pub overlay_file: &'static str,
    pub default_pointer_prefix: &'static str,
    pub il_boundary: &'static str,
    pub sys_daemon_readable: bool,
    pub consumer_crates: &'static [&'static str],
    pub hot_reload_group: &'static str,
    pub key_sections: &'static [&'static str],
}

/// Compile-time SSOT provenance catalog documenting every configuration domain,
/// its physical storage file, IL trust wall, consuming crates, and hot-reload group.
pub const CONFIG_DOMAIN_SPECS: &[ConfigDomainSpec] = &[
    ConfigDomainSpec {
        id: "core_host",
        title: "Core Host Paths, Safety Guards & Process Families",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / AllRead",
        sys_daemon_readable: true,
        consumer_crates: &["maint-core", "maint-win32", "maint-analytics", "maint-cli"],
        hot_reload_group: "core",
        key_sections: &[
            "version",
            "system_drive",
            "dev_drive_root",
            "output_dir",
            "code_roots",
            "protected_prefixes",
            "workspace_aliases",
            "process_families",
        ],
    },
    ConfigDomainSpec {
        id: "storage_gc",
        title: "4-Zone Storage Thresholds, AutoGC, Clean & WSL Clean",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / MediumRead",
        sys_daemon_readable: false,
        consumer_crates: &["maint-analytics", "maint-cli", "maintd-user"],
        hot_reload_group: "core",
        key_sections: &[
            "thresholds",
            "autogc",
            "scan_zones",
            "clean_behavior",
            "wsl_clean",
            "registered_zones",
            "registered_rules",
            "registered_autogc_paths",
        ],
    },
    ConfigDomainSpec {
        id: "network",
        title: "Unified Network Control Plane (Profile, Ports, DoH, Admin Stacks)",
        physical_target: "network",
        base_file: crate::config::catalog::REL_NETWORK_JSON,
        overlay_file: crate::config::catalog::REL_NETWORK_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / DualILRead (UserStacks isolated)",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-core",
            "maint-win32",
            "maint-analytics",
            "maint-cli",
            "maintd-user",
            "maintd-sys",
        ],
        hot_reload_group: "network",
        key_sections: &["profile", "ports", "doh", "stacks"],
    },
    ConfigDomainSpec {
        id: "observability_logs",
        title: "Unified Logging, Retention, Redaction, Distill & Open Telemetry Digest",
        physical_target: "logging_policy",
        base_file: crate::config::catalog::REL_LOGGING_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_LOGGING_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / AllRead",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-core::logging",
            "maint-analytics::logs",
            "maint-analytics::telemetry_digest",
            "maint-cli",
            "maintd-user",
            "maintd-sys",
        ],
        hot_reload_group: "observability",
        key_sections: &[
            "minLevel",
            "componentLevels",
            "stormDedupSecs",
            "redactUserPaths",
            "daemonLogRotateBytes",
            "appLogRetention",
            "telemetryDigest",
            "distill",
            "lifecycle",
        ],
    },
    ConfigDomainSpec {
        id: "daemon_runtime",
        title: "Dual-IL Daemon Scheduling, Hot Reload, Pools, Governor & Companions",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / DualILRead",
        sys_daemon_readable: true,
        consumer_crates: &["maint-analytics", "maint-cli", "maintd-user", "maintd-sys"],
        hot_reload_group: "core",
        key_sections: &[
            "daemon_schedule",
            "hot_reload",
            "runtime_pools",
            "hardware_guard",
            "runtime_monitoring",
            "wsl_governor",
            "inference_governance",
            "tasks_catalog",
            "companion_supervisors",
            "mcp",
        ],
    },
    ConfigDomainSpec {
        id: "sessions_memory",
        title: "AI Session Governance, Context Telemetry & Memory Bridge",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / CLI-MCP-Only (No SQLite in Daemons)",
        sys_daemon_readable: false,
        consumer_crates: &["maint-sessions", "maint-analytics", "maint-cli"],
        hot_reload_group: "core",
        key_sections: &[
            "agent_storage_governance",
            "session_governance",
            "context_governance",
            "memory_bridge",
            "agent_adapters",
            "custom_ledger_category_rules",
        ],
    },
    ConfigDomainSpec {
        id: "governance_ssot",
        title: "Compiled-in SSOT Catalogs (CON-* Matrix, Agents, Elevation) + Sparse Overrides",
        physical_target: "catalog_overrides",
        base_file: "",
        overlay_file: crate::config::catalog::REL_CATALOG_OVERRIDES_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "CompiledSSOT + AdminSparseOverride",
        sys_daemon_readable: false,
        consumer_crates: &["maint-analytics::audit", "maint-sessions", "maint-cli"],
        hot_reload_group: "catalog_overrides",
        key_sections: &["agentCatalog", "governanceMatrix", "elevationRegistry"],
    },
    ConfigDomainSpec {
        id: "user_extensions",
        title: "Medium-IL User Extensions (User Tasks, Companions & User Network Stacks)",
        physical_target: "third_party_extensions",
        base_file: r"<out_dir>\config\third-party-extensions.json",
        overlay_file: "",
        default_pointer_prefix: "/",
        il_boundary: "MediumILUserWritable (FORBIDDEN in maintd-sys)",
        sys_daemon_readable: false,
        consumer_crates: &["maint-cli", "maintd-user"],
        hot_reload_group: "user_ext",
        key_sections: &[
            "third_party_tasks",
            "third_party_companions",
            "network_stacks",
        ],
    },
];

#[must_use]
pub fn domain_spec(id: ConfigDomainId) -> &'static ConfigDomainSpec {
    let key = id.id();
    for spec in CONFIG_DOMAIN_SPECS {
        if spec.id == key {
            return spec;
        }
    }
    &CONFIG_DOMAIN_SPECS[0]
}

#[derive(Debug, Clone, Copy)]
pub struct CoreHostView<'a> {
    pub version: &'a str,
    pub manual_path: &'a str,
    pub archive_path: &'a str,
    pub output_dir: &'a str,
    pub system_drive: &'a str,
    pub dev_drive_root: &'a str,
    pub code_roots: &'a [String],
    pub build_artifact_names: &'a [String],
    pub protected_prefixes: &'a [String],
    pub workspace_aliases: &'a [WorkspaceAliasCfg],
    pub extra_workspace_roots: &'a [String],
    pub process_families: &'a BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct StorageGcView<'a> {
    pub thresholds: &'a ThresholdsCfg,
    pub autogc: &'a AutoGcCfg,
    pub scan_zones: &'a ScanZoneCfg,
    pub clean_behavior: &'a CleanBehaviorCfg,
    pub wsl_clean: &'a WslCleanCfg,
    pub a1_temp_exclude_regex: &'a str,
    pub a6_exclude_dir_regex: &'a str,
    pub custom_project_markers: &'a [CustomProjectMarkerSpec],
    pub blindspot_vendor_safelist_extra: &'a [String],
    pub dev_drive_skip_dirs_extra: &'a [String],
    pub registered_zones: &'a [RecognitionZoneSpec],
    pub registered_rules: &'a [RegisteredRuleSpec],
    pub registered_autogc_paths: &'a [AutoGcPathRuleSpec],
}

#[derive(Debug, Clone, Copy)]
pub struct DaemonRuntimeView<'a> {
    pub daemon_schedule: &'a DaemonScheduleCfg,
    pub hot_reload: &'a HotReloadCfg,
    pub runtime_pools: &'a RuntimePoolsCfg,
    pub hardware_guard: &'a HardwareGuardCfg,
    pub runtime_monitoring: &'a RuntimeMonCfg,
    pub system_tuning: &'a SystemTuningCfg,
    pub wsl_governor: &'a WslGovCfg,
    pub inference_governance: &'a InferenceGovCfg,
    pub deploy_pipeline: &'a DeployPipelineCfg,
    pub tasks_catalog: &'a TasksCatalogCfg,
    pub companion_supervisors: &'a [CompanionSupervisorSpec],
    pub custom_measures: &'a [CustomCommandMeasureSpec],
    pub mcp: &'a McpProfileCfg,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionsMemoryView<'a> {
    pub agent_storage_governance: &'a AgentStorageGovCfg,
    pub session_governance: &'a SessionGovernanceCfg,
    pub context_governance: &'a ContextGovCfg,
    pub memory_bridge: &'a MemoryBridgeCfg,
    pub agent_adapters: &'a [AgentAdapterSpec],
    pub custom_ledger_category_rules: &'a [LedgerCategoryRuleSpec],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainGenerationSet {
    pub core: u64,
    pub network: u64,
    pub observability: u64,
    pub catalog_overrides: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainFingerprints {
    pub core: String,
    pub network: String,
    pub observability: String,
    pub catalog_overrides: String,
}

#[derive(Debug, Clone)]
pub struct ConfigPlaneSnapshot {
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub observability: Arc<LoggingPolicy>,
    pub catalog_overrides: Arc<CatalogOverridesDoc>,
    pub generations: DomainGenerationSet,
    pub fingerprints: ConfigDomainFingerprints,
    pub loaded_from_lkg: bool,
    pub last_error: Option<String>,
}

impl ConfigPlaneSnapshot {
    #[must_use]
    pub fn core_host(&self) -> CoreHostView<'_> {
        let p = &self.policy;
        CoreHostView {
            version: &p.version,
            manual_path: &p.manual_path,
            archive_path: &p.archive_path,
            output_dir: &p.output_dir,
            system_drive: &p.system_drive,
            dev_drive_root: &p.dev_drive_root,
            code_roots: &p.code_roots,
            build_artifact_names: &p.build_artifact_names,
            protected_prefixes: &p.protected_prefixes,
            workspace_aliases: &p.workspace_aliases,
            extra_workspace_roots: &p.extra_workspace_roots,
            process_families: &p.process_families,
        }
    }

    #[must_use]
    pub fn storage_gc(&self) -> StorageGcView<'_> {
        let p = &self.policy;
        StorageGcView {
            thresholds: &p.thresholds,
            autogc: &p.autogc,
            scan_zones: &p.scan_zones,
            clean_behavior: &p.clean_behavior,
            wsl_clean: &p.wsl_clean,
            a1_temp_exclude_regex: &p.a1_temp_exclude_regex,
            a6_exclude_dir_regex: &p.a6_exclude_dir_regex,
            custom_project_markers: &p.custom_project_markers,
            blindspot_vendor_safelist_extra: &p.blindspot_vendor_safelist_extra,
            dev_drive_skip_dirs_extra: &p.dev_drive_skip_dirs_extra,
            registered_zones: &p.registered_zones,
            registered_rules: &p.registered_rules,
            registered_autogc_paths: &p.registered_autogc_paths,
        }
    }

    #[must_use]
    pub fn network(&self) -> &NetworkConfig {
        &self.network
    }

    #[must_use]
    pub fn observability(&self) -> &LoggingPolicy {
        &self.observability
    }

    #[must_use]
    pub fn daemon_runtime(&self) -> DaemonRuntimeView<'_> {
        let p = &self.policy;
        DaemonRuntimeView {
            daemon_schedule: &p.daemon_schedule,
            hot_reload: &p.hot_reload,
            runtime_pools: &p.runtime_pools,
            hardware_guard: &p.hardware_guard,
            runtime_monitoring: &p.runtime_monitoring,
            system_tuning: &p.system_tuning,
            wsl_governor: &p.wsl_governor,
            inference_governance: &p.inference_governance,
            deploy_pipeline: &p.deploy_pipeline,
            tasks_catalog: &p.tasks_catalog,
            companion_supervisors: &p.companion_supervisors,
            custom_measures: &p.custom_measures,
            mcp: &p.mcp,
        }
    }

    #[must_use]
    pub fn sessions_memory(&self) -> SessionsMemoryView<'_> {
        let p = &self.policy;
        SessionsMemoryView {
            agent_storage_governance: &p.agent_storage_governance,
            session_governance: &p.session_governance,
            context_governance: &p.context_governance,
            memory_bridge: &p.memory_bridge,
            agent_adapters: &p.agent_adapters,
            custom_ledger_category_rules: &p.custom_ledger_category_rules,
        }
    }

    #[must_use]
    pub fn effective_agent_catalog(&self) -> AgentCatalogDoc {
        self.catalog_overrides.apply_to_agent_catalog()
    }

    #[must_use]
    pub fn effective_governance_matrix(&self) -> GovernanceMatrix {
        self.catalog_overrides.apply_to_governance_matrix()
    }

    #[must_use]
    pub fn effective_elevation_registry(
        &self,
        proxy_configured: bool,
        main_dir: &Path,
    ) -> ElevationRegistry {
        self.catalog_overrides
            .apply_to_elevation_registry(proxy_configured, main_dir)
    }
}

/// Unified per-domain hot-reload snapshot pool replacing scattered global config caches.
pub struct ConfigPlanePool {
    policy: ConfigSnapshotCache<Policy>,
    network: ConfigSnapshotCache<NetworkConfig>,
    observability: ConfigSnapshotCache<LoggingPolicy>,
    catalog_overrides: ConfigSnapshotCache<CatalogOverridesDoc>,
}

impl ConfigPlanePool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            policy: ConfigSnapshotCache::new(16),
            network: ConfigSnapshotCache::new(16),
            observability: ConfigSnapshotCache::new(16),
            catalog_overrides: ConfigSnapshotCache::new(8),
        }
    }

    pub fn snapshot_for(&self, main_dir: &Path) -> Result<ConfigPlaneSnapshot> {
        self.load_impl(main_dir, false)
    }

    pub fn force_reload(&self, main_dir: &Path) -> Result<ConfigPlaneSnapshot> {
        self.load_impl(main_dir, true)
    }

    fn load_impl(&self, main_dir: &Path, bypass_stat: bool) -> Result<ConfigPlaneSnapshot> {
        let hp = HomePaths::new(main_dir);
        let pol_base = hp.policy();
        let pol_local = hp.policy_local();
        let net_base = hp.network();
        let net_local = hp.network_local();
        let obs_base = hp.logging_policy();
        let obs_local = hp.logging_policy_local();
        let cat_ov = hp.catalog_overrides_local();

        let pol_snap = self.policy.get_or_load_with(
            main_dir,
            &[pol_base.as_path(), pol_local.as_path()],
            bypass_stat,
            || Policy::load_from_main_dir(main_dir),
        )?;

        let net_snap = self.network.get_or_load_with(
            main_dir,
            &[net_base.as_path(), net_local.as_path()],
            bypass_stat,
            || NetworkConfig::load_from_main_dir(main_dir),
        )?;

        let obs_snap = self.observability.get_or_load_with(
            main_dir,
            &[obs_base.as_path(), obs_local.as_path()],
            bypass_stat,
            || {
                let lp = LoggingPolicy::load_or_default(main_dir);
                lp.validate()?;
                Ok(lp)
            },
        )?;

        let cat_snap = self.catalog_overrides.get_or_load_with(
            main_dir,
            &[cat_ov.as_path()],
            bypass_stat,
            || CatalogOverridesDoc::load_from_main_dir(main_dir),
        )?;

        let mut errs = Vec::new();
        for e in [
            &pol_snap.last_error,
            &net_snap.last_error,
            &obs_snap.last_error,
            &cat_snap.last_error,
        ]
        .into_iter()
        .flatten()
        {
            errs.push(e.as_str());
        }

        Ok(ConfigPlaneSnapshot {
            policy: pol_snap.value,
            network: net_snap.value,
            observability: obs_snap.value,
            catalog_overrides: cat_snap.value,
            generations: DomainGenerationSet {
                core: pol_snap.generation,
                network: net_snap.generation,
                observability: obs_snap.generation,
                catalog_overrides: cat_snap.generation,
            },
            fingerprints: ConfigDomainFingerprints {
                core: pol_snap.fingerprint,
                network: net_snap.fingerprint,
                observability: obs_snap.fingerprint,
                catalog_overrides: cat_snap.fingerprint,
            },
            loaded_from_lkg: pol_snap.loaded_from_lkg
                || net_snap.loaded_from_lkg
                || obs_snap.loaded_from_lkg
                || cat_snap.loaded_from_lkg,
            last_error: (!errs.is_empty()).then(|| errs.join(" | ")),
        })
    }

    pub fn invalidate(&self, main_dir: &Path) {
        self.policy.invalidate(main_dir);
        self.network.invalidate(main_dir);
        self.observability.invalidate(main_dir);
        self.catalog_overrides.invalidate(main_dir);
    }

    pub fn invalidate_target(&self, main_dir: &Path, domain: ConfigDomainId) {
        match domain {
            ConfigDomainId::CoreHost
            | ConfigDomainId::StorageGc
            | ConfigDomainId::DaemonRuntime
            | ConfigDomainId::SessionsMemory => self.policy.invalidate(main_dir),
            ConfigDomainId::Network => self.network.invalidate(main_dir),
            ConfigDomainId::ObservabilityLogs => self.observability.invalidate(main_dir),
            ConfigDomainId::GovernanceSsot => self.catalog_overrides.invalidate(main_dir),
            ConfigDomainId::UserExtensions => {}
        }
    }

    #[must_use]
    pub fn stats(&self) -> BTreeMap<&'static str, PoolStats> {
        BTreeMap::from([
            ("policy", self.policy.stats()),
            ("network", self.network.stats()),
            ("observability", self.observability.stats()),
            ("catalog_overrides", self.catalog_overrides.stats()),
        ])
    }
}

impl Default for ConfigPlanePool {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_CONFIG_PLANE: OnceLock<ConfigPlanePool> = OnceLock::new();

#[must_use]
pub fn global_config_plane_pool() -> &'static ConfigPlanePool {
    GLOBAL_CONFIG_PLANE.get_or_init(ConfigPlanePool::new)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainStatusRow {
    pub id: &'static str,
    pub title: &'static str,
    pub physical_target: &'static str,
    pub base_path: String,
    pub base_exists: bool,
    pub overlay_path: String,
    pub overlay_exists: bool,
    pub base_sha256: Option<String>,
    pub overlay_sha256: Option<String>,
    pub generation: u64,
    pub il_boundary: &'static str,
    pub sys_daemon_readable: bool,
    pub consumer_crates: &'static [&'static str],
    pub hot_reload_group: &'static str,
    pub key_sections: &'static [&'static str],
}

fn resolve_domain_paths(main_dir: &Path, out_dir: Option<&Path>, id: &str) -> (PathBuf, PathBuf) {
    let hp = HomePaths::new(main_dir);
    match id {
        "core_host" | "storage_gc" | "daemon_runtime" | "sessions_memory" => {
            (hp.policy(), hp.policy_local())
        }
        "network" => (hp.network(), hp.network_local()),
        "observability_logs" => (hp.logging_policy(), hp.logging_policy_local()),
        "governance_ssot" => (PathBuf::new(), hp.catalog_overrides_local()),
        "user_extensions" => {
            let ext_p = out_dir
                .map(|o| OutPaths::new(o).third_party_extensions())
                .unwrap_or_else(|| {
                    OutPaths::new(&crate::discovery::resolve_out_dir_from_home(main_dir, None))
                        .third_party_extensions()
                });
            (ext_p, PathBuf::new())
        }
        _ => (PathBuf::new(), PathBuf::new()),
    }
}

/// Build the complete live status inventory across all 8 configuration domains.
#[must_use]
pub fn build_domain_inventory(
    main_dir: &Path,
    out_dir: Option<&Path>,
) -> Vec<ConfigDomainStatusRow> {
    let gens = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.generations)
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(CONFIG_DOMAIN_SPECS.len());
    for spec in CONFIG_DOMAIN_SPECS {
        let (base_p, ov_p) = resolve_domain_paths(main_dir, out_dir, spec.id);
        let base_exists = !base_p.as_os_str().is_empty() && base_p.is_file();
        let overlay_exists = !ov_p.as_os_str().is_empty() && ov_p.is_file();
        let base_sha256 = base_exists
            .then(|| sha256_hex_file(&base_p))
            .and_then(Result::ok);
        let overlay_sha256 = overlay_exists
            .then(|| sha256_hex_file(&ov_p))
            .and_then(Result::ok);
        let generation = match spec.hot_reload_group {
            "core" => gens.core,
            "network" => gens.network,
            "observability" => gens.observability,
            "catalog_overrides" => gens.catalog_overrides,
            _ => 0,
        };
        rows.push(ConfigDomainStatusRow {
            id: spec.id,
            title: spec.title,
            physical_target: spec.physical_target,
            base_path: if base_p.as_os_str().is_empty() {
                "compiled-in://ssot".to_owned()
            } else {
                base_p.display().to_string()
            },
            base_exists,
            overlay_path: if ov_p.as_os_str().is_empty() {
                String::new()
            } else {
                ov_p.display().to_string()
            },
            overlay_exists,
            base_sha256: base_sha256.map(|(h, _)| h),
            overlay_sha256: overlay_sha256.map(|(h, _)| h),
            generation,
            il_boundary: spec.il_boundary,
            sys_daemon_readable: spec.sys_daemon_readable,
            consumer_crates: spec.consumer_crates,
            hot_reload_group: spec.hot_reload_group,
            key_sections: spec.key_sections,
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempSandboxDir;

    #[test]
    fn config_domain_specs_cover_all_ids_with_canonical_paths() {
        assert_eq!(CONFIG_DOMAIN_SPECS.len(), ConfigDomainId::ALL.len());
        for dom in ConfigDomainId::ALL {
            let spec = domain_spec(dom);
            assert_eq!(spec.id, dom.id());
            assert_eq!(ConfigDomainId::parse(dom.id()).ok(), Some(dom));
            assert!(
                !spec.base_file.is_empty() || !spec.overlay_file.is_empty(),
                "domain `{}` missing both base_file and overlay_file",
                spec.id
            );
        }
        let Ok(sb) = TempSandboxDir::create("maint_cfg_plane_inv") else {
            return;
        };
        let rows = build_domain_inventory(sb.path(), Some(sb.path()));
        assert_eq!(rows.len(), ConfigDomainId::ALL.len());
        assert!(rows
            .iter()
            .any(|r| r.id == "governance_ssot" && r.base_path == "compiled-in://ssot"));
    }
}
