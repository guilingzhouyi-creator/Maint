use super::constants::*;
use crate::version::SemVer3;
use std::path::{Path, PathBuf};

/// Zero-allocation canonical path resolver rooted at `<MAINT_HOME>`.
#[derive(Debug, Clone, Copy)]
pub struct HomePaths<'a> {
    root: &'a Path,
}

impl<'a> HomePaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn bin_dir(self) -> PathBuf {
        self.root.join(DIR_BIN)
    }

    #[must_use]
    pub fn bin(self, exe_name: &str) -> PathBuf {
        self.bin_dir().join(exe_name)
    }

    #[must_use]
    pub fn maint_exe(self) -> PathBuf {
        self.bin(BIN_MAINT_EXE)
    }

    #[must_use]
    pub fn user_daemon_exe(self) -> PathBuf {
        self.bin(BIN_MAINTD_USER_EXE)
    }

    #[must_use]
    pub fn sys_daemon_exe(self) -> PathBuf {
        self.bin(BIN_MAINTD_SYS_EXE)
    }

    #[must_use]
    pub fn build_manifest(self) -> PathBuf {
        self.bin_dir().join(FILE_BUILD_MANIFEST_JSON)
    }

    #[must_use]
    pub fn config_dir(self) -> PathBuf {
        self.root.join(DIR_CONFIG)
    }

    #[must_use]
    pub fn policy(self) -> PathBuf {
        self.config_dir().join(FILE_POLICY_JSON)
    }

    #[must_use]
    pub fn policy_local(self) -> PathBuf {
        self.config_dir().join(FILE_POLICY_LOCAL_JSON)
    }

    #[must_use]
    pub fn network(self) -> PathBuf {
        self.config_dir().join(FILE_NETWORK_JSON)
    }

    #[must_use]
    pub fn network_local(self) -> PathBuf {
        self.config_dir().join(FILE_NETWORK_LOCAL_JSON)
    }

    #[must_use]
    pub fn catalog_overrides_local(self) -> PathBuf {
        self.config_dir().join(FILE_CATALOG_OVERRIDES_LOCAL_JSON)
    }

    #[must_use]
    pub fn logging_policy(self) -> PathBuf {
        self.config_dir().join(FILE_LOGGING_POLICY_JSON)
    }

    #[must_use]
    pub fn logging_policy_local(self) -> PathBuf {
        self.config_dir().join(FILE_LOGGING_POLICY_LOCAL_JSON)
    }

    #[must_use]
    pub fn governance_matrix(self) -> PathBuf {
        self.config_dir().join(FILE_GOVERNANCE_MATRIX_JSON)
    }

    #[must_use]
    pub fn governance_matrix_local(self) -> PathBuf {
        self.config_dir().join(FILE_GOVERNANCE_MATRIX_LOCAL_JSON)
    }

    #[must_use]
    pub fn elevation_registry(self) -> PathBuf {
        self.config_dir().join(FILE_ELEVATION_REGISTRY_JSON)
    }

    #[must_use]
    pub fn elevation_registry_local(self) -> PathBuf {
        self.config_dir().join(FILE_ELEVATION_REGISTRY_LOCAL_JSON)
    }

    #[must_use]
    pub fn network_stacks(self) -> PathBuf {
        self.config_dir().join(FILE_NETWORK_STACKS_JSON)
    }

    #[must_use]
    pub fn network_stacks_local(self) -> PathBuf {
        self.config_dir().join(FILE_NETWORK_STACKS_LOCAL_JSON)
    }

    #[must_use]
    pub fn agent_catalog(self) -> PathBuf {
        self.config_dir().join(FILE_AGENT_CATALOG_JSON)
    }

    #[must_use]
    pub fn agent_catalog_local(self) -> PathBuf {
        self.config_dir().join(FILE_AGENT_CATALOG_LOCAL_JSON)
    }

    #[must_use]
    pub fn ports_config(self) -> PathBuf {
        self.config_dir().join(FILE_PORTS_JSON)
    }

    #[must_use]
    pub fn ports_config_local(self) -> PathBuf {
        self.config_dir().join(FILE_PORTS_LOCAL_JSON)
    }

    #[must_use]
    pub fn dns_doh_config(self) -> PathBuf {
        self.config_dir().join(FILE_DNS_DOH_CONFIG_JSON)
    }

    #[must_use]
    pub fn dns_doh_config_local(self) -> PathBuf {
        self.config_dir().join(FILE_DNS_DOH_CONFIG_LOCAL_JSON)
    }

    #[must_use]
    pub fn docs_contract(self) -> PathBuf {
        self.config_dir().join(FILE_DOCS_CONTRACT_JSON)
    }

    #[must_use]
    pub fn docs_dir(self) -> PathBuf {
        self.root.join(DIR_DOCS)
    }

    #[must_use]
    pub fn contract_doc(self) -> PathBuf {
        self.docs_dir().join(FILE_CONTRACT_DOC)
    }

    #[must_use]
    pub fn releases_dir(self) -> PathBuf {
        self.root.join(DIR_RELEASES)
    }

    #[must_use]
    pub fn deployments_ledger(self) -> PathBuf {
        self.releases_dir().join(FILE_DEPLOYMENTS_JSONL)
    }

    #[must_use]
    pub fn deployments_readme(self) -> PathBuf {
        self.releases_dir().join(FILE_DEPLOYMENTS_README)
    }

    #[must_use]
    pub fn logs_dir(self) -> PathBuf {
        self.root.join(DIR_LOGS)
    }

    #[must_use]
    pub fn deploy_audit_log(self) -> PathBuf {
        self.logs_dir().join(FILE_DEPLOY_AUDIT_JSONL)
    }

    #[must_use]
    pub fn state_dir(self) -> PathBuf {
        self.root.join(DIR_STATE)
    }

    #[must_use]
    pub fn changelog_en(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_MD)
    }

    #[must_use]
    pub fn changelog_zh(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_ZH_MD)
    }

    #[must_use]
    pub fn last_good_backup(self) -> PathBuf {
        self.root.join(DIR_BACKUP).join("last-good")
    }

    #[must_use]
    pub fn purgatory_dir(self) -> PathBuf {
        self.root.join(DIR_BACKUP).join(DIR_PURGATORY)
    }
}

fn sanitize_log_stem(raw: &str) -> String {
    let sanitized: String = raw
        .trim()
        .trim_start_matches("companion:")
        .trim_start_matches("ext-task:")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "companion".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Zero-allocation canonical path resolver rooted at `<out_dir>`.
#[derive(Debug, Clone, Copy)]
pub struct OutPaths<'a> {
    root: &'a Path,
}

impl<'a> OutPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn logs_dir(self) -> PathBuf {
        self.root.join(DIR_LOGS)
    }

    #[must_use]
    pub fn archive_logs_dir(self) -> PathBuf {
        self.logs_dir().join(DIR_ARCHIVE)
    }

    #[must_use]
    pub fn companion_logs_dir(self) -> PathBuf {
        self.logs_dir().join(DIR_COMPANIONS)
    }

    #[must_use]
    pub fn companion_log_file(self, stem: &str) -> PathBuf {
        self.companion_logs_dir()
            .join(format!("{}.log", sanitize_log_stem(stem)))
    }

    #[must_use]
    pub fn companion_pause_file(self, id: &str) -> PathBuf {
        self.state_dir()
            .join(format!("companion-pause-{}.json", sanitize_log_stem(id)))
    }

    #[must_use]
    pub fn circuit_reset_file(self, id: &str) -> PathBuf {
        self.state_dir()
            .join(format!("circuit-reset-{}.flag", sanitize_log_stem(id)))
    }

    #[must_use]
    pub fn network_lkg_ring_dir(self) -> PathBuf {
        self.state_dir().join("network-lkg-ring")
    }

    #[must_use]
    pub fn config_dir(self) -> PathBuf {
        self.root.join(DIR_CONFIG)
    }

    #[must_use]
    pub fn third_party_extensions(self) -> PathBuf {
        self.config_dir().join(FILE_THIRD_PARTY_EXTENSIONS_JSON)
    }

    #[must_use]
    pub fn maint_events_jsonl(self) -> PathBuf {
        self.logs_dir().join(FILE_MAINT_EVENTS_JSONL)
    }

    #[must_use]
    pub fn reg_backups_dir(self) -> PathBuf {
        self.root.join(DIR_BACKUPS).join(DIR_REG)
    }

    #[must_use]
    pub fn config_backups_dir(self) -> PathBuf {
        self.root.join(DIR_BACKUPS).join(DIR_CONFIG)
    }

    #[must_use]
    pub fn reports_dir(self) -> PathBuf {
        self.root.join(DIR_REPORTS)
    }

    #[must_use]
    pub fn state_dir(self) -> PathBuf {
        self.root.join(DIR_STATE)
    }

    #[must_use]
    pub fn quarantine_dir(self) -> PathBuf {
        self.root.join(DIR_QUARANTINE)
    }

    #[must_use]
    pub fn plans_dir(self) -> PathBuf {
        self.root.join(DIR_PLANS)
    }

    #[must_use]
    pub fn incidents_dir(self) -> PathBuf {
        self.logs_dir().join(DIR_INCIDENTS)
    }

    #[must_use]
    pub fn analytics_dir(self) -> PathBuf {
        self.root.join(DIR_ANALYTICS)
    }

    #[must_use]
    pub fn analytics_context_dir(self) -> PathBuf {
        self.analytics_dir().join(DIR_CONTEXT)
    }

    #[must_use]
    pub fn analytics_sessions_dir(self) -> PathBuf {
        self.analytics_dir().join(DIR_SESSIONS)
    }

    #[must_use]
    pub fn usage_ledger_sqlite(self) -> PathBuf {
        self.analytics_sessions_dir().join(FILE_USAGE_LEDGER_SQLITE)
    }

    #[must_use]
    pub fn sessions_analytics_latest(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn sessions_analytics_latest_md(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_ANALYTICS_LATEST_MD)
    }

    #[must_use]
    pub fn sessions_distilled_dir(self) -> PathBuf {
        self.analytics_sessions_dir().join(DIR_DISTILLED)
    }

    #[must_use]
    pub fn token_analytics_latest(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_TOKEN_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn token_analytics_latest_md(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_TOKEN_ANALYTICS_LATEST_MD)
    }

    #[must_use]
    pub fn sessions_index(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_INDEX_JSONL)
    }

    #[must_use]
    pub fn sessions_catalog_sqlite(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSIONS_CATALOG_SQLITE)
    }

    #[must_use]
    pub fn sessions_ir_jsonl(self) -> PathBuf {
        self.analytics_sessions_dir().join(FILE_SESSIONS_IR_JSONL)
    }

    #[must_use]
    pub fn session_lifecycle_state(self) -> PathBuf {
        self.analytics_sessions_dir()
            .join(FILE_SESSION_LIFECYCLE_STATE_JSON)
    }

    #[must_use]
    pub fn session_archives_dir(self) -> PathBuf {
        self.analytics_sessions_dir().join(DIR_SESSION_ARCHIVES)
    }

    #[must_use]
    pub fn session_zstd_dict(self) -> PathBuf {
        self.session_archives_dir().join(FILE_SESSION_ZSTD_DICT)
    }

    #[must_use]
    pub fn context_analytics_latest(self) -> PathBuf {
        self.analytics_context_dir()
            .join(FILE_CONTEXT_ANALYTICS_LATEST_JSON)
    }

    #[must_use]
    pub fn context_cache(self) -> PathBuf {
        self.analytics_context_dir().join(FILE_CONTEXT_CACHE_JSON)
    }

    #[must_use]
    pub fn context_history(self) -> PathBuf {
        self.analytics_context_dir()
            .join(FILE_CONTEXT_HISTORY_JSONL)
    }

    #[must_use]
    pub fn context_audit_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_CONTEXT_AUDIT_LATEST_JSON)
    }

    #[must_use]
    pub fn context_audit_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_CONTEXT_AUDIT_LATEST_MD)
    }

    #[must_use]
    pub fn autogc_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_LATEST_JSON)
    }

    #[must_use]
    pub fn autogc_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_LATEST_MD)
    }

    #[must_use]
    pub fn autogc_paths_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUTOGC_PATHS_JSON)
    }

    #[must_use]
    pub fn gc_ledger(self) -> PathBuf {
        self.logs_dir().join(FILE_GC_LEDGER_JSONL)
    }

    #[must_use]
    pub fn gc_sync_state(self) -> PathBuf {
        self.logs_dir().join(FILE_GC_SYNC_STATE_JSON)
    }

    #[must_use]
    pub fn distill_index(self) -> PathBuf {
        self.incidents_dir().join(FILE_DISTILL_INDEX_JSON)
    }

    #[must_use]
    pub fn maintenance_log(self) -> PathBuf {
        self.logs_dir().join(FILE_MAINTENANCE_LOG)
    }

    #[must_use]
    pub fn memcache_trend_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_MEMCACHE_TREND_LATEST_MD)
    }

    #[must_use]
    pub fn boot_snapshots(self) -> PathBuf {
        self.logs_dir().join(FILE_BOOT_SNAPSHOTS_JSONL)
    }

    #[must_use]
    pub fn resource_spikes(self) -> PathBuf {
        self.logs_dir().join(FILE_RESOURCE_SPIKES_JSONL)
    }

    #[must_use]
    pub fn autogc_active_lock(self) -> PathBuf {
        self.logs_dir().join(FILE_AUTOGC_ACTIVE_JSON)
    }

    #[must_use]
    pub fn runtime_governor_state(self) -> PathBuf {
        self.logs_dir().join(FILE_RUNTIME_GOVERNOR_STATE_JSON)
    }

    #[must_use]
    pub fn audit_log(self) -> PathBuf {
        self.logs_dir().join(FILE_AUDIT_LOG)
    }

    #[must_use]
    pub fn runtime_trend(self) -> PathBuf {
        self.reports_dir().join(FILE_RUNTIME_TREND_JSONL)
    }

    #[must_use]
    pub fn history_metrics(self) -> PathBuf {
        self.reports_dir().join(FILE_HISTORY_METRICS_JSONL)
    }

    #[must_use]
    pub fn elevated_snapshot(self) -> PathBuf {
        self.reports_dir().join(FILE_ELEVATED_SNAPSHOT_JSON)
    }

    #[must_use]
    pub fn audit_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_AUDIT_LATEST_JSON)
    }

    #[must_use]
    pub fn audit_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_AUDIT_LATEST_MD)
    }

    #[must_use]
    pub fn memcache_trend_latest(self) -> PathBuf {
        self.reports_dir().join(FILE_MEMCACHE_TREND_LATEST_JSON)
    }

    #[must_use]
    pub fn gc_trend_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_GC_TREND_LATEST_JSON)
    }

    #[must_use]
    pub fn gc_trend_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_GC_TREND_LATEST_MD)
    }

    #[must_use]
    pub fn telemetry_digest_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_DIGEST_LATEST_JSON)
    }

    #[must_use]
    pub fn telemetry_digest_latest_md(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_DIGEST_LATEST_MD)
    }

    #[must_use]
    pub fn telemetry_openmetrics_prom(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_OPENMETRICS_PROM)
    }

    #[must_use]
    pub fn telemetry_otlp_latest_json(self) -> PathBuf {
        self.reports_dir().join(FILE_TELEMETRY_OTLP_LATEST_JSON)
    }

    #[must_use]
    pub fn telemetry_digest_history_jsonl(self) -> PathBuf {
        self.analytics_dir()
            .join(FILE_TELEMETRY_DIGEST_HISTORY_JSONL)
    }

    #[must_use]
    pub fn telemetry_push_stream_jsonl(self) -> PathBuf {
        self.analytics_dir().join(FILE_TELEMETRY_PUSH_STREAM_JSONL)
    }

    #[must_use]
    pub fn telemetry_push_token_file(self) -> PathBuf {
        self.state_dir().join(FILE_TELEMETRY_PUSH_TOKEN)
    }

    #[must_use]
    pub fn incidents_index(self) -> PathBuf {
        self.incidents_dir().join(FILE_INCIDENTS_INDEX_JSON)
    }

    #[must_use]
    pub fn scan_zones_cache(self) -> PathBuf {
        self.state_dir().join(FILE_SCAN_ZONES_CACHE_JSON)
    }

    #[must_use]
    pub fn daemon_user_state(self) -> PathBuf {
        self.state_dir().join(FILE_DAEMON_USER_STATE_JSON)
    }

    #[must_use]
    pub fn daemon_sys_state(self) -> PathBuf {
        self.state_dir().join(FILE_DAEMON_SYS_STATE_JSON)
    }
}

/// Zero-allocation canonical path resolver rooted at a repository checkout (`<repo_root>`).
#[derive(Debug, Clone, Copy)]
pub struct RepoPaths<'a> {
    root: &'a Path,
}

impl<'a> RepoPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn cargo_toml(self) -> PathBuf {
        self.root.join(FILE_CARGO_TOML)
    }

    #[must_use]
    pub fn cargo_lock(self) -> PathBuf {
        self.root.join(FILE_CARGO_LOCK)
    }

    #[must_use]
    pub fn changelog(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_MD)
    }

    #[must_use]
    pub fn changelog_zh(self) -> PathBuf {
        self.root.join(FILE_CHANGELOG_ZH_MD)
    }

    #[must_use]
    pub fn benches_dir(self) -> PathBuf {
        self.root.join(DIR_BENCHES)
    }

    #[must_use]
    pub fn baseline_json(self) -> PathBuf {
        self.benches_dir().join(FILE_BASELINE_JSON)
    }

    #[must_use]
    pub fn dist_dir(self) -> PathBuf {
        self.root.join(DIR_DIST)
    }

    #[must_use]
    pub fn dist_bundle_dir(self, ver: SemVer3) -> PathBuf {
        self.dist_dir().join(format!("maint-v{ver}-win64"))
    }

    #[must_use]
    pub fn docs_dir(self) -> PathBuf {
        self.root.join(DIR_DOCS)
    }

    #[must_use]
    pub fn releases_docs_dir(self) -> PathBuf {
        self.docs_dir().join(DIR_RELEASES)
    }

    #[must_use]
    pub fn release_dossier_md(self, ver: SemVer3) -> PathBuf {
        self.releases_docs_dir().join(format!("v{ver}.md"))
    }

    #[must_use]
    pub fn release_dossier_manifest(self, ver: SemVer3) -> PathBuf {
        self.releases_docs_dir()
            .join(format!("release-manifest-v{ver}.json"))
    }

    #[must_use]
    pub fn contract_doc(self) -> PathBuf {
        self.docs_dir().join(FILE_CONTRACT_DOC)
    }
}

/// Zero-allocation canonical path resolver rooted at a proxy/network root (`<proxy_root>`).
#[derive(Debug, Clone, Copy)]
pub struct ProxySetupPaths<'a> {
    root: &'a Path,
}

impl<'a> ProxySetupPaths<'a> {
    #[must_use]
    pub const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    #[must_use]
    pub const fn root(self) -> &'a Path {
        self.root
    }

    #[must_use]
    pub fn setup_dir(self) -> PathBuf {
        self.root.join(DIR_SETUP)
    }

    #[must_use]
    pub fn archive_dir(self) -> PathBuf {
        self.root.join(DIR_ARCHIVE)
    }

    #[must_use]
    pub fn ports_json(self) -> PathBuf {
        self.setup_dir().join(FILE_PORTS_JSON)
    }

    #[must_use]
    pub fn current_tz_iana(self) -> PathBuf {
        self.archive_dir().join(FILE_CURRENT_TZ_IANA)
    }

    #[must_use]
    pub fn dns_baseline_json(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_BASELINE_JSON)
    }

    #[must_use]
    pub fn dns_applied_json(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_APPLIED_JSON)
    }

    #[must_use]
    pub fn dns_doh_disabled_flag(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_DOH_DISABLED_FLAG)
    }

    #[must_use]
    pub fn dns_switch_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_SWITCH_LOG)
    }

    #[must_use]
    pub fn dns_restore_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_RESTORE_LOG)
    }

    #[must_use]
    pub fn dns_guard_log(self) -> PathBuf {
        self.archive_dir().join(FILE_DNS_GUARD_LOG)
    }

    #[must_use]
    pub fn wsl_proxy_disabled_flag(self) -> PathBuf {
        self.archive_dir().join(FILE_WSL_PROXY_DISABLED_FLAG)
    }

    #[must_use]
    pub fn service_log(self) -> PathBuf {
        self.root.join(FILE_SERVICE_LOG)
    }

    #[must_use]
    pub fn bridge_log(self) -> PathBuf {
        self.root.join(FILE_BRIDGE_LOG)
    }

    #[must_use]
    pub fn bridge_error_log(self) -> PathBuf {
        self.root.join(FILE_BRIDGE_ERROR_LOG)
    }

    #[must_use]
    pub fn timezone_cascade_log(self) -> PathBuf {
        self.root.join(FILE_TIMEZONE_CASCADE_LOG)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_library_resolvers_build_expected_canonical_paths() {
        let home = Path::new(r"C:\Maintenance");
        let hp = HomePaths::new(home);
        assert_eq!(hp.policy(), home.join("config").join("policy.json"));
        assert_eq!(
            hp.policy_local(),
            home.join("config").join("policy.local.json")
        );
        assert_eq!(hp.maint_exe(), home.join("bin").join("maint.exe"));
        assert_eq!(
            hp.deployments_ledger(),
            home.join("releases").join("deployments.jsonl")
        );

        let out = Path::new(r"C:\Out");
        let op = OutPaths::new(out);
        assert_eq!(
            op.usage_ledger_sqlite(),
            out.join("analytics")
                .join("sessions")
                .join("usage-ledger.sqlite")
        );
        assert_eq!(
            op.scan_zones_cache(),
            out.join("state").join("scan-zones-cache.json")
        );
        assert_eq!(op.incidents_dir(), out.join("logs").join("incidents"));
        assert_eq!(
            op.distill_index(),
            out.join("logs")
                .join("incidents")
                .join("distill-index.json")
        );
        assert_eq!(
            op.context_analytics_latest(),
            out.join("analytics")
                .join("context")
                .join("context-analytics-latest.json")
        );
        assert_eq!(
            op.context_audit_latest_json(),
            out.join("reports").join("context-audit-latest.json")
        );

        let repo = Path::new(r"R:\CODE\pc-maintenance-rs");
        let rp = RepoPaths::new(repo);
        let v = SemVer3::new(0, 13, 1);
        assert_eq!(
            rp.baseline_json(),
            repo.join("benches").join("baseline.json")
        );
        assert_eq!(
            rp.release_dossier_md(v),
            repo.join("docs").join("releases").join("v0.13.1.md")
        );
    }
}
