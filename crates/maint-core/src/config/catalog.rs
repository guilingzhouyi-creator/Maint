//! Canonical production filesystem layout, binary catalog, and deployment defaults (Single Source of Truth).

/// Production executables bundled in `<main_dir>\bin` and release archives.
pub const CORE_BINARIES: &[&str] = &["maint.exe", "maintd-user.exe", "maintd-sys.exe"];

/// Machine-agnostic core configuration manifests under `<main_dir>\config`.
pub const CORE_CONFIG_FILES: &[&str] = &[
    "policy.json",
    "logging-policy.json",
    "governance-matrix.json",
    "elevation-registry.json",
];

/// Site-specific overlay files permitted during `--site-overlay-dir` merges.
pub const SITE_OVERLAY_FILES: &[&str] = &[
    "policy.local.json",
    "logging-policy.local.json",
    "README.md",
    "AGENTS.md",
    "elevation-registry.json",
    "policy.json",
    "logging-policy.json",
];

/// Root-level documentation files copied alongside release bundles.
pub const RELEASE_ROOT_DOCS: &[&str] = &["README.md", "README.zh-CN.md", "CHANGELOG.md"];

/// Legacy PowerShell shim files in `<main_dir>` cleaned when `--cleanup-legacy-shims` is active.
pub const LEGACY_HOME_SHIMS: &[&str] = &["Invoke-Audit.ps1"];

/// Legacy PowerShell script directories in `<main_dir>` cleaned when `--cleanup-legacy-shims` is active.
pub const LEGACY_HOME_DIRS: &[&str] = &["actions"];

/// Legacy shim files in `<out_dir>` cleaned when `--cleanup-legacy-shims` is active.
pub const LEGACY_OUT_SHIMS: &[&str] = &["Invoke-AutoGc.ps1"];

pub const REL_BIN_DIR: &str = "bin";
pub const REL_CONFIG_DIR: &str = "config";
pub const REL_DOCS_DIR: &str = "docs";
pub const REL_LIB_DIR: &str = "lib";
pub const REL_RELEASES_DIR: &str = "releases";
pub const REL_BACKUP_ROOT: &str = ".deploy-backup";
pub const REL_LAST_GOOD_BACKUP: &str = r".deploy-backup\last-good";

pub const REL_BUILD_MANIFEST: &str = r"bin\maint-build-manifest.json";
pub const REL_POLICY_JSON: &str = r"config\policy.json";
pub const REL_POLICY_LOCAL_JSON: &str = r"config\policy.local.json";
pub const REL_LOGGING_POLICY_JSON: &str = r"config\logging-policy.json";
pub const REL_GOVERNANCE_MATRIX_JSON: &str = r"config\governance-matrix.json";
pub const REL_ELEVATION_REGISTRY_JSON: &str = r"config\elevation-registry.json";
pub const REL_CONTRACT_DOC: &str = r"docs\agent-telemetry-contract.md";
pub const REL_DEVMEM_BRIDGE: &str = r"lib\devmem_bridge.py";
pub const REL_OPTIONAL_DEVMEM_BRIDGE: &str = r"scripts\optional\devmem_bridge.py";
pub const REL_DEPLOYMENT_LEDGER: &str = r"releases\deployments.jsonl";
pub const REL_DEPLOYMENTS_README: &str = r"releases\README.md";

pub const REL_DEPLOY_AUDIT_LOG: &str = r"logs\deploy-audit.jsonl";
pub const REL_AUTOGC_ACTIVE_LOCK: &str = r"logs\autogc-active.json";
pub const REL_DAEMON_SYS_STATE: &str = r"state\daemon-sys-state.json";
pub const REL_DAEMON_USER_STATE: &str = r"state\daemon-user-state.json";

pub const TEMP_STAGE_PREFIX: &str = "maint_prod_stage";
pub const TEMP_UAC_SHADOW_PREFIX: &str = "maint_uac_shadow";

pub const DEFAULT_ELEVATED_TEMP_PATHS: &[&str] = &[r"%SystemRoot%\Temp"];
pub const DEFAULT_ELEVATED_UPDATE_PATHS: &[&str] = &[r"%SystemRoot%\SoftwareDistribution\Download"];
pub const DEFAULT_ELEVATED_NVIDIA_PATHS: &[&str] = &[
    r"%LOCALAPPDATA%\NVIDIA\DXCache",
    r"%APPDATA%\NVIDIA\ComputeCache",
];
