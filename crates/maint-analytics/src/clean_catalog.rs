use crate::scan_zones::ScanZone;
use maint_core::config::Policy;
use maint_core::rules::{
    merge_rule_specs, merge_zone_specs, resolve_origin_path, HostPathEnv, PathOriginSpec,
    RecognitionZoneSpec, RegisteredRuleSpec, RuleMatcherSpec, ZONE_AI_AGENTS,
    ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};
use maint_win32::{resolve_known_folder_path, WinKnownFolder};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Declarative path resolution origin for cleanup & audit probes (`CleanerML`-inspired SSOT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogPathOrigin {
    WindowsDir(&'static str),
    LocalAppData(&'static str),
    AppData(&'static str),
    UserHome(&'static str),
    DevRoot(&'static str),
    ToolCache {
        key: &'static str,
        fallback_home_rel: &'static str,
    },
}

/// Unified declarative cleanup/audit rule metadata (`BleachBit CleanerML` + `tw93/Mole` discipline).
#[derive(Debug, Clone, Copy)]
pub struct CleanRuleEntry {
    pub id: &'static str,
    pub zone: ScanZone,
    pub name: &'static str,
    pub path_origin: CatalogPathOrigin,
    pub approval: &'static str,
    pub action_tier: &'static str,
    pub elevate: bool,
    pub cleanable: bool,
    pub use_phys: bool,
    pub note: &'static str,
    pub lock_procs: &'static [&'static str],
}

/// Resolved filesystem target materialized from [`CleanRuleEntry`] for an active host profile.
#[derive(Debug, Clone)]
pub struct CatalogProbeSpec {
    pub zone: ScanZone,
    pub id: &'static str,
    pub name: &'static str,
    pub path: PathBuf,
    pub approval: &'static str,
    pub action_tier: &'static str,
    pub elevate: bool,
    pub cleanable: bool,
    pub locked: bool,
    pub note: &'static str,
    pub use_phys: bool,
}

pub const CLEAN_CATALOG: &[CleanRuleEntry] = &[
    CleanRuleEntry {
        id: "A1",
        zone: ScanZone::OsTemp,
        name: "系统 Windows\\Temp",
        path_origin: CatalogPathOrigin::WindowsDir("Temp"),
        approval: "否",
        action_tier: "T3_ELEVATED",
        elevate: true,
        cleanable: false,
        use_phys: false,
        note: "",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A2",
        zone: ScanZone::CachesBlindspot,
        name: "NVIDIA DXCache",
        path_origin: CatalogPathOrigin::LocalAppData(r"NVIDIA\DXCache"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "<5GB 按需可再生清理",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A2",
        zone: ScanZone::CachesBlindspot,
        name: "NVIDIA ComputeCache",
        path_origin: CatalogPathOrigin::AppData(r"NVIDIA\ComputeCache"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "<5GB 按需可再生清理",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A3",
        zone: ScanZone::CachesBlindspot,
        name: "VS Code workspaceStorage 全量",
        path_origin: CatalogPathOrigin::AppData(r"Code\User\workspaceStorage"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "只报告活跃数据",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A3",
        zone: ScanZone::CachesBlindspot,
        name: "VS Code User\\History (本地编辑历史)",
        path_origin: CatalogPathOrigin::AppData(r"Code\User\History"),
        approval: "按R1",
        action_tier: "T0_REPORT",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "只报不默认删",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A3",
        zone: ScanZone::CachesBlindspot,
        name: "VS Code CachedExtensionVSIXs",
        path_origin: CatalogPathOrigin::AppData(r"Code\CachedExtensionVSIXs"),
        approval: "否",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: true,
        use_phys: false,
        note: "",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::CachesBlindspot,
        name: "cargo registry bin",
        path_origin: CatalogPathOrigin::UserHome(r".cargo\registry\cache"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A8",
        zone: ScanZone::CachesBlindspot,
        name: "WinGet Packages(受控只报)",
        path_origin: CatalogPathOrigin::LocalAppData(r"Microsoft\WinGet\Packages"),
        approval: "只报告",
        action_tier: "T0_REPORT",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "便携软件本体，严禁通配删除",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A8",
        zone: ScanZone::OsTemp,
        name: "Windows Update 缓存",
        path_origin: CatalogPathOrigin::WindowsDir(r"SoftwareDistribution\Download"),
        approval: "按R1",
        action_tier: "T3_ELEVATED",
        elevate: true,
        cleanable: false,
        use_phys: false,
        note: "",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A12",
        zone: ScanZone::CachesBlindspot,
        name: "Explorer 缩略图/图标缓存",
        path_origin: CatalogPathOrigin::LocalAppData(r"Microsoft\Windows\Explorer"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "Explorer 占用，可按需重建",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A13",
        zone: ScanZone::CachesBlindspot,
        name: "浏览器/CEF缓存: Edge",
        path_origin: CatalogPathOrigin::LocalAppData(r"Microsoft\Edge\User Data"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "进程运行中，跳过",
        lock_procs: &["msedge", "msedge.exe"],
    },
    CleanRuleEntry {
        id: "A13",
        zone: ScanZone::CachesBlindspot,
        name: "Electron缓存: Code",
        path_origin: CatalogPathOrigin::AppData("Code"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "应用运行中，跳过",
        lock_procs: &["code", "code.exe"],
    },
    CleanRuleEntry {
        id: "B4",
        zone: ScanZone::AiAgents,
        name: "工具缓存: .codex\\cache",
        path_origin: CatalogPathOrigin::UserHome(r".codex\cache"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::DevDrive,
        name: "npm-cache",
        path_origin: CatalogPathOrigin::DevRoot("npm-cache"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: true,
        note: "[DevDrive]",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::DevDrive,
        name: "uv cache",
        path_origin: CatalogPathOrigin::DevRoot("uv-cache"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: true,
        note: "[DevDrive] <2GB 暂缓，>2GB 可 prune",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::DevDrive,
        name: "DevDrive cargo registry",
        path_origin: CatalogPathOrigin::DevRoot(r"cargo\registry"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: true,
        note: "[DevDrive]",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A13",
        zone: ScanZone::DevDrive,
        name: "pnpm store",
        path_origin: CatalogPathOrigin::DevRoot("pnpm-store"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: true,
        note: "[DevDrive] pnpm store prune 仅删未引用包",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "B2",
        zone: ScanZone::DevDrive,
        name: "sccache 编译缓存",
        path_origin: CatalogPathOrigin::DevRoot("sccache"),
        approval: "只报告",
        action_tier: "T0_REPORT",
        elevate: false,
        cleanable: false,
        use_phys: true,
        note: "[DevDrive] 跨工作区共享缓存",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::CachesBlindspot,
        name: "Python pip 缓存",
        path_origin: CatalogPathOrigin::LocalAppData(r"pip\Cache"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "pip 缓存，可按需安全重建",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A4",
        zone: ScanZone::CachesBlindspot,
        name: "Go build 编译缓存",
        path_origin: CatalogPathOrigin::LocalAppData("go-build"),
        approval: "按R1",
        action_tier: "T1_USER_AUTO_SAFE",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "Go 编译缓存，可安全重建",
        lock_procs: &[],
    },
    CleanRuleEntry {
        id: "A13",
        zone: ScanZone::AiAgents,
        name: "Electron缓存: Cursor",
        path_origin: CatalogPathOrigin::AppData("Cursor"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "应用运行中，跳过",
        lock_procs: &["cursor", "cursor.exe"],
    },
    CleanRuleEntry {
        id: "B1",
        zone: ScanZone::CachesBlindspot,
        name: "NuGet 包缓存",
        path_origin: CatalogPathOrigin::ToolCache {
            key: "nuget_packages",
            fallback_home_rel: r".nuget\packages",
        },
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: ".NET NuGet 离线包缓存",
        lock_procs: &[],
    },
];

/// Materialize all applicable [`CLEAN_CATALOG`] probe specs for the host directories.
#[must_use]
pub fn resolve_catalog_probes(
    home: &Path,
    localapp: &str,
    appdata: &str,
    win_dir: &Path,
    dev_root_opt: Option<&Path>,
    running: &HashSet<&str>,
) -> Vec<CatalogProbeSpec> {
    let mut out = Vec::with_capacity(CLEAN_CATALOG.len());
    for entry in CLEAN_CATALOG {
        let path = match entry.path_origin {
            CatalogPathOrigin::WindowsDir(rel) => win_dir.join(rel),
            CatalogPathOrigin::LocalAppData(rel) => PathBuf::from(localapp).join(rel),
            CatalogPathOrigin::AppData(rel) => PathBuf::from(appdata).join(rel),
            CatalogPathOrigin::UserHome(rel) => home.join(rel),
            CatalogPathOrigin::DevRoot(rel) => {
                let Some(dr) = dev_root_opt else { continue };
                dr.join(rel)
            }
            CatalogPathOrigin::ToolCache {
                key,
                fallback_home_rel,
            } => maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS
                .iter()
                .find(|s| s.cache_key == key)
                .and_then(|s| std::env::var(s.env_var).ok())
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(fallback_home_rel)),
        };
        let locked = entry.lock_procs.iter().any(|n| running.contains(n));
        out.push(CatalogProbeSpec {
            zone: entry.zone,
            id: entry.id,
            name: entry.name,
            path,
            approval: entry.approval,
            action_tier: entry.action_tier,
            elevate: entry.elevate,
            cleanable: entry.cleanable,
            locked,
            note: entry.note,
            use_phys: entry.use_phys,
        });
    }
    out
}

fn origin_to_spec(origin: CatalogPathOrigin) -> PathOriginSpec {
    match origin {
        CatalogPathOrigin::WindowsDir(rel) => PathOriginSpec::WindowsDir {
            rel: rel.to_owned(),
        },
        CatalogPathOrigin::LocalAppData(rel) => PathOriginSpec::LocalAppData {
            rel: rel.to_owned(),
        },
        CatalogPathOrigin::AppData(rel) => PathOriginSpec::AppData {
            rel: rel.to_owned(),
        },
        CatalogPathOrigin::UserHome(rel) => PathOriginSpec::UserHome {
            rel: rel.to_owned(),
        },
        CatalogPathOrigin::DevRoot(rel) => PathOriginSpec::DevRoot {
            rel: rel.to_owned(),
        },
        CatalogPathOrigin::ToolCache {
            key,
            fallback_home_rel,
        } => PathOriginSpec::ToolCache {
            key: (*key).to_owned(),
            fallback: Some(Box::new(PathOriginSpec::UserHome {
                rel: (*fallback_home_rel).to_owned(),
            })),
            sub: String::new(),
        },
    }
}

/// Build [`HostPathEnv`] once per scan/clean pass using live env dirs, `SHGetKnownFolderPath` fallbacks, and SSOT toolchain cache overrides.
#[must_use]
pub fn build_host_path_env(policy: &Policy) -> HostPathEnv {
    let resolve_env_or_known = |env_key: &str, kf: WinKnownFolder| -> PathBuf {
        std::env::var(env_key)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(kf))
            .unwrap_or_default()
    };
    let sys_drv = policy.resolved_system_drive();
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::Windows))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\Windows")));
    let prog_data = std::env::var("ProgramData")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::ProgramData))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\ProgramData")));
    let mut env = HostPathEnv {
        home: resolve_env_or_known("USERPROFILE", WinKnownFolder::Profile),
        local_app: resolve_env_or_known("LOCALAPPDATA", WinKnownFolder::LocalAppData),
        app_data: resolve_env_or_known("APPDATA", WinKnownFolder::RoamingAppData),
        program_data: prog_data,
        sys_root,
        sys_drive: sys_drv,
        dev_root: policy.resolved_dev_drive(),
        env_vars: BTreeMap::new(),
        tool_cache_paths: BTreeMap::new(),
    };
    env.populate_tool_cache_from_env();
    env
}

/// Unified built-in declarative rule specs covering `CLEAN_CATALOG` plus internalized C: manual rules.
#[must_use]
pub fn builtin_registered_rules() -> Vec<RegisteredRuleSpec> {
    let mut rules: Vec<RegisteredRuleSpec> = CLEAN_CATALOG
        .iter()
        .map(|e| {
            // Demote coarse Electron/Chromium UserData/AppData roots to observation-only (T0_REPORT)
            // so BleachBit-style surgical child cache rules handle safe cleanup without touching profiles/tokens.
            let coarse_root = matches!(
                e.name,
                "浏览器/CEF缓存: Edge"
                    | "Electron缓存: Code"
                    | "Electron缓存: Antigravity"
                    | "Electron缓存: Cursor"
            );
            RegisteredRuleSpec {
                id: e.id.to_owned(),
                zone_id: e.zone.as_str().to_owned(),
                name: e.name.to_owned(),
                origin: Some(origin_to_spec(e.path_origin)),
                matcher: RuleMatcherSpec::DirSize,
                approval: if coarse_root {
                    "只报告".to_owned()
                } else {
                    e.approval.to_owned()
                },
                action_tier: if coarse_root {
                    "T0_REPORT".to_owned()
                } else {
                    e.action_tier.to_owned()
                },
                elevate: e.elevate,
                cleanable: if coarse_root { false } else { e.cleanable },
                use_phys: e.use_phys,
                min_report_bytes: if matches!(e.id, "A1" | "A8") {
                    0
                } else {
                    1_048_576
                },
                trigger_gb: None,
                lock_procs: e.lock_procs.iter().map(|s| (*s).to_owned()).collect(),
                requires_capabilities: Vec::new(),
                detect_paths: Vec::new(),
                service_deps: Vec::new(),
                note: if coarse_root {
                    format!("{}（根配置目录仅观察，见精细子缓存规则）", e.note)
                } else {
                    e.note.to_owned()
                },
                enabled: true,
            }
        })
        .collect();

    rules.extend([
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "NVIDIA GLCache".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"NVIDIA\GLCache".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "按R1".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            trigger_gb: Some(5.0),
            requires_capabilities: vec!["nvidia".to_owned()],
            note: ">5GB 可清理，<5GB 按需可再生清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A9".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "NVIDIA app UpdateFramework".to_owned(),
            origin: Some(PathOriginSpec::ProgramData {
                rel: r"NVIDIA Corporation\NVIDIA app\UpdateFramework".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "按R1".to_owned(),
            action_tier: "T3_ELEVATED".to_owned(),
            elevate: true,
            trigger_gb: Some(2.0),
            requires_capabilities: vec!["nvidia".to_owned()],
            note: ">2GB 可通过 uac-batch 提权清理（严禁碰 NGX）".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A3".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "VS Code 旧版/废弃扩展 (.vscode\\extensions)".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".vscode\extensions".to_owned(),
            }),
            matcher: RuleMatcherSpec::VersionedSubdirs {
                regex: r"^(.*)-(\d+(?:\.\d+)+)(?:-(?:win32|linux|darwin|alpine)-[a-z0-9]+)?$"
                    .to_owned(),
                min_count: 2,
                clean_obsolete: true,
                numeric_tail: false,
                readonly_patterns: Vec::new(),
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            lock_procs: vec![
                "code".to_owned(),
                "code.exe".to_owned(),
                "rust-analyzer".to_owned(),
            ],
            note: "仅清 .obsolete 与同扩展旧版本；被 IDE 占用跳过".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A7".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "系统回收站 (C:\\$Recycle.Bin)".to_owned(),
            origin: None,
            matcher: RuleMatcherSpec::RecycleBinQuery,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            trigger_gb: Some(1.0),
            note: "SHQueryRecycleBinW 只读统计，>1GB 列入待批".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A11".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Unity 包与 UPM 缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Unity\cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            trigger_gb: Some(2.0),
            lock_procs: vec!["unity".to_owned(), "unity.exe".to_owned()],
            note: ">2GB 仅清 packages/npm/upm，严禁碰 Editor/licenses".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Playwright 浏览器旧版本内核".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "playwright_browsers".to_owned(),
                fallback: Some(Box::new(PathOriginSpec::LocalAppData {
                    rel: "ms-playwright".to_owned(),
                })),
                sub: String::new(),
            }),
            matcher: RuleMatcherSpec::VersionedSubdirs {
                regex: r"^(.*)-(\d+)$".to_owned(),
                min_count: 2,
                clean_obsolete: false,
                numeric_tail: true,
                readonly_patterns: Vec::new(),
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            lock_procs: vec!["chrome".to_owned(), "chromium".to_owned()],
            note: "按浏览器前缀仅保留最高编号版本".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A10".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "VS Code Remote Server 历史版本 (~\\.vscode-server)".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".vscode-server\bin".to_owned(),
            }),
            matcher: RuleMatcherSpec::KeepNewestSubdirs { keep: 1 },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            note: "仅保留最新 1 个 remote server 版本目录".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Edge 磁盘缓存 (Cache_Data)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Edge\User Data\Default\Cache\Cache_Data".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["msedge".to_owned(), "msedge.exe".to_owned()],
            note: "BleachBit 精细规则: 仅 HTTP 磁盘缓存，保留 Cookie/书签/扩展".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Edge Code Cache 编译缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Edge\User Data\Default\Code Cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["msedge".to_owned(), "msedge.exe".to_owned()],
            note: "BleachBit 精细规则: 仅 JS/WASM 字节码缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Chrome 磁盘缓存 (Cache_Data)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Google\Chrome\User Data\Default\Cache\Cache_Data".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["chrome".to_owned(), "chrome.exe".to_owned()],
            note: "BleachBit 精细规则: 仅 Chrome 磁盘缓存，保留配置文件".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Chrome Code Cache 编译缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Google\Chrome\User Data\Default\Code Cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["chrome".to_owned(), "chrome.exe".to_owned()],
            note: "BleachBit 精细规则: 仅 Chrome JS/WASM 字节码缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "VS Code CachedData 字节码缓存".to_owned(),
            origin: Some(PathOriginSpec::AppData {
                rel: r"Code\CachedData".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 7,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["code".to_owned(), "code.exe".to_owned()],
            note: "仅按年龄清理 >7 天 V8/扩展字节码缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "VS Code Crashpad 崩溃转储".to_owned(),
            origin: Some(PathOriginSpec::AppData {
                rel: r"Code\Crashpad\reports".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 7,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 4 * 1024 * 1024,
            lock_procs: vec!["code".to_owned(), "code.exe".to_owned()],
            note: "仅清理 >7 天历史崩溃 minidump".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Discord 磁盘与媒体缓存".to_owned(),
            origin: Some(PathOriginSpec::AppData {
                rel: r"Discord\Cache\Cache_Data".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["discord".to_owned(), "discord.exe".to_owned()],
            note: "BleachBit 精细规则: 仅 Discord Cache_Data".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "DirectX 着色器缓存 (D3DSCache)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: "D3DSCache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: ">14 天 DirectX 着色器缓存，可自动重编".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "AMD DxCache 着色器缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"AMD\DxCache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: ">14 天 AMD 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Intel ShaderCache 着色器缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Intel\ShaderCache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: ">14 天 Intel 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "应用崩溃转储 (LocalAppData\\CrashDumps)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: "CrashDumps".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 7,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 16 * 1024 * 1024,
            note: ">7 天用户态程序崩溃 dump".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "Windows 错误报告归档 (WER\\ReportArchive)".to_owned(),
            origin: Some(PathOriginSpec::ProgramData {
                rel: r"Microsoft\Windows\WER\ReportArchive".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T3_ELEVATED".to_owned(),
            elevate: true,
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            note: ">14 天 Windows 错误报告历史归档，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "Windows 更新 CBS 日志 (Windows\\Logs\\CBS)".to_owned(),
            origin: Some(PathOriginSpec::WindowsDir {
                rel: r"Logs\CBS".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedLogsAndBackups {
                extensions: vec!["log".to_owned(), "cab".to_owned()],
                min_size_bytes: 1_048_576,
                min_age_days: 7,
                exclude_path_regex: String::new(),
            },
            approval: "是".to_owned(),
            action_tier: "T3_ELEVATED".to_owned(),
            elevate: true,
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: ">7 天 CBS 安装日志/归档，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "Windows 传递优化缓存 (DeliveryOptimization\\Cache)".to_owned(),
            origin: Some(PathOriginSpec::WindowsDir {
                rel: r"SoftwareDistribution\DeliveryOptimization\Cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 7,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T3_ELEVATED".to_owned(),
            elevate: true,
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: ">7 天更新 P2P 缓存，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A10".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "VS Code C++ IntelliSense PCH (vscode-cpptools\\ipch)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\vscode-cpptools\ipch".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 0,
            lock_procs: vec!["cpptools.exe".to_owned(), "cpptools-srv.exe".to_owned()],
            note: "VS Code C/C++ IntelliSense 预编译头缓存目录".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "B4".to_owned(),
            zone_id: ZONE_AI_AGENTS.to_owned(),
            name: "Codex 临时工作区 (~\\.codex\\.tmp)".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".codex\.tmp".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 0,
            note: "Codex CLI 临时暂存目录（保留会话与配置）".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "B4".to_owned(),
            zone_id: ZONE_AI_AGENTS.to_owned(),
            name: "Codex 可清理缓存 (~\\.codex\\cache)".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".codex\cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 0,
            note: "Codex CLI 本地可重建缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "Bun 离线包缓存 (.bun\\install\\cache)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "bun_install_cache".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".bun\install\cache".to_owned(),
                })),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 30,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["bun.exe".to_owned()],
            note: "Winapp2 规则: >30 天 Bun 全局包安装缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "NuGet HTTP/v3 缓存 (NuGet\\v3-cache)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "nuget_http_cache".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::LocalAppData {
                    rel: r"NuGet\v3-cache".to_owned(),
                })),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 30,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            lock_procs: vec!["dotnet.exe".to_owned(), "msbuild.exe".to_owned()],
            note: "Winapp2 规则: >30 天 NuGet v3 HTTP 下载缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "WinGet 安装包临时缓存 (Temp\\WinGet)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Temp\WinGet".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 7,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["winget.exe".to_owned()],
            note: "Winapp2 规则: >7 天 WinGet 遗留安装包暂存目录".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A10".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "JetBrains IDE 缓存与日志 (LocalAppData\\JetBrains)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: "JetBrains".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 30,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 128 * 1024 * 1024,
            lock_procs: vec![
                "idea64.exe".to_owned(),
                "clion64.exe".to_owned(),
                "rustrover64.exe".to_owned(),
                "pycharm64.exe".to_owned(),
                "webstorm64.exe".to_owned(),
            ],
            note: "Winapp2 规则: >30 天 JetBrains 系列 IDE 索引与日志缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A10".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Unreal Engine DerivedDataCache".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"UnrealEngine\Common\DerivedDataCache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 30,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 256 * 1024 * 1024,
            lock_procs: vec![
                "unrealeditor.exe".to_owned(),
                "unrealbuildtool.exe".to_owned(),
            ],
            note: "Winapp2 规则: >30 天 Unreal Engine 着色器/DDC 派生缓存".to_owned(),
            ..Default::default()
        },
    ]);
    rules
}

/// Effective recognition zones merging built-in defaults with `policy.registered_zones`.
#[must_use]
pub fn effective_recognition_zones(policy: &Policy) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs(&policy.scan_zones, &policy.registered_zones)
}

/// Effective rules merging built-in catalog + internalized manual rules with `policy.registered_rules`.
#[must_use]
pub fn effective_registered_rules(policy: &Policy) -> Vec<RegisteredRuleSpec> {
    merge_rule_specs(builtin_registered_rules(), &policy.registered_rules)
}

#[inline]
#[must_use]
pub fn resolve_rule_origin_opt(ori: &PathOriginSpec, env: &HostPathEnv) -> Option<PathBuf> {
    resolve_origin_path(ori, env)
}

/// Build dynamic blindspot directory skip-list from all active zones & resolved rules so custom zones never double-count.
#[must_use]
pub fn collect_blindspot_skip_names(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    env: &HostPathEnv,
) -> HashSet<String> {
    let mut skip = HashSet::new();
    for z in zones {
        for s in &z.blindspot_skip_names {
            let clean = s.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                skip.insert(clean);
            }
        }
    }
    for r in rules {
        if let Some(origin) = &r.origin {
            if let Some(resolved) = resolve_origin_path(origin, env) {
                for base in [&env.home, &env.local_app, &env.app_data] {
                    if !base.as_os_str().is_empty() {
                        if let Ok(rel) = resolved.strip_prefix(base) {
                            if let Some(first) = rel.components().next() {
                                let seg = first.as_os_str().to_string_lossy().to_ascii_lowercase();
                                if !seg.is_empty() && seg != ".local" {
                                    skip.insert(seg);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    skip
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::CLEANUP_RULES;

    #[test]
    fn clean_catalog_entries_are_well_formed_and_consistent() {
        assert_eq!(CLEAN_CATALOG.len(), 22);
        for e in CLEAN_CATALOG {
            assert!(!e.id.is_empty());
            assert!(!e.name.is_empty());
            assert!(matches!(
                e.action_tier,
                "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM" | "T3_ELEVATED"
            ));
        }
        let cat_ids: HashSet<&str> = CLEAN_CATALOG.iter().map(|e| e.id).collect();
        for rule in CLEANUP_RULES {
            assert_eq!(rule.action_tier, "T1_USER_AUTO_SAFE");
            assert!(!rule.id.is_empty());
        }
        assert!(cat_ids.contains("A1"));
        assert!(cat_ids.contains("A3"));
        assert!(cat_ids.contains("B2"));
        assert!(cat_ids.contains("B4"));

        let builtin = builtin_registered_rules();
        let edge_root = builtin.iter().find(|r| r.name == "浏览器/CEF缓存: Edge");
        assert_eq!(edge_root.map(|r| r.action_tier.as_str()), Some("T0_REPORT"));
        let edge_cache = builtin
            .iter()
            .find(|r| r.name == "Edge 磁盘缓存 (Cache_Data)");
        assert_eq!(
            edge_cache.map(|r| r.action_tier.as_str()),
            Some("T2_CONFIRM")
        );
        assert!(builtin.iter().any(|r| r.name.contains("D3DSCache")));
        assert!(builtin.iter().any(|r| r.name.contains("CrashDumps")));
        assert!(builtin.iter().any(|r| r.name.contains("Bun")));
        assert!(builtin.iter().any(|r| r.name.contains("NuGet")));
    }
}
