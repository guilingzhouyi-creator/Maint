use maint_core::config::Policy;
use maint_core::rules::{
    merge_rule_specs, merge_zone_specs, resolve_origin_path, HostPathEnv, PathOriginSpec,
    RecognitionZoneSpec, RegisteredRuleSpec, RuleMatcherSpec, ZONE_AI_AGENTS,
    ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};
use maint_win32::{resolve_known_folder_path, WinKnownFolder};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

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
    let home = resolve_env_or_known("USERPROFILE", WinKnownFolder::Profile);
    let local_app_low = {
        let env_or_kf = resolve_env_or_known("LOCALAPPDATALOW", WinKnownFolder::LocalAppDataLow);
        if !env_or_kf.as_os_str().is_empty() {
            env_or_kf
        } else if !home.as_os_str().is_empty() {
            home.join(r"AppData\LocalLow")
        } else {
            PathBuf::new()
        }
    };
    let mut env = HostPathEnv {
        home,
        local_app: resolve_env_or_known("LOCALAPPDATA", WinKnownFolder::LocalAppData),
        local_app_low,
        app_data: resolve_env_or_known("APPDATA", WinKnownFolder::RoamingAppData),
        program_data: prog_data,
        sys_root,
        sys_drive: sys_drv,
        dev_root: policy.resolved_dev_drive(),
        env_vars: BTreeMap::new(),
        tool_cache_paths: crate::discovery::probe_tool_cache_paths(),
    };
    env.populate_tool_cache_from_env();
    env
}

#[allow(clippy::too_many_arguments)]
fn base_dir_rule(
    id: &str,
    zone_id: &str,
    name: &str,
    origin: PathOriginSpec,
    approval: &str,
    action_tier: &str,
    elevate: bool,
    cleanable: bool,
    use_phys: bool,
    note: &str,
    lock_procs: &[&str],
) -> RegisteredRuleSpec {
    RegisteredRuleSpec {
        id: id.to_owned(),
        zone_id: zone_id.to_owned(),
        name: name.to_owned(),
        origin: Some(origin),
        matcher: RuleMatcherSpec::DirSize,
        approval: approval.to_owned(),
        action_tier: action_tier.to_owned(),
        elevate,
        cleanable,
        use_phys,
        min_report_bytes: if matches!(id, "A1" | "A8") {
            0
        } else {
            1_048_576
        },
        trigger_gb: None,
        lock_procs: lock_procs.iter().map(|s| (*s).to_owned()).collect(),
        requires_capabilities: Vec::new(),
        detect_paths: Vec::new(),
        service_deps: Vec::new(),
        note: note.to_owned(),
        enabled: true,
    }
}

/// Unified built-in declarative rule specs (`CleanerML`-inspired SSOT covering OS temp, Dev Drive, and blindspots).
#[must_use]
pub fn builtin_registered_rules() -> Vec<RegisteredRuleSpec> {
    let mut rules = vec![
        base_dir_rule(
            "A1",
            ZONE_OS_TEMP,
            r"系统 Windows\Temp",
            PathOriginSpec::WindowsDir {
                rel: "Temp".to_owned(),
            },
            "否",
            "T3_ELEVATED",
            true,
            false,
            false,
            "",
            &[],
        ),
        base_dir_rule(
            "A2",
            ZONE_CACHES_BLINDSPOT,
            "NVIDIA DXCache",
            PathOriginSpec::LocalAppData {
                rel: r"NVIDIA\DXCache".to_owned(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            false,
            "<5GB 按需可再生清理",
            &[],
        ),
        base_dir_rule(
            "A2",
            ZONE_CACHES_BLINDSPOT,
            "NVIDIA ComputeCache",
            PathOriginSpec::AppData {
                rel: r"NVIDIA\ComputeCache".to_owned(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            false,
            "<5GB 按需可再生清理",
            &[],
        ),
        base_dir_rule(
            "A3",
            ZONE_CACHES_BLINDSPOT,
            "VS Code workspaceStorage 全量",
            PathOriginSpec::AppData {
                rel: r"Code\User\workspaceStorage".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            false,
            "只报告活跃数据",
            &[],
        ),
        base_dir_rule(
            "A3",
            ZONE_CACHES_BLINDSPOT,
            r"VS Code User\History (本地编辑历史)",
            PathOriginSpec::AppData {
                rel: r"Code\User\History".to_owned(),
            },
            "按R1",
            "T0_REPORT",
            false,
            false,
            false,
            "只报不默认删",
            &[],
        ),
        base_dir_rule(
            "A3",
            ZONE_CACHES_BLINDSPOT,
            "VS Code CachedExtensionVSIXs",
            PathOriginSpec::AppData {
                rel: r"Code\CachedExtensionVSIXs".to_owned(),
            },
            "否",
            "T1_USER_AUTO_SAFE",
            false,
            true,
            false,
            "",
            &[],
        ),
        base_dir_rule(
            "A4",
            ZONE_CACHES_BLINDSPOT,
            "cargo registry bin",
            PathOriginSpec::UserHome {
                rel: r".cargo\registry\cache".to_owned(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            false,
            "",
            &[],
        ),
        base_dir_rule(
            "A8",
            ZONE_CACHES_BLINDSPOT,
            "WinGet Packages(受控只报)",
            PathOriginSpec::LocalAppData {
                rel: r"Microsoft\WinGet\Packages".to_owned(),
            },
            "只报告",
            "T0_REPORT",
            false,
            false,
            false,
            "便携软件本体，严禁通配删除",
            &[],
        ),
        base_dir_rule(
            "A8",
            ZONE_OS_TEMP,
            "Windows Update 缓存",
            PathOriginSpec::WindowsDir {
                rel: r"SoftwareDistribution\Download".to_owned(),
            },
            "按R1",
            "T3_ELEVATED",
            true,
            false,
            false,
            "",
            &[],
        ),
        base_dir_rule(
            "A12",
            ZONE_CACHES_BLINDSPOT,
            "Explorer 缩略图/图标缓存",
            PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Windows\Explorer".to_owned(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            false,
            "Explorer 占用，可按需重建",
            &[],
        ),
        // Coarse Electron/Chromium UserData/AppData roots stay observation-only (`T0_REPORT`);
        // surgical child caches below handle safe cleanup without touching auth profiles/tokens.
        base_dir_rule(
            "A13",
            ZONE_CACHES_BLINDSPOT,
            "浏览器/CEF缓存: Edge",
            PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Edge\User Data".to_owned(),
            },
            "只报告",
            "T0_REPORT",
            false,
            false,
            false,
            "进程运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
            &["msedge", "msedge.exe"],
        ),
        base_dir_rule(
            "A13",
            ZONE_CACHES_BLINDSPOT,
            "Electron缓存: Code",
            PathOriginSpec::AppData {
                rel: "Code".to_owned(),
            },
            "只报告",
            "T0_REPORT",
            false,
            false,
            false,
            "应用运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
            &["code", "code.exe"],
        ),
        base_dir_rule(
            "A4",
            ZONE_DEV_DRIVE,
            "npm-cache",
            PathOriginSpec::DevRoot {
                rel: "npm-cache".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            true,
            "[DevDrive]",
            &[],
        ),
        base_dir_rule(
            "A4",
            ZONE_DEV_DRIVE,
            "uv cache",
            PathOriginSpec::DevRoot {
                rel: "uv-cache".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            true,
            "[DevDrive] <2GB 暂缓，>2GB 可 prune",
            &[],
        ),
        base_dir_rule(
            "A4",
            ZONE_DEV_DRIVE,
            "DevDrive cargo registry",
            PathOriginSpec::DevRoot {
                rel: r"cargo\registry".to_owned(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            true,
            "[DevDrive]",
            &[],
        ),
        base_dir_rule(
            "A13",
            ZONE_DEV_DRIVE,
            "pnpm store",
            PathOriginSpec::DevRoot {
                rel: "pnpm-store".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            true,
            "[DevDrive] pnpm store prune 仅删未引用包",
            &[],
        ),
        base_dir_rule(
            "B2",
            ZONE_DEV_DRIVE,
            "sccache 编译缓存",
            PathOriginSpec::DevRoot {
                rel: "sccache".to_owned(),
            },
            "只报告",
            "T0_REPORT",
            false,
            false,
            true,
            "[DevDrive] 跨工作区共享缓存",
            &[],
        ),
        base_dir_rule(
            "A4",
            ZONE_CACHES_BLINDSPOT,
            "Python pip 缓存",
            PathOriginSpec::LocalAppData {
                rel: r"pip\Cache".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            false,
            "pip 缓存，可按需安全重建",
            &[],
        ),
        base_dir_rule(
            "A4",
            ZONE_CACHES_BLINDSPOT,
            "Go build 编译缓存",
            PathOriginSpec::LocalAppData {
                rel: "go-build".to_owned(),
            },
            "按R1",
            "T1_USER_AUTO_SAFE",
            false,
            false,
            false,
            "Go 编译缓存，可安全重建",
            &[],
        ),
        base_dir_rule(
            "A13",
            ZONE_AI_AGENTS,
            "Electron缓存: Cursor",
            PathOriginSpec::AppData {
                rel: "Cursor".to_owned(),
            },
            "只报告",
            "T0_REPORT",
            false,
            false,
            false,
            "应用运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
            &["cursor", "cursor.exe"],
        ),
        base_dir_rule(
            "B1",
            ZONE_CACHES_BLINDSPOT,
            "NuGet 包缓存",
            PathOriginSpec::ToolCache {
                key: "nuget_packages".to_owned(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".nuget\packages".to_owned(),
                })),
                sub: String::new(),
            },
            "按R1",
            "T2_CONFIRM",
            false,
            false,
            false,
            ".NET NuGet 离线包缓存",
            &[],
        ),
    ];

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
            name: "Unity 包与 UPM 缓存 (npm)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Unity\cache\npm".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            trigger_gb: Some(2.0),
            lock_procs: vec!["unity".to_owned(), "unity.exe".to_owned()],
            note: ">2GB 仅清 Unity\\cache\\npm，严禁碰 Editor/licenses".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A11".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Unity 包与 UPM 缓存 (packages)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Unity\cache\packages".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            trigger_gb: Some(2.0),
            lock_procs: vec!["unity".to_owned(), "unity.exe".to_owned()],
            note: ">2GB 仅清 Unity\\cache\\packages，严禁碰 Editor/licenses".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A11".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Unity 包与 UPM 缓存 (upm)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Unity\cache\upm".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            trigger_gb: Some(2.0),
            lock_procs: vec!["unity".to_owned(), "unity.exe".to_owned()],
            note: ">2GB 仅清 Unity\\cache\\upm，严禁碰 Editor/licenses".to_owned(),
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
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "NVIDIA LocalLow DXCache 着色器缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppDataLow {
                rel: r"NVIDIA\PerDriverVersion\DXCache".to_owned(),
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
            note: "现代驱动位于 AppData\\LocalLow 的 NVIDIA DXCache 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "NVIDIA LocalLow GLCache 着色器缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppDataLow {
                rel: r"NVIDIA\PerDriverVersion\GLCache".to_owned(),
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
            note: "现代驱动位于 AppData\\LocalLow 的 NVIDIA OpenGL/Vulkan 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "NVIDIA Corporation NV_Cache 着色器缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"NVIDIA Corporation\NV_Cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            note: ">14 天 NVIDIA NV_Cache 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Intel LocalLow ShaderCache / DXCache".to_owned(),
            origin: Some(PathOriginSpec::LocalAppDataLow {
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
            min_report_bytes: 32 * 1024 * 1024,
            note: ">14 天 Intel 核显/锐炫 LocalLow 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A2".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "AMD LocalLow DxCache / GLCache".to_owned(),
            origin: Some(PathOriginSpec::LocalAppDataLow {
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
            min_report_bytes: 32 * 1024 * 1024,
            note: ">14 天 AMD 显卡 LocalLow DxCache 着色器缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "B4".to_owned(),
            zone_id: ZONE_AI_AGENTS.to_owned(),
            name: "HuggingFace 模型缓存 (HF_HOME)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "hf_home".to_owned(),
                sub: "hub".to_owned(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".cache\huggingface\hub".to_owned(),
                })),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 128 * 1024 * 1024,
            note: "本地大模型权重缓存观测，不自动删除".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "B4".to_owned(),
            zone_id: ZONE_AI_AGENTS.to_owned(),
            name: "Ollama 模型 blobs (OLLAMA_MODELS)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "ollama_models".to_owned(),
                sub: "blobs".to_owned(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".ollama\models\blobs".to_owned(),
                })),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 128 * 1024 * 1024,
            note: "Ollama 本地模型层权重体积观测，不自动删除".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "Yarn 包缓存 (YARN_CACHE_FOLDER)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "yarn_cache_folder".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::LocalAppData {
                    rel: r"Yarn\Cache".to_owned(),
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
            lock_procs: vec!["node.exe".to_owned(), "yarn.exe".to_owned()],
            note: ">30 天 Yarn 离线缓存，可重新下载".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "Conda pkgs 缓存 (CONDA_PKGS_DIRS)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "conda_pkgs_dirs".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".conda\pkgs".to_owned(),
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
            lock_procs: vec!["conda.exe".to_owned(), "python.exe".to_owned()],
            note: ">30 天 Conda/Mamba 归档缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "vcpkg 二进制缓存 (VCPKG_DEFAULT_BINARY_CACHE)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "vcpkg_default_binary_cache".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::LocalAppData {
                    rel: r"vcpkg\archives".to_owned(),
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
            lock_procs: vec!["vcpkg.exe".to_owned()],
            note: ">30 天 vcpkg C/C++ 二进制构建缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Gradle 构建缓存 (GRADLE_USER_HOME\\caches)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "gradle_user_home".to_owned(),
                sub: "caches".to_owned(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r".gradle\caches".to_owned(),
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
            lock_procs: vec!["java.exe".to_owned(), "gradle.exe".to_owned()],
            note: ">30 天 Gradle 依赖与编译缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Maven 本地仓库 (~\\.m2\\repository)".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".m2\repository".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 64 * 1024 * 1024,
            note: "Maven 本地构件仓库只读体积观测".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "Go 模块缓存 (GOMODCACHE)".to_owned(),
            origin: Some(PathOriginSpec::ToolCache {
                key: "go_mod_cache".to_owned(),
                sub: String::new(),
                fallback: Some(Box::new(PathOriginSpec::UserHome {
                    rel: r"go\pkg\mod".to_owned(),
                })),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 64 * 1024 * 1024,
            note: "Go 模块下载缓存只读体积观测".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A13".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "WebView2 全局缓存 (Microsoft\\EdgeWebView)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\EdgeWebView".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 64 * 1024 * 1024,
            note: "桌面应用共享 WebView2 EBWebView 缓存体积观测".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "内核小转储 (Windows\\Minidump)".to_owned(),
            origin: Some(PathOriginSpec::WindowsDir {
                rel: "Minidump".to_owned(),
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
            min_report_bytes: 16 * 1024 * 1024,
            note: ">14 天蓝屏内核 Minidump，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "实时内核转储 (Windows\\LiveKernelReports)".to_owned(),
            origin: Some(PathOriginSpec::WindowsDir {
                rel: "LiveKernelReports".to_owned(),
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
            note: ">14 天 LiveKernelReports 内核转储，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "Win11 传递优化缓存 (NetworkService\\DeliveryOptimization\\Cache)".to_owned(),
            origin: Some(PathOriginSpec::WindowsDir {
                rel: r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache".to_owned(),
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
            note: ">7 天 Win11 实际传递优化 P2P 缓存，需提权清理".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "用户错误报告归档 (LocalAppData\\WER\\ReportArchive)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Windows\WER\ReportArchive".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 16 * 1024 * 1024,
            note: ">14 天用户态 WER 报告归档".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "用户错误报告队列 (LocalAppData\\WER\\ReportQueue)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\Windows\WER\ReportQueue".to_owned(),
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
            note: ">7 天用户态 WER 待传队列".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Visual Studio ComponentModelCache".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Microsoft\VisualStudio".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: r"(?i)^(packages|backup|settings)$".to_owned(),
                stale_swap_vhdx_hours: None,
            },
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 64 * 1024 * 1024,
            note: "Visual Studio 本地 MEF/组件缓存观测".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "clangd / LLVM 索引缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"clangd\index".to_owned(),
            }),
            matcher: RuleMatcherSpec::AgedEntries {
                min_age_days: 14,
                exclude_regex: String::new(),
                stale_swap_vhdx_hours: None,
            },
            approval: "否".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            min_report_bytes: 32 * 1024 * 1024,
            lock_procs: vec!["clangd.exe".to_owned()],
            note: ">14 天 clangd 编译索引碎片，可在下次打开自动重建".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_DEV_DRIVE.to_owned(),
            name: "Zig 全局编译缓存 (LocalAppData\\zig)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: "zig".to_owned(),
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
            lock_procs: vec!["zig.exe".to_owned()],
            note: ">30 天 Zig 全局编译缓存".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Cypress 二进制缓存".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Cypress\Cache".to_owned(),
            }),
            matcher: RuleMatcherSpec::KeepNewestSubdirs { keep: 1 },
            approval: "是".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            cleanable: true,
            min_report_bytes: 64 * 1024 * 1024,
            note: "保留最新 1 版 Cypress 运行时，清理历史旧版".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A4".to_owned(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: "Docker Desktop WSL 磁盘镜像 (docker_data.vhdx)".to_owned(),
            origin: Some(PathOriginSpec::LocalAppData {
                rel: r"Docker\wsl\disk".to_owned(),
            }),
            matcher: RuleMatcherSpec::DirSize,
            approval: "只报告".to_owned(),
            action_tier: "T0_REPORT".to_owned(),
            cleanable: false,
            min_report_bytes: 256 * 1024 * 1024,
            note: "Docker Desktop WSL 虚拟磁盘体积观测（支持关闭 Docker 后提权压缩）".to_owned(),
            ..Default::default()
        },
        RegisteredRuleSpec {
            id: "A1".to_owned(),
            zone_id: ZONE_OS_TEMP.to_owned(),
            name: "系统错误报告队列 (ProgramData\\WER\\ReportQueue)".to_owned(),
            origin: Some(PathOriginSpec::ProgramData {
                rel: r"Microsoft\Windows\WER\ReportQueue".to_owned(),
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
            note: ">14 天系统级 WER 待传队列，需提权清理".to_owned(),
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
        for rule in CLEANUP_RULES {
            assert_eq!(rule.action_tier, "T1_USER_AUTO_SAFE");
            assert!(!rule.id.is_empty());
        }
        let builtin = builtin_registered_rules();
        assert!(builtin.len() >= 22);
        for r in &builtin {
            assert!(!r.id.is_empty());
            assert!(!r.name.is_empty());
            assert!(matches!(
                r.action_tier.as_str(),
                "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM" | "T3_ELEVATED"
            ));
        }
        let cat_ids: HashSet<&str> = builtin.iter().map(|r| r.id.as_str()).collect();
        assert!(cat_ids.contains("A1"));
        assert!(cat_ids.contains("A3"));
        assert!(cat_ids.contains("B2"));
        assert!(cat_ids.contains("B4"));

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

/// Canonical resolved toolchain store roots across `CARGO_HOME`/`RUSTUP_HOME`/`NUGET_PACKAGES`,
/// `<dev_root>`, and `%USERPROFILE%`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ToolchainStoreDirs {
    pub cargo: Vec<PathBuf>,
    pub rustup: Vec<PathBuf>,
    pub nuget: Vec<PathBuf>,
}

#[must_use]
pub(crate) fn resolve_toolchain_store_dirs_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> ToolchainStoreDirs {
    let mut dirs = ToolchainStoreDirs::default();
    if let Some(ch) = cargo_home.filter(|p| !p.as_os_str().is_empty()) {
        dirs.cargo.push(ch.to_path_buf());
    }
    if let Some(rh) = rustup_home.filter(|p| !p.as_os_str().is_empty()) {
        dirs.rustup.push(rh.to_path_buf());
    }
    if let Some(np) = nuget_packages.filter(|p| !p.as_os_str().is_empty()) {
        dirs.nuget.push(np.to_path_buf());
    }
    if let Some(dr) = dev_root.filter(|p| !p.as_os_str().is_empty()) {
        dirs.cargo.push(dr.join("cargo"));
        dirs.rustup.push(dr.join("rustup"));
        dirs.nuget.push(dr.join("nuget"));
    }
    if !home.as_os_str().is_empty() {
        dirs.cargo.push(home.join(".cargo"));
        dirs.rustup.push(home.join(".rustup"));
        dirs.nuget.push(home.join(".nuget"));
    }
    dirs
}

fn insert_root_and_canon(roots: &mut maint_core::FastHashSet<String>, p: &Path) {
    let norm = maint_core::config::normalize_win_path(p).to_ascii_lowercase();
    if !norm.is_empty() {
        roots.insert(norm);
    }
    if let Ok(canon) = std::fs::canonicalize(p) {
        let cn = maint_core::config::normalize_win_path(&canon).to_ascii_lowercase();
        if !cn.is_empty() {
            roots.insert(cn);
        }
    }
}

#[must_use]
pub(crate) fn resolve_toolchain_store_roots_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> maint_core::FastHashSet<String> {
    let dirs = resolve_toolchain_store_dirs_with_env(
        home,
        dev_root,
        cargo_home,
        rustup_home,
        nuget_packages,
    );
    let mut roots = maint_core::FastHashSet::default();
    for p in dirs
        .cargo
        .iter()
        .chain(dirs.rustup.iter())
        .chain(dirs.nuget.iter())
    {
        insert_root_and_canon(&mut roots, p);
    }
    roots
}

#[must_use]
pub(crate) fn discover_rustup_tmp_roots_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    rustup_home_env: Option<&Path>,
) -> Vec<PathBuf> {
    let dirs = resolve_toolchain_store_dirs_with_env(home, dev_root, None, rustup_home_env, None);
    let mut seen: maint_core::FastHashSet<String> = maint_core::FastHashSet::default();
    let mut out = Vec::new();
    for base in dirs.rustup {
        let p = base.join("tmp");
        if !p.is_dir() {
            continue;
        }
        let key = std::fs::canonicalize(&p)
            .map(|c| maint_core::config::normalize_win_path(&c).to_ascii_lowercase())
            .unwrap_or_else(|_| maint_core::config::normalize_win_path(&p).to_ascii_lowercase());
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}
