use maint_core::rules::{
    PathOriginSpec, RegisteredRuleSpec, RuleMatcherSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT,
    ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};

struct CoreRuleAccess<'a> {
    approval: &'a str,
    tier: &'a str,
    elevate: bool,
    cleanable: bool,
    use_phys: bool,
}

const ACCESS_ELEVATED_REPORT: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "否",
    tier: "T3_ELEVATED",
    elevate: true,
    cleanable: false,
    use_phys: false,
};
const ACCESS_R1_CONFIRM: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T2_CONFIRM",
    elevate: false,
    cleanable: false,
    use_phys: false,
};
const ACCESS_R1_AUTO: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T1_USER_AUTO_SAFE",
    elevate: false,
    cleanable: false,
    use_phys: false,
};
const ACCESS_R1_DEV_AUTO: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T1_USER_AUTO_SAFE",
    elevate: false,
    cleanable: false,
    use_phys: true,
};
const ACCESS_R1_DEV_CONFIRM: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T2_CONFIRM",
    elevate: false,
    cleanable: false,
    use_phys: true,
};
const ACCESS_R1_REPORT: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T0_REPORT",
    elevate: false,
    cleanable: false,
    use_phys: false,
};
const ACCESS_REPORT_ONLY: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "只报告",
    tier: "T0_REPORT",
    elevate: false,
    cleanable: false,
    use_phys: false,
};
const ACCESS_DEV_REPORT_ONLY: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "只报告",
    tier: "T0_REPORT",
    elevate: false,
    cleanable: false,
    use_phys: true,
};
const ACCESS_SAFE_CLEAN: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "否",
    tier: "T1_USER_AUTO_SAFE",
    elevate: false,
    cleanable: true,
    use_phys: false,
};
const ACCESS_R1_ELEVATED: CoreRuleAccess<'_> = CoreRuleAccess {
    approval: "按R1",
    tier: "T3_ELEVATED",
    elevate: true,
    cleanable: false,
    use_phys: false,
};

fn base_dir_rule(
    id: &str,
    zone_id: &str,
    name: &str,
    origin: PathOriginSpec,
    access: &CoreRuleAccess<'_>,
    note: &str,
    lock_procs: &[&str],
) -> RegisteredRuleSpec {
    RegisteredRuleSpec {
        id: id.to_owned(),
        zone_id: zone_id.to_owned(),
        name: name.to_owned(),
        origin: Some(origin),
        matcher: RuleMatcherSpec::DirSize,
        approval: access.approval.to_owned(),
        action_tier: access.tier.to_owned(),
        elevate: access.elevate,
        cleanable: access.cleanable,
        use_phys: access.use_phys,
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

pub(super) fn core_registered_rules() -> Vec<RegisteredRuleSpec> {
    vec![
        base_dir_rule(
            "A1",
            ZONE_OS_TEMP,
            r"系统 Windows\Temp",
            PathOriginSpec::WindowsDir {
                rel: "Temp".to_owned(),
            },
            &ACCESS_ELEVATED_REPORT,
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
            &ACCESS_R1_CONFIRM,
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
            &ACCESS_R1_CONFIRM,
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
            &ACCESS_R1_AUTO,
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
            &ACCESS_R1_REPORT,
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
            &ACCESS_SAFE_CLEAN,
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
            &ACCESS_R1_CONFIRM,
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
            &ACCESS_REPORT_ONLY,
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
            &ACCESS_R1_ELEVATED,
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
            &ACCESS_R1_CONFIRM,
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
            &ACCESS_REPORT_ONLY,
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
            &ACCESS_REPORT_ONLY,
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
            &ACCESS_R1_DEV_AUTO,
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
            &ACCESS_R1_DEV_AUTO,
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
            &ACCESS_R1_DEV_CONFIRM,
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
            &ACCESS_R1_DEV_AUTO,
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
            &ACCESS_DEV_REPORT_ONLY,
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
            &ACCESS_R1_AUTO,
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
            &ACCESS_R1_AUTO,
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
            &ACCESS_REPORT_ONLY,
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
            &ACCESS_R1_CONFIRM,
            ".NET NuGet 离线包缓存",
            &[],
        ),
    ]
}
