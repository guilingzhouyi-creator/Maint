use crate::scan_zones::ScanZone;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Declarative path resolution origin for cleanup & audit probes (`CleanerML`-inspired SSOT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogPathOrigin {
    WindowsDir(&'static str),
    LocalAppData(&'static str),
    AppData(&'static str),
    UserHome(&'static str),
    DevRoot(&'static str),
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
        zone: ScanZone::AiAgents,
        name: "~/.cache/magpie",
        path_origin: CatalogPathOrigin::UserHome(r".cache\magpie"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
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
        id: "A13",
        zone: ScanZone::AiAgents,
        name: "Electron缓存: Antigravity",
        path_origin: CatalogPathOrigin::AppData("Antigravity"),
        approval: "按R1",
        action_tier: "T2_CONFIRM",
        elevate: false,
        cleanable: false,
        use_phys: false,
        note: "应用运行中，跳过",
        lock_procs: &["antigravity", "antigravity.exe"],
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
        path_origin: CatalogPathOrigin::UserHome(r".nuget\packages"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::CLEANUP_RULES;

    #[test]
    fn clean_catalog_entries_are_well_formed_and_consistent() {
        assert_eq!(CLEAN_CATALOG.len(), 24);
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
    }
}
