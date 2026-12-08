use maint_core::rules::{
    PathOriginSpec, RegisteredRuleSpec, RuleMatcherSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT,
    ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};

pub(super) fn append_app_rules(rules: &mut Vec<RegisteredRuleSpec>) {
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
    ]);
}
