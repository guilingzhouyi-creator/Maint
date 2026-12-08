use maint_core::rules::{
    PathOriginSpec, RegisteredRuleSpec, RuleMatcherSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT,
    ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};

pub(super) fn append_extended_rules(rules: &mut Vec<RegisteredRuleSpec>) {
    rules.extend([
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
}
