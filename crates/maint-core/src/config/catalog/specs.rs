/// Declarative environment-variable cache override mapping shared by discovery, catalog, and clean runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolchainEnvVarSpec {
    pub cache_key: &'static str,
    pub env_var: &'static str,
}

/// Canonical SSOT list of toolchain cache directory environment variables.
pub const TOOLCHAIN_CACHE_ENV_KEYS: &[ToolchainEnvVarSpec] = &[
    ToolchainEnvVarSpec {
        cache_key: "npm_cache",
        env_var: "npm_config_cache",
    },
    ToolchainEnvVarSpec {
        cache_key: "uv_cache",
        env_var: "UV_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "go_cache",
        env_var: "GOCACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "go_mod_cache",
        env_var: "GOMODCACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "playwright_browsers",
        env_var: "PLAYWRIGHT_BROWSERS_PATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "cargo_target_dir",
        env_var: "CARGO_TARGET_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "cargo_home",
        env_var: "CARGO_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "rustup_home",
        env_var: "RUSTUP_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "pip_cache_dir",
        env_var: "PIP_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "bun_install_cache",
        env_var: "BUN_INSTALL_CACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "bun_install",
        env_var: "BUN_INSTALL",
    },
    ToolchainEnvVarSpec {
        cache_key: "gopath",
        env_var: "GOPATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "sccache_dir",
        env_var: "SCCACHE_DIR",
    },
    ToolchainEnvVarSpec {
        cache_key: "gradle_user_home",
        env_var: "GRADLE_USER_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "electron_cache",
        env_var: "ELECTRON_CACHE",
    },
    ToolchainEnvVarSpec {
        cache_key: "npm_config_devdir",
        env_var: "npm_config_devdir",
    },
    ToolchainEnvVarSpec {
        cache_key: "nuget_packages",
        env_var: "NUGET_PACKAGES",
    },
    ToolchainEnvVarSpec {
        cache_key: "nuget_http_cache",
        env_var: "NUGET_HTTP_CACHE_PATH",
    },
    ToolchainEnvVarSpec {
        cache_key: "hf_home",
        env_var: "HF_HOME",
    },
    ToolchainEnvVarSpec {
        cache_key: "ollama_models",
        env_var: "OLLAMA_MODELS",
    },
    ToolchainEnvVarSpec {
        cache_key: "yarn_cache_folder",
        env_var: "YARN_CACHE_FOLDER",
    },
    ToolchainEnvVarSpec {
        cache_key: "conda_pkgs_dirs",
        env_var: "CONDA_PKGS_DIRS",
    },
    ToolchainEnvVarSpec {
        cache_key: "vcpkg_default_binary_cache",
        env_var: "VCPKG_DEFAULT_BINARY_CACHE",
    },
];

/// Canonical developer CLI / toolchain executables probed during host discovery (SSOT).
pub const TOOLCHAIN_PROBES: &[&str] = &[
    "cargo", "rustc", "rustup", "sccache", "node", "npm", "pnpm", "bun", "uv", "python", "go",
    "git", "gh", "dotnet", "wsl", "docker", "gradle", "cmake", "ninja", "gcc", "rg", "fd", "jq",
    "rtk",
];

/// Default command stems inspected for `PATH` shadowing collisions across dev/system setups (SSOT).
pub const DEFAULT_PATH_FOCUS_CMDS: &[&str] = &[
    "python", "python3", "py", "pip", "uv", "node", "npm", "pnpm", "npx", "bun", "cargo", "rustc",
    "rustup", "git", "gh", "go", "pwsh", "fd", "rg", "bat", "eza", "rtk", "sccache", "sqlite3",
    "cmake", "ninja", "maint",
];

/// Reserved Windows volume directories excluded from arbitrary project/dormant scans (lowercase).
pub const SYSTEM_VOLUME_RESERVED_DIRS: &[&str] =
    &["$recycle.bin", "system volume information", "$extend"];

/// Known surgical Electron/Chromium sub-cache directories safe to probe independently of auth/state profiles.
pub const CHROMIUM_SURGICAL_CACHE_SUBDIRS: &[&str] = &[
    r"Cache\Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    r"Crashpad\reports",
];

/// Collect home-relative dot-directories (e.g. `\.gemini\`, `\.codex\`) from an [`crate::config::AgentAdapterSpec`] slice.
#[must_use]
pub fn collect_agent_dot_dirs_from_adapters(
    adapters: &[crate::config::policy::AgentAdapterSpec],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for spec in adapters {
        if !spec.enabled {
            continue;
        }
        for raw in &spec.store_paths {
            let trimmed = raw.trim().replace('/', "\\");
            if let Some(rest) = trimmed.strip_prefix("~\\") {
                if let Some(seg) = rest.split('\\').next() {
                    if seg.starts_with('.') {
                        let needle = format!("\\{}\\", seg.to_ascii_lowercase());
                        if !out.contains(&needle) {
                            out.push(needle);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Collect home-relative dot-directories (e.g. `\.gemini\`, `\.codex\`) from an [`crate::config::AgentCatalogDoc`].
#[must_use]
pub fn collect_agent_dot_dirs(doc: &crate::config::session_cfg::AgentCatalogDoc) -> Vec<String> {
    collect_agent_dot_dirs_from_adapters(&doc.adapters)
}

/// Declarative desktop proxy client / relay metadata shared across discovery and normalization.
#[derive(Debug, Clone, Copy)]
pub struct KnownProxyStackSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub process_names: &'static [&'static str],
    pub default_ports: &'static [u16],
    pub default_protocol: &'static str,
    pub is_bridge: bool,
}

/// Canonical supported desktop proxy & relay descriptors (Clash-agnostic).
pub const KNOWN_PROXY_STACK_SPECS: &[KnownProxyStackSpec] = &[
    KnownProxyStackSpec {
        id: "clash-verge",
        label: "Clash Verge / Mihomo",
        process_names: &["verge-mihomo", "clash-verge", "mihomo", "clash"],
        default_ports: &[7890, 7897, 9090, 9097],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "v2rayn",
        label: "v2rayN / Xray",
        process_names: &["v2rayn", "xray", "v2ray"],
        default_ports: &[10808, 10809, 10810],
        default_protocol: "socks5+http",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "sing-box",
        label: "sing-box",
        process_names: &["sing-box"],
        default_ports: &[2080, 10808, 17890],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "nekoray",
        label: "Nekoray / NekoBox",
        process_names: &["nekobox", "nekobox_core", "nekoray"],
        default_ports: &[2080, 2081],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "flclash",
        label: "FlClash",
        process_names: &["flclash", "flclashcore"],
        default_ports: &[7890, 9090],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "shadowsocks",
        label: "Shadowsocks",
        process_names: &["ss-local", "sslocal", "shadowsocks"],
        default_ports: &[1080],
        default_protocol: "socks5",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "hysteria",
        label: "Hysteria / Naive / Surge",
        process_names: &["hysteria", "naive", "surge-cli"],
        default_ports: &[1080, 6152, 6153],
        default_protocol: "mixed",
        is_bridge: false,
    },
    KnownProxyStackSpec {
        id: "proxybridge",
        label: "ProxyBridge Relay",
        process_names: &["proxybridge_cli", "proxybridge"],
        default_ports: &[8329],
        default_protocol: "tcp-relay",
        is_bridge: true,
    },
];

/// Return bridge relay process names derived from [`KNOWN_PROXY_STACK_SPECS`].
#[must_use]
pub fn default_bridge_process_names() -> Vec<&'static str> {
    KNOWN_PROXY_STACK_SPECS
        .iter()
        .filter(|s| s.is_bridge)
        .flat_map(|s| s.process_names.iter().copied())
        .collect()
}

/// Declarative process-to-domain classification rule for scattered listening ports.
#[derive(Debug, Clone, Copy)]
pub struct KnownPortAppRule {
    pub process_substr: &'static str,
    pub category_id: &'static str,
    pub band_id: &'static str,
    pub protocol: &'static str,
}

/// Canonical process/category classification rules (covers AI, Dev, DB, IDE/RPC, System).
pub const KNOWN_PORT_APP_RULES: &[KnownPortAppRule] = &[
    KnownPortAppRule {
        process_substr: "ollama",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "llama",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "vllm",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "lm studio",
        category_id: "AiInference",
        band_id: "aiInference",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "postgres",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "postgres",
    },
    KnownPortAppRule {
        process_substr: "redis",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "redis",
    },
    KnownPortAppRule {
        process_substr: "mysqld",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "mysql",
    },
    KnownPortAppRule {
        process_substr: "mongod",
        category_id: "Database",
        band_id: "databaseCache",
        protocol: "mongodb",
    },
    KnownPortAppRule {
        process_substr: "antigravity",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "grpc+http",
    },
    KnownPortAppRule {
        process_substr: "rust-analyzer",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "lsp-tcp",
    },
    KnownPortAppRule {
        process_substr: "code",
        category_id: "IdeRpc",
        band_id: "ideRpc",
        protocol: "ipc-tcp",
    },
    KnownPortAppRule {
        process_substr: "node",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "bun",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "deno",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "python",
        category_id: "DevServer",
        band_id: "devTooling",
        protocol: "http",
    },
    KnownPortAppRule {
        process_substr: "svchost",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "rpc",
    },
    KnownPortAppRule {
        process_substr: "lsass",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "rpc",
    },
    KnownPortAppRule {
        process_substr: "system",
        category_id: "SystemRuntime",
        band_id: "systemRuntime",
        protocol: "smb-tcp",
    },
];
