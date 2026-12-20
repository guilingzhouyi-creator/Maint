use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const NETWORK_STACKS_SCHEMA: u32 = 1;

pub(super) const STANDARD_PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRouteMode {
    #[default]
    DirectFirst,
    ProxyFirst,
    DirectOnly,
    Custom,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkNoProxyMode {
    #[default]
    Auto,
    Preserve,
    Wildcard,
    List,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct NetworkProcessAliasSpec {
    /// Existing source executable path (supports `%ENV%` expansion at Win32 execution time).
    pub source_exe: String,
    /// Dedicated alias executable path used to isolate process-name rule matching.
    pub alias_exe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct NetworkRuleSpec {
    pub id: String,
    pub process_names: Vec<String>,
    pub target_hosts: Vec<String>,
    pub target_domains: Vec<String>,
    pub target_ports: Vec<String>,
    /// `"TCP"`, `"UDP"`, or `"BOTH"`.
    pub protocol: String,
    /// `"DIRECT"`, `"PROXY"`, or `"BLOCK"`.
    pub action: String,
    pub is_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_config_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEnvCaseMode {
    #[default]
    DualCase,
    UppercaseOnly,
    Preserve,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct NetworkEnvPolicySpec {
    pub clear_system_proxy: bool,
    /// Optional explicit HTTP proxy URL, or `"auto_upstream"` to resolve `http://127.0.0.1:<upstream>`.
    pub set_http_proxy: String,
    /// Optional explicit HTTPS proxy URL, or `"auto_upstream"` to resolve `http://127.0.0.1:<upstream>`.
    pub set_https_proxy: String,
    pub no_proxy_mode: NetworkNoProxyMode,
    pub no_proxy_hosts: Vec<String>,
    pub extra_env: BTreeMap<String, String>,
    #[serde(default)]
    pub env_case_mode: NetworkEnvCaseMode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileTargetKind {
    #[default]
    GenericJson,
    PbProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NetworkStackSpec {
    pub id: String,
    pub owner: String,
    pub enabled: bool,
    pub optional: bool,
    /// Lower priority values emit rules earlier (higher precedence in top-down profile evaluation).
    pub priority: i32,
    pub mode: NetworkRouteMode,
    pub profile_format: ProfileTargetKind,
    pub default_ports: Vec<u16>,
    pub process_names: Vec<String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
    pub direct_hosts: Vec<String>,
    pub direct_domains: Vec<String>,
    pub direct_ports: Vec<String>,
    pub proxy_hosts: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub proxy_ports: Vec<String>,
    pub extra_rules: Vec<NetworkRuleSpec>,
    pub env_policy: NetworkEnvPolicySpec,
    pub notes: String,
}

impl Default for NetworkStackSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            owner: String::new(),
            enabled: true,
            optional: true,
            priority: 50,
            mode: NetworkRouteMode::DirectFirst,
            profile_format: ProfileTargetKind::GenericJson,
            default_ports: Vec::new(),
            process_names: Vec::new(),
            process_aliases: Vec::new(),
            direct_hosts: Vec::new(),
            direct_domains: Vec::new(),
            direct_ports: Vec::new(),
            proxy_hosts: Vec::new(),
            proxy_domains: Vec::new(),
            proxy_ports: Vec::new(),
            extra_rules: Vec::new(),
            env_policy: NetworkEnvPolicySpec::default(),
            notes: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NetworkStacksDoc {
    pub schema: u32,
    pub preserve_base_rules: bool,
    pub base_profile_path: String,
    pub stacks: Vec<NetworkStackSpec>,
}

impl Default for NetworkStacksDoc {
    fn default() -> Self {
        Self {
            schema: NETWORK_STACKS_SCHEMA,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: Vec::new(),
        }
    }
}

/// Lossless `ProxyBridge` `.pbprofile` proxy endpoint entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct PbProxyConfig {
    #[serde(rename = "Id")]
    pub id: u32,
    #[serde(rename = "Type")]
    pub proxy_type: String,
    #[serde(rename = "Host")]
    pub host: String,
    #[serde(rename = "Port")]
    pub port: String,
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Password")]
    pub password: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Lossless `ProxyBridge` `.pbprofile` routing rule entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct PbProxyRule {
    #[serde(rename = "ProcessName")]
    pub process_name: String,
    #[serde(rename = "TargetHosts")]
    pub target_hosts: String,
    #[serde(
        rename = "TargetDomains",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub target_domains: String,
    #[serde(rename = "TargetPorts")]
    pub target_ports: String,
    #[serde(rename = "Protocol")]
    pub protocol: String,
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "IsEnabled")]
    pub is_enabled: bool,
    #[serde(rename = "ProxyConfigId")]
    pub proxy_config_id: u32,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Lossless `ProxyBridge` `.pbprofile` document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyBridgeProfileDoc {
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "LocalhostViaProxy")]
    pub localhost_via_proxy: bool,
    #[serde(rename = "IsTrafficLoggingEnabled")]
    pub is_traffic_logging_enabled: bool,
    #[serde(rename = "ProxyConfigs")]
    pub proxy_configs: Vec<PbProxyConfig>,
    #[serde(rename = "ProxyRules")]
    pub proxy_rules: Vec<PbProxyRule>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for ProxyBridgeProfileDoc {
    fn default() -> Self {
        Self {
            version: "1.0".to_owned(),
            localhost_via_proxy: false,
            is_traffic_logging_enabled: false,
            proxy_configs: Vec::new(),
            proxy_rules: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStackConflict {
    pub stack_id: String,
    pub process_name: String,
    pub conflict_kind: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRuleProvenance {
    pub rule_index: usize,
    pub source_stack_id: String,
    pub source_owner: String,
    pub protocol: String,
    pub action: String,
    pub process_name: String,
    pub target_hosts: String,
    pub target_domains: String,
    pub target_ports: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CompiledNetworkStacks {
    pub profile: ProxyBridgeProfileDoc,
    pub rendered_json: String,
    pub profile_sha256: String,
    pub provenance: Vec<NetworkRuleProvenance>,
    pub conflicts: Vec<NetworkStackConflict>,
    pub merged_stack_ids: Vec<String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedCompanionNetwork {
    pub stack_id: String,
    pub mode: String,
    pub unset_vars: Vec<String>,
    pub set_vars: BTreeMap<String, String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
}
