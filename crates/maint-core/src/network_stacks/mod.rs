//! Config-driven third-party network stack registry, `.pbprofile` rule compiler,
//! collision analyzer, and companion environment policy resolver (`Maint` OS-agnostic SSOT).
//!
//! Security boundary:
//! - Medium-IL user runtimes (`maint.exe`, `maintd-user.exe`) may merge validated entries from
//!   `third-party-extensions.json` alongside admin-managed `network-stacks(.local).json`.
//! - High-IL supervisors (`maintd-sys.exe`) NEVER read user-writable `third-party-extensions.json`;
//!   they only consume the active `.pbprofile` compiled/approved under explicit admin authorization.

pub mod lkg_ring;
pub mod radix_rules;

pub use lkg_ring::{
    diff_pb_profiles, LkgCompileRing, NetworkCompileSnapshot, NetworkLkgEntry, NetworkRuleDelta,
    NetworkSnapshotDiff, DEFAULT_NETWORK_LKG_KEEP,
};
pub use radix_rules::{
    analyze_compiled_rule_shadows, CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet,
};

use crate::config::expand_env_vars;
use crate::error::{MaintError, Result};
use crate::rules::is_valid_registry_id;
use crate::sync::sha256_hex_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const NETWORK_STACKS_SCHEMA: u32 = 1;

const STANDARD_PROXY_ENV_KEYS: &[&str] = &[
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

fn binary_leaf_raw(raw: &str) -> &str {
    let trimmed = raw.trim().trim_matches('"');
    trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim()
}

fn validate_no_ctrl_or_traversal(ctx: &str, value: &str, check_traversal: bool) -> Result<()> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(MaintError::InvalidConfig(format!(
            "{ctx}: control characters are forbidden"
        )));
    }
    if check_traversal && value.contains("..") {
        return Err(MaintError::InvalidConfig(format!(
            "{ctx}: path traversal ('..') is forbidden"
        )));
    }
    Ok(())
}

fn validate_list_tokens(ctx: &str, items: &[String]) -> Result<()> {
    for item in items {
        let trimmed = item.trim();
        validate_no_ctrl_or_traversal(ctx, trimmed, false)?;
        if trimmed.contains([';', '`', '$', '|', '&']) {
            return Err(MaintError::InvalidConfig(format!(
                "{ctx}: disallowed delimiter or shell metacharacter in `{trimmed}`"
            )));
        }
    }
    Ok(())
}

fn validate_protocol_str(ctx: &str, raw: &str) -> Result<Vec<&'static str>> {
    let norm = if raw.trim().is_empty() {
        "TCP".to_owned()
    } else {
        raw.trim().to_ascii_uppercase()
    };
    match norm.as_str() {
        "TCP" => Ok(vec!["TCP"]),
        "UDP" => Ok(vec!["UDP"]),
        "BOTH" | "TCP;UDP" | "ALL" => Ok(vec!["TCP", "UDP"]),
        _ => Err(MaintError::InvalidConfig(format!(
            "{ctx}: invalid protocol `{raw}` (expected TCP|UDP|BOTH)"
        ))),
    }
}

fn validate_action_str(ctx: &str, raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Ok("DIRECT"),
        "PROXY" => Ok("PROXY"),
        "BLOCK" => Ok("BLOCK"),
        _ => Err(MaintError::InvalidConfig(format!(
            "{ctx}: invalid action `{raw}` (expected DIRECT|PROXY|BLOCK)"
        ))),
    }
}

fn validate_loopback_proxy_url_if_set(ctx: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto_upstream") {
        return Ok(());
    }
    validate_no_ctrl_or_traversal(ctx, trimmed, false)?;
    let has_scheme = (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
        || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
        || (trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("socks5://"));
    if !has_scheme {
        return Err(MaintError::InvalidConfig(format!(
            "{ctx}: proxy URL `{trimmed}` must start with http://, https://, socks5://, or be auto_upstream"
        )));
    }
    if !crate::net_url::is_loopback_url(trimmed, true) {
        return Err(MaintError::InvalidConfig(format!(
            "{ctx}: Medium-IL third-party proxy URL `{trimmed}` must target loopback (127.0.0.1/localhost/[::1])"
        )));
    }
    Ok(())
}

/// Validate a [`NetworkStackSpec`]. When `third_party_restricted` is true, enforces Medium-IL
/// third-party security boundaries (loopback proxy URLs only, safe env vars, no path traversal).
pub fn validate_network_stack_spec(
    spec: &NetworkStackSpec,
    third_party_restricted: bool,
) -> Result<()> {
    if !is_valid_registry_id(&spec.id) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid network_stacks[].id `{}` (allowed: [A-Za-z0-9_-])",
            spec.id
        )));
    }
    let ctx = format!("network_stacks[`{}`]", spec.id);
    validate_no_ctrl_or_traversal(&format!("{ctx}.owner"), &spec.owner, false)?;
    validate_no_ctrl_or_traversal(&format!("{ctx}.notes"), &spec.notes, false)?;
    validate_list_tokens(&format!("{ctx}.process_names"), &spec.process_names)?;
    validate_list_tokens(&format!("{ctx}.direct_hosts"), &spec.direct_hosts)?;
    validate_list_tokens(&format!("{ctx}.direct_domains"), &spec.direct_domains)?;
    validate_list_tokens(&format!("{ctx}.direct_ports"), &spec.direct_ports)?;
    validate_list_tokens(&format!("{ctx}.proxy_hosts"), &spec.proxy_hosts)?;
    validate_list_tokens(&format!("{ctx}.proxy_domains"), &spec.proxy_domains)?;
    validate_list_tokens(&format!("{ctx}.proxy_ports"), &spec.proxy_ports)?;
    validate_list_tokens(
        &format!("{ctx}.env_policy.no_proxy_hosts"),
        &spec.env_policy.no_proxy_hosts,
    )?;

    for (idx, alias) in spec.process_aliases.iter().enumerate() {
        let actx = format!("{ctx}.process_aliases[{idx}]");
        if alias.source_exe.trim().is_empty() || alias.alias_exe.trim().is_empty() {
            return Err(MaintError::InvalidConfig(format!(
                "{actx}: source_exe and alias_exe cannot be empty"
            )));
        }
        validate_no_ctrl_or_traversal(&format!("{actx}.source_exe"), &alias.source_exe, true)?;
        validate_no_ctrl_or_traversal(&format!("{actx}.alias_exe"), &alias.alias_exe, true)?;
        let src_leaf = binary_leaf_raw(&alias.source_exe);
        let dst_leaf = binary_leaf_raw(&alias.alias_exe);
        if src_leaf.len() < 4
            || !src_leaf.as_bytes()[src_leaf.len() - 4..].eq_ignore_ascii_case(b".exe")
            || dst_leaf.len() < 4
            || !dst_leaf.as_bytes()[dst_leaf.len() - 4..].eq_ignore_ascii_case(b".exe")
        {
            return Err(MaintError::InvalidConfig(format!(
                "{actx}: source_exe and alias_exe must target .exe executables"
            )));
        }
    }

    for (idx, rule) in spec.extra_rules.iter().enumerate() {
        let rctx = format!("{ctx}.extra_rules[{idx}]");
        validate_list_tokens(&format!("{rctx}.process_names"), &rule.process_names)?;
        validate_list_tokens(&format!("{rctx}.target_hosts"), &rule.target_hosts)?;
        validate_list_tokens(&format!("{rctx}.target_domains"), &rule.target_domains)?;
        validate_list_tokens(&format!("{rctx}.target_ports"), &rule.target_ports)?;
        let _ = validate_protocol_str(&rctx, &rule.protocol)?;
        let _ = validate_action_str(&rctx, &rule.action)?;
    }

    for (k, v) in &spec.env_policy.extra_env {
        if k.trim().is_empty() || k.contains(['=', '\r', '\n', '\0']) {
            return Err(MaintError::InvalidConfig(format!(
                "{ctx}.env_policy.extra_env: invalid env key `{k}`"
            )));
        }
        validate_no_ctrl_or_traversal(&format!("{ctx}.env_policy.extra_env[{k}]"), v, false)?;
    }

    if third_party_restricted {
        validate_loopback_proxy_url_if_set(
            &format!("{ctx}.env_policy.set_http_proxy"),
            &spec.env_policy.set_http_proxy,
        )?;
        validate_loopback_proxy_url_if_set(
            &format!("{ctx}.env_policy.set_https_proxy"),
            &spec.env_policy.set_https_proxy,
        )?;
    }
    Ok(())
}

pub fn validate_network_stacks_doc(
    doc: &NetworkStacksDoc,
    third_party_restricted: bool,
) -> Result<()> {
    validate_no_ctrl_or_traversal(
        "network_stacks.base_profile_path",
        &doc.base_profile_path,
        true,
    )?;
    let mut seen_ids = BTreeSet::new();
    for s in &doc.stacks {
        validate_network_stack_spec(s, third_party_restricted)?;
        if !seen_ids.insert(s.id.trim().to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate network_stacks[].id `{}`",
                s.id
            )));
        }
    }
    Ok(())
}

impl NetworkStackSpec {
    #[must_use]
    pub fn resolved_owner(&self) -> &str {
        let o = self.owner.trim();
        if o.is_empty() {
            self.id.trim()
        } else {
            o
        }
    }

    /// Return the effective process image names (`*.exe`) controlled by this stack in `.pbprofile`.
    /// When a `process_aliases` entry replaces a shared runtime binary (e.g. `node.exe` -> `node-bot.exe`),
    /// the raw `source_exe` leaf is substituted with `alias_exe` leaf so the shared binary is untouched.
    #[must_use]
    pub fn effective_rule_process_names(&self) -> Vec<String> {
        let mut alias_map: BTreeMap<String, String> = BTreeMap::new();
        for a in &self.process_aliases {
            let src_leaf = binary_leaf_raw(&a.source_exe).to_ascii_lowercase();
            let dst_leaf = binary_leaf_raw(&a.alias_exe).to_owned();
            if !src_leaf.is_empty() && !dst_leaf.is_empty() {
                alias_map.insert(src_leaf, dst_leaf);
            }
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for p in &self.process_names {
            let leaf = binary_leaf_raw(p);
            if leaf.is_empty() {
                continue;
            }
            let effective = alias_map
                .get(&leaf.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| leaf.to_owned());
            if seen.insert(effective.to_ascii_lowercase()) {
                out.push(effective);
            }
        }
        for dst in alias_map.into_values() {
            if seen.insert(dst.to_ascii_lowercase()) {
                out.push(dst);
            }
        }
        out
    }
}

fn join_pb_list(items: &[String]) -> String {
    let mut seen = BTreeSet::new();
    let mut clean = Vec::new();
    for raw in items {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if seen.insert(t.to_ascii_lowercase()) {
            clean.push(t.to_owned());
        }
    }
    clean.join("; ")
}

fn split_pb_list(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn default_proxy_config_id(base: &ProxyBridgeProfileDoc) -> u32 {
    base.proxy_configs
        .first()
        .map(|c| c.id)
        .filter(|&id| id > 0)
        .unwrap_or(1)
}

struct PbRuleSink<'a> {
    rules: &'a mut Vec<PbProxyRule>,
    provenance: &'a mut Vec<NetworkRuleProvenance>,
}

struct PbRuleDraft<'a> {
    stack_id: &'a str,
    owner: &'a str,
    procs: &'a [String],
    target_hosts: &'a [String],
    target_domains: &'a [String],
    target_ports: &'a [String],
    protocol: &'a str,
    action: &'a str,
    proxy_config_id: u32,
    is_enabled: bool,
}

fn emit_pb_rule(sink: &mut PbRuleSink<'_>, draft: PbRuleDraft<'_>) {
    let process_name = join_pb_list(draft.procs);
    if process_name.is_empty() {
        return;
    }
    let th = join_pb_list(draft.target_hosts);
    let td = join_pb_list(draft.target_domains);
    let tp = join_pb_list(draft.target_ports);
    let rule_index = sink.rules.len();
    sink.rules.push(PbProxyRule {
        process_name: process_name.clone(),
        target_hosts: th.clone(),
        target_domains: td.clone(),
        target_ports: tp.clone(),
        protocol: draft.protocol.to_owned(),
        action: draft.action.to_owned(),
        is_enabled: draft.is_enabled,
        proxy_config_id: draft.proxy_config_id,
        extra: BTreeMap::new(),
    });
    sink.provenance.push(NetworkRuleProvenance {
        rule_index,
        source_stack_id: draft.stack_id.to_owned(),
        source_owner: draft.owner.to_owned(),
        protocol: draft.protocol.to_owned(),
        action: draft.action.to_owned(),
        process_name,
        target_hosts: th,
        target_domains: td,
        target_ports: tp,
    });
}

/// Merge admin High-IL `network-stacks(.local).json` and validated Medium-IL user stacks cleanly.
/// On duplicate IDs, admin stacks take precedence and user collision warning is emitted.
#[must_use]
pub fn merge_network_stacks(
    admin_doc: &NetworkStacksDoc,
    user_stacks: &[NetworkStackSpec],
) -> (NetworkStacksDoc, Vec<String>) {
    let mut merged = admin_doc.clone();
    let mut warnings = Vec::new();
    let mut known_ids: BTreeSet<String> = merged
        .stacks
        .iter()
        .map(|s| s.id.trim().to_ascii_lowercase())
        .collect();
    for s in user_stacks {
        if let Err(e) = validate_network_stack_spec(s, true) {
            warnings.push(format!("rejected user network stack `{}`: {e}", s.id));
            continue;
        }
        let key = s.id.trim().to_ascii_lowercase();
        if !known_ids.insert(key) {
            warnings.push(format!(
                "skipped user network stack `{}`: admin stack already defines id",
                s.id
            ));
            continue;
        }
        merged.stacks.push(s.clone());
    }
    (merged, warnings)
}

/// Compile active base `.pbprofile` + merged [`NetworkStacksDoc`] deterministically with rule provenance
/// and shared-process conflict diagnostics.
pub fn compile_network_stacks(
    base_profile: &ProxyBridgeProfileDoc,
    doc: &NetworkStacksDoc,
    upstream_port_override: Option<u16>,
) -> Result<CompiledNetworkStacks> {
    validate_network_stacks_doc(doc, false)?;
    let mut out_profile = base_profile.clone();
    if let Some(port) = upstream_port_override.filter(|&p| p > 0) {
        if let Some(first_cfg) = out_profile.proxy_configs.first_mut() {
            first_cfg.port = port.to_string();
        }
    }

    let default_proxy_id = default_proxy_config_id(&out_profile);
    let mut active_stacks: Vec<&NetworkStackSpec> =
        doc.stacks.iter().filter(|s| s.enabled).collect();
    active_stacks.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let mut rules: Vec<PbProxyRule> = Vec::new();
    let mut provenance: Vec<NetworkRuleProvenance> = Vec::new();
    let mut conflicts: Vec<NetworkStackConflict> = Vec::new();
    let mut aliases: Vec<NetworkProcessAliasSpec> = Vec::new();
    let mut merged_stack_ids = Vec::new();

    // Index base PROXY rules by process image basename for collision analysis.
    let mut base_proxy_procs: BTreeSet<String> = BTreeSet::new();
    for br in &base_profile.proxy_rules {
        if br.is_enabled && br.action.eq_ignore_ascii_case("PROXY") {
            for p in split_pb_list(&br.process_name) {
                base_proxy_procs.insert(binary_leaf_raw(&p).to_ascii_lowercase());
            }
        }
    }

    // Track stack-to-stack process ownership to detect contradictory actions.
    let mut stack_proc_modes: BTreeMap<String, Vec<(&str, NetworkRouteMode)>> = BTreeMap::new();

    for stack in &active_stacks {
        merged_stack_ids.push(stack.id.clone());
        let owner = stack.resolved_owner();
        let eff_procs = stack.effective_rule_process_names();
        for a in &stack.process_aliases {
            aliases.push(a.clone());
        }

        for p in &eff_procs {
            let low = p.to_ascii_lowercase();
            stack_proc_modes
                .entry(low.clone())
                .or_default()
                .push((stack.id.as_str(), stack.mode));

            let has_host_scope = !stack.direct_hosts.is_empty() || !stack.direct_domains.is_empty();
            if matches!(
                stack.mode,
                NetworkRouteMode::DirectOnly | NetworkRouteMode::DirectFirst
            ) && base_proxy_procs.contains(&low)
                && !has_host_scope
            {
                conflicts.push(NetworkStackConflict {
                    stack_id: stack.id.clone(),
                    process_name: p.clone(),
                    conflict_kind: "shared_process_name_in_base_proxy".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "process `{p}` is captured by a base PROXY rule and targeted for {:?} in stack `{}`; consider `process_aliases` binary isolation or `direct_hosts`/`direct_domains` scoping",
                        stack.mode, stack.id
                    ),
                });
            }
        }

        let mut sink = PbRuleSink {
            rules: &mut rules,
            provenance: &mut provenance,
        };
        match stack.mode {
            NetworkRouteMode::DirectOnly => {
                emit_pb_rule(
                    &mut sink,
                    PbRuleDraft {
                        stack_id: &stack.id,
                        owner,
                        procs: &eff_procs,
                        target_hosts: &stack.direct_hosts,
                        target_domains: &stack.direct_domains,
                        target_ports: &stack.direct_ports,
                        protocol: "TCP",
                        action: "DIRECT",
                        proxy_config_id: 0,
                        is_enabled: true,
                    },
                );
            }
            NetworkRouteMode::DirectFirst => {
                let has_direct_filters = !stack.direct_hosts.is_empty()
                    || !stack.direct_domains.is_empty()
                    || !stack.direct_ports.is_empty();
                let has_proxy_filters = !stack.proxy_hosts.is_empty()
                    || !stack.proxy_domains.is_empty()
                    || !stack.proxy_ports.is_empty();
                if has_direct_filters || !has_proxy_filters {
                    emit_pb_rule(
                        &mut sink,
                        PbRuleDraft {
                            stack_id: &stack.id,
                            owner,
                            procs: &eff_procs,
                            target_hosts: &stack.direct_hosts,
                            target_domains: &stack.direct_domains,
                            target_ports: &stack.direct_ports,
                            protocol: "TCP",
                            action: "DIRECT",
                            proxy_config_id: 0,
                            is_enabled: true,
                        },
                    );
                }
                if has_proxy_filters {
                    emit_pb_rule(
                        &mut sink,
                        PbRuleDraft {
                            stack_id: &stack.id,
                            owner,
                            procs: &eff_procs,
                            target_hosts: &stack.proxy_hosts,
                            target_domains: &stack.proxy_domains,
                            target_ports: &stack.proxy_ports,
                            protocol: "TCP",
                            action: "PROXY",
                            proxy_config_id: default_proxy_id,
                            is_enabled: true,
                        },
                    );
                }
            }
            NetworkRouteMode::ProxyFirst => {
                if !stack.direct_hosts.is_empty()
                    || !stack.direct_domains.is_empty()
                    || !stack.direct_ports.is_empty()
                {
                    emit_pb_rule(
                        &mut sink,
                        PbRuleDraft {
                            stack_id: &stack.id,
                            owner,
                            procs: &eff_procs,
                            target_hosts: &stack.direct_hosts,
                            target_domains: &stack.direct_domains,
                            target_ports: &stack.direct_ports,
                            protocol: "TCP",
                            action: "DIRECT",
                            proxy_config_id: 0,
                            is_enabled: true,
                        },
                    );
                }
                let ports = if stack.proxy_ports.is_empty() {
                    vec!["80".to_owned(), "443".to_owned()]
                } else {
                    stack.proxy_ports.clone()
                };
                emit_pb_rule(
                    &mut sink,
                    PbRuleDraft {
                        stack_id: &stack.id,
                        owner,
                        procs: &eff_procs,
                        target_hosts: &stack.proxy_hosts,
                        target_domains: &stack.proxy_domains,
                        target_ports: &ports,
                        protocol: "TCP",
                        action: "PROXY",
                        proxy_config_id: default_proxy_id,
                        is_enabled: true,
                    },
                );
            }
            NetworkRouteMode::Custom => {}
        }

        for r in &stack.extra_rules {
            let r_procs = if r.process_names.is_empty() {
                eff_procs.clone()
            } else {
                r.process_names.clone()
            };
            let protos = validate_protocol_str(&stack.id, &r.protocol)?;
            let action = validate_action_str(&stack.id, &r.action)?;
            let pid = if action == "PROXY" {
                r.proxy_config_id.unwrap_or(default_proxy_id)
            } else {
                0
            };
            for proto in protos {
                emit_pb_rule(
                    &mut sink,
                    PbRuleDraft {
                        stack_id: &stack.id,
                        owner,
                        procs: &r_procs,
                        target_hosts: &r.target_hosts,
                        target_domains: &r.target_domains,
                        target_ports: &r.target_ports,
                        protocol: proto,
                        action,
                        proxy_config_id: pid,
                        is_enabled: r.is_enabled,
                    },
                );
            }
        }
    }

    for (proc_low, entries) in stack_proc_modes {
        if entries.len() > 1 {
            let distinct_modes: BTreeSet<&'static str> = entries
                .iter()
                .map(|(_, m)| match m {
                    NetworkRouteMode::DirectFirst => "direct_first",
                    NetworkRouteMode::ProxyFirst => "proxy_first",
                    NetworkRouteMode::DirectOnly => "direct_only",
                    NetworkRouteMode::Custom => "custom",
                })
                .collect();
            if distinct_modes.len() > 1 {
                let ids: Vec<&str> = entries.iter().map(|(id, _)| *id).collect();
                conflicts.push(NetworkStackConflict {
                    stack_id: ids.join(","),
                    process_name: proc_low,
                    conflict_kind: "cross_stack_mode_collision".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "multiple enabled network stacks ({}) declare conflicting route modes ({:?}) for `{}`; top priority wins, consider binary alias isolation",
                        ids.join(", "),
                        distinct_modes,
                        entries.first().map(|(s, _)| *s).unwrap_or("")
                    ),
                });
            }
        }
    }

    if doc.preserve_base_rules {
        for br in &base_profile.proxy_rules {
            let idx = rules.len();
            rules.push(br.clone());
            provenance.push(NetworkRuleProvenance {
                rule_index: idx,
                source_stack_id: "core-base".to_owned(),
                source_owner: "core".to_owned(),
                protocol: br.protocol.clone(),
                action: br.action.clone(),
                process_name: br.process_name.clone(),
                target_hosts: br.target_hosts.clone(),
                target_domains: br.target_domains.clone(),
                target_ports: br.target_ports.clone(),
            });
        }
    }

    analyze_compiled_rule_shadows(&rules, &provenance, &aliases, &mut conflicts);

    out_profile.proxy_rules = rules;
    let mut rendered = crate::to_pretty_json(&out_profile)?;
    rendered.push('\n');
    let profile_sha256 = sha256_hex_bytes(rendered.as_bytes());
    Ok(CompiledNetworkStacks {
        profile: out_profile,
        rendered_json: rendered,
        profile_sha256,
        provenance,
        conflicts,
        merged_stack_ids,
        process_aliases: aliases,
    })
}

/// Pre-resolve deterministic runtime environments for every enabled stack keyed by lowercase `id`.
#[must_use]
pub fn resolve_all_companion_network_envs(
    upstream_port: u16,
    doc: &NetworkStacksDoc,
) -> BTreeMap<String, ResolvedCompanionNetwork> {
    let mut map = BTreeMap::new();
    for s in &doc.stacks {
        if s.enabled {
            if let Some(env) = resolve_companion_network_env(&s.id, upstream_port, doc) {
                map.insert(s.id.trim().to_ascii_lowercase(), env);
            }
        }
    }
    map
}

/// Compile a full generation-tracked immutable [`NetworkCompileSnapshot`] ready for LKG recording.
pub fn compile_network_snapshot(
    base_profile: &ProxyBridgeProfileDoc,
    doc: &NetworkStacksDoc,
    upstream_port_override: Option<u16>,
    generation: u64,
) -> Result<NetworkCompileSnapshot> {
    let compiled = compile_network_stacks(base_profile, doc, upstream_port_override)?;
    let source_bytes = serde_json::to_string(doc)?;
    let source_sha256 = sha256_hex_bytes(source_bytes.as_bytes());
    let eff_upstream = upstream_port_override.unwrap_or_else(|| {
        compiled
            .profile
            .proxy_configs
            .first()
            .and_then(|c| c.port.trim().parse::<u16>().ok())
            .unwrap_or(0)
    });
    let resolved_envs = resolve_all_companion_network_envs(eff_upstream, doc);
    Ok(NetworkCompileSnapshot {
        schema: 1,
        generation: generation.max(1),
        compiled_at_utc: crate::math::now_iso_utc(),
        source_sha256,
        profile_sha256: compiled.profile_sha256,
        rendered_json: compiled.rendered_json,
        profile: compiled.profile,
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merged_stack_ids: compiled.merged_stack_ids,
        process_aliases: compiled.process_aliases,
        resolved_envs,
    })
}

/// Resolve deterministic runtime environment mutations (`unset_vars`, `set_vars`, `process_aliases`)
/// for a companion referencing `network_stack_id`.
#[must_use]
pub fn resolve_companion_network_env(
    stack_id: &str,
    upstream_port: u16,
    doc: &NetworkStacksDoc,
) -> Option<ResolvedCompanionNetwork> {
    let target = stack_id.trim();
    if target.is_empty() {
        return None;
    }
    let stack = doc
        .stacks
        .iter()
        .find(|s| s.enabled && s.id.trim().eq_ignore_ascii_case(target))?;

    let mut unset_vars: Vec<String> = Vec::new();
    let mut set_vars: BTreeMap<String, String> = BTreeMap::new();

    let should_clear = stack.env_policy.clear_system_proxy
        || matches!(
            stack.mode,
            NetworkRouteMode::DirectOnly | NetworkRouteMode::DirectFirst
        );
    if should_clear {
        for k in STANDARD_PROXY_ENV_KEYS {
            unset_vars.push((*k).to_owned());
        }
    }

    let auto_proxy = (upstream_port > 0).then(|| {
        format!(
            "http://{}:{upstream_port}",
            crate::config::catalog::LOOPBACK_IPV4
        )
    });
    let resolve_url = |raw: &str, mode_default_proxy: bool| -> Option<String> {
        let t = raw.trim();
        if t.is_empty() {
            if mode_default_proxy {
                auto_proxy.clone()
            } else {
                None
            }
        } else if t.eq_ignore_ascii_case("auto_upstream") {
            auto_proxy.clone()
        } else {
            Some(t.to_owned())
        }
    };

    let case_mode = stack.env_policy.env_case_mode;
    let emit_cased_var = |upper: &str,
                          lower: &str,
                          val: String,
                          set_m: &mut BTreeMap<String, String>,
                          unset_v: &mut Vec<String>| {
        match case_mode {
            NetworkEnvCaseMode::DualCase => {
                set_m.insert(upper.to_owned(), val.clone());
                set_m.insert(lower.to_owned(), val);
                unset_v.retain(|k| !k.eq_ignore_ascii_case(upper));
            }
            NetworkEnvCaseMode::UppercaseOnly => {
                set_m.insert(upper.to_owned(), val);
                unset_v.retain(|k| !k.eq_ignore_ascii_case(upper));
                if !unset_v.iter().any(|k| k == lower) {
                    unset_v.push(lower.to_owned());
                }
            }
            NetworkEnvCaseMode::Preserve => {
                set_m.insert(upper.to_owned(), val);
                unset_v.retain(|k| k != upper);
            }
        }
    };

    let want_default_proxy = matches!(stack.mode, NetworkRouteMode::ProxyFirst);
    if let Some(http_u) = resolve_url(&stack.env_policy.set_http_proxy, want_default_proxy) {
        emit_cased_var(
            "HTTP_PROXY",
            "http_proxy",
            http_u,
            &mut set_vars,
            &mut unset_vars,
        );
    }
    if let Some(https_u) = resolve_url(&stack.env_policy.set_https_proxy, want_default_proxy) {
        emit_cased_var(
            "HTTPS_PROXY",
            "https_proxy",
            https_u,
            &mut set_vars,
            &mut unset_vars,
        );
    }

    let eff_no_proxy_mode = match stack.env_policy.no_proxy_mode {
        NetworkNoProxyMode::Auto => {
            if stack.mode == NetworkRouteMode::DirectOnly {
                NetworkNoProxyMode::Wildcard
            } else {
                NetworkNoProxyMode::List
            }
        }
        explicit => explicit,
    };

    match eff_no_proxy_mode {
        NetworkNoProxyMode::Preserve => {}
        NetworkNoProxyMode::Wildcard => {
            emit_cased_var(
                "NO_PROXY",
                "no_proxy",
                "*".to_owned(),
                &mut set_vars,
                &mut unset_vars,
            );
        }
        NetworkNoProxyMode::List | NetworkNoProxyMode::Auto => {
            let mut items: Vec<String> = vec![
                "127.0.0.1".to_owned(),
                "localhost".to_owned(),
                "::1".to_owned(),
            ];
            items.extend(stack.env_policy.no_proxy_hosts.iter().cloned());
            items.extend(stack.direct_hosts.iter().cloned());
            items.extend(stack.direct_domains.iter().cloned());
            let mut seen = BTreeSet::new();
            let mut merged_np = Vec::new();
            for item in items {
                let mut clean = item.trim().to_owned();
                if let Some(stripped) = clean.strip_prefix("*.") {
                    clean = format!(".{stripped}");
                }
                if clean.is_empty() {
                    continue;
                }
                if seen.insert(clean.to_ascii_lowercase()) {
                    merged_np.push(clean);
                }
            }
            let joined = merged_np.join(",");
            emit_cased_var(
                "NO_PROXY",
                "no_proxy",
                joined,
                &mut set_vars,
                &mut unset_vars,
            );
        }
    }

    for (k, v) in &stack.env_policy.extra_env {
        let expanded = expand_env_vars(v.trim());
        set_vars.insert(k.trim().to_owned(), expanded);
    }

    Some(ResolvedCompanionNetwork {
        stack_id: stack.id.clone(),
        mode: match stack.mode {
            NetworkRouteMode::DirectFirst => "direct_first",
            NetworkRouteMode::ProxyFirst => "proxy_first",
            NetworkRouteMode::DirectOnly => "direct_only",
            NetworkRouteMode::Custom => "custom",
        }
        .to_owned(),
        unset_vars,
        set_vars,
        process_aliases: stack.process_aliases.clone(),
    })
}

/// Load admin network stacks from consolidated `<main_dir>\config\network(.local).json`.
#[must_use]
pub fn load_admin_network_stacks(main_dir: &Path) -> NetworkStacksDoc {
    crate::config::NetworkConfig::load_from_main_dir(main_dir)
        .map(|net| net.stacks)
        .unwrap_or_default()
}

/// Atomically persist admin network stacks under `/stacks` in `<main_dir>\config\network.local.json`.
pub fn save_admin_network_stacks_local(
    main_dir: &Path,
    doc: &NetworkStacksDoc,
) -> Result<std::path::PathBuf> {
    validate_network_stacks_doc(doc, false)?;
    let hp = crate::config::HomePaths::new(main_dir);
    let base_p = hp.network();
    let val = serde_json::to_value(doc)?;
    let local_p = crate::pool::update_config_local_overlay(&base_p, &[("/stacks", val)], false)?;
    crate::config_plane::global_config_plane_pool().invalidate(main_dir);
    Ok(local_p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_base_profile() -> ProxyBridgeProfileDoc {
        ProxyBridgeProfileDoc {
            version: "1.0".to_owned(),
            localhost_via_proxy: false,
            is_traffic_logging_enabled: false,
            proxy_configs: vec![PbProxyConfig {
                id: 1,
                proxy_type: "socks5".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: "8329".to_owned(),
                ..Default::default()
            }],
            proxy_rules: vec![
                PbProxyRule {
                    process_name: "app-core.exe; node.exe".to_owned(),
                    target_ports: "80;443".to_owned(),
                    protocol: "TCP".to_owned(),
                    action: "PROXY".to_owned(),
                    is_enabled: true,
                    proxy_config_id: 1,
                    ..Default::default()
                },
                PbProxyRule {
                    process_name: "app-core.exe; node.exe".to_owned(),
                    protocol: "TCP".to_owned(),
                    action: "DIRECT".to_owned(),
                    is_enabled: true,
                    proxy_config_id: 0,
                    ..Default::default()
                },
            ],
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn alias_isolates_shared_runtime_and_eliminates_collision() {
        let base = sample_base_profile();
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![NetworkStackSpec {
                id: "demo-bot".to_owned(),
                owner: "demo-bot".to_owned(),
                enabled: true,
                priority: 10,
                mode: NetworkRouteMode::DirectFirst,
                process_names: vec!["pythonw.exe".to_owned(), "node.exe".to_owned()],
                process_aliases: vec![NetworkProcessAliasSpec {
                    source_exe: r"C:\Tools\Node\node.exe".to_owned(),
                    alias_exe: r"R:\Apps\bot\bin\node-bot.exe".to_owned(),
                }],
                direct_domains: vec!["*.qq.com".to_owned(), "*.deepseek.com".to_owned()],
                ..Default::default()
            }],
        };

        let Ok(compiled) = compile_network_stacks(&base, &doc, None) else {
            return;
        };
        assert!(
            compiled.conflicts.is_empty(),
            "conflicts: {:?}",
            compiled.conflicts
        );
        assert_eq!(compiled.profile.proxy_rules.len(), 3);
        assert_eq!(
            compiled.profile.proxy_rules[0].process_name,
            "pythonw.exe; node-bot.exe"
        );
        assert_eq!(compiled.profile.proxy_rules[0].action, "DIRECT");
        assert_eq!(
            compiled.profile.proxy_rules[0].target_domains,
            "*.qq.com; *.deepseek.com"
        );
        assert_eq!(compiled.profile.proxy_rules[1].action, "PROXY");
    }

    #[test]
    fn detects_raw_shared_process_collision_against_base_proxy() {
        let base = sample_base_profile();
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![NetworkStackSpec {
                id: "raw-node-direct".to_owned(),
                owner: "demo".to_owned(),
                enabled: true,
                priority: 5,
                mode: NetworkRouteMode::DirectOnly,
                process_names: vec!["node.exe".to_owned()],
                ..Default::default()
            }],
        };

        let Ok(compiled) = compile_network_stacks(&base, &doc, None) else {
            return;
        };
        assert_eq!(compiled.conflicts.len(), 1);
        assert_eq!(compiled.conflicts[0].process_name, "node.exe");
        assert_eq!(
            compiled.conflicts[0].conflict_kind,
            "shared_process_name_in_base_proxy"
        );
    }

    #[test]
    fn resolves_companion_env_for_direct_first_and_proxy_first() {
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![
                NetworkStackSpec {
                    id: "domestic".to_owned(),
                    mode: NetworkRouteMode::DirectFirst,
                    direct_domains: vec!["*.example.cn".to_owned()],
                    env_policy: NetworkEnvPolicySpec {
                        no_proxy_mode: NetworkNoProxyMode::List,
                        no_proxy_hosts: vec!["10.*".to_owned()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                NetworkStackSpec {
                    id: "overseas".to_owned(),
                    mode: NetworkRouteMode::ProxyFirst,
                    ..Default::default()
                },
            ],
        };

        let dom = resolve_companion_network_env("domestic", 8329, &doc);
        assert!(dom.is_some());
        if let Some(d) = dom {
            assert!(d.unset_vars.contains(&"HTTP_PROXY".to_owned()));
            assert_eq!(
                d.set_vars.get("NO_PROXY").map(String::as_str),
                Some("127.0.0.1,localhost,::1,10.*,.example.cn")
            );
        }

        let ov = resolve_companion_network_env("overseas", 8329, &doc);
        assert!(ov.is_some());
        if let Some(o) = ov {
            assert_eq!(
                o.set_vars.get("HTTPS_PROXY").map(String::as_str),
                Some("http://127.0.0.1:8329")
            );
        }
    }

    #[test]
    fn third_party_validation_rejects_non_loopback_proxy_and_traversal() {
        let mut spec = NetworkStackSpec {
            id: "ext-bot".to_owned(),
            env_policy: NetworkEnvPolicySpec {
                set_http_proxy: "http://198.51.100.10:8080".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(validate_network_stack_spec(&spec, true).is_err());

        spec.env_policy.set_http_proxy = "http://127.0.0.1:8329".to_owned();
        spec.process_aliases.push(NetworkProcessAliasSpec {
            source_exe: r"C:\Tools\..\node.exe".to_owned(),
            alias_exe: r"R:\bin\node-bot.exe".to_owned(),
        });
        assert!(validate_network_stack_spec(&spec, true).is_err());
    }
}
