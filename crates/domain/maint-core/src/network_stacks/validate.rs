use super::types::{
    NetworkRuleProvenance, NetworkStackSpec, NetworkStacksDoc, PbProxyRule, ProxyBridgeProfileDoc,
};
use crate::error::{MaintError, Result};
use crate::rules::is_valid_registry_id;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn binary_leaf_raw(raw: &str) -> &str {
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

pub(super) fn validate_protocol_str(ctx: &str, raw: &str) -> Result<Vec<&'static str>> {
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

pub(super) fn validate_action_str(ctx: &str, raw: &str) -> Result<&'static str> {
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
        if o.is_empty() { self.id.trim() } else { o }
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

pub(super) fn split_pb_list(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub(super) fn default_proxy_config_id(base: &ProxyBridgeProfileDoc) -> u32 {
    base.proxy_configs
        .first()
        .map(|c| c.id)
        .filter(|&id| id > 0)
        .unwrap_or(1)
}

pub(super) struct PbRuleSink<'a> {
    pub(super) rules: &'a mut Vec<PbProxyRule>,
    pub(super) provenance: &'a mut Vec<NetworkRuleProvenance>,
}

pub(super) struct PbRuleDraft<'a> {
    pub(super) stack_id: &'a str,
    pub(super) owner: &'a str,
    pub(super) procs: &'a [String],
    pub(super) target_hosts: &'a [String],
    pub(super) target_domains: &'a [String],
    pub(super) target_ports: &'a [String],
    pub(super) protocol: &'a str,
    pub(super) action: &'a str,
    pub(super) proxy_config_id: u32,
    pub(super) is_enabled: bool,
}

pub(super) fn emit_pb_rule(sink: &mut PbRuleSink<'_>, draft: PbRuleDraft<'_>) {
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
