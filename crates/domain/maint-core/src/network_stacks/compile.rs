use super::radix_rules::analyze_compiled_rule_shadows;
use super::types::{
    CompiledNetworkStacks, NetworkProcessAliasSpec, NetworkRouteMode, NetworkRuleProvenance,
    NetworkStackConflict, NetworkStackSpec, NetworkStacksDoc, PbProxyRule, ProxyBridgeProfileDoc,
};
use super::validate::{
    PbRuleDraft, PbRuleSink, binary_leaf_raw, default_proxy_config_id, emit_pb_rule, split_pb_list,
    validate_action_str, validate_network_stack_spec, validate_network_stacks_doc,
    validate_protocol_str,
};
use crate::error::Result;
use crate::sync::sha256_hex_bytes;
use std::collections::{BTreeMap, BTreeSet};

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
    if let Some(port) = upstream_port_override.filter(|&p| p > 0)
        && let Some(first_cfg) = out_profile.proxy_configs.first_mut()
    {
        first_cfg.port = port.to_string();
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
