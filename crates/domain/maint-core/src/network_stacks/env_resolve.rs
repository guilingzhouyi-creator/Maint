use super::compile::compile_network_stacks;
use super::lkg_ring::NetworkCompileSnapshot;
use super::types::{
    NetworkEnvCaseMode, NetworkNoProxyMode, NetworkRouteMode, NetworkStacksDoc,
    ProxyBridgeProfileDoc, ResolvedCompanionNetwork, STANDARD_PROXY_ENV_KEYS,
};
use super::validate::validate_network_stacks_doc;
use crate::config::expand_env_vars;
use crate::error::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Pre-resolve deterministic runtime environments only for the requested stack IDs (single pass, early exit).
#[must_use]
pub fn resolve_companion_network_envs_for<'a>(
    stack_ids: impl IntoIterator<Item = &'a str>,
    upstream_port: u16,
    doc: &NetworkStacksDoc,
) -> BTreeMap<String, ResolvedCompanionNetwork> {
    let wanted: BTreeSet<String> = stack_ids
        .into_iter()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut map = BTreeMap::new();
    if wanted.is_empty() {
        return map;
    }
    for stack in &doc.stacks {
        let id = stack.id.trim();
        if !stack.enabled || id.is_empty() {
            continue;
        }
        let key = id.to_ascii_lowercase();
        if wanted.contains(&key) {
            map.entry(key)
                .or_insert_with(|| resolve_stack(stack, upstream_port));
            if map.len() == wanted.len() {
                break;
            }
        }
    }
    map
}

/// Pre-resolve deterministic runtime environments for every enabled stack keyed by lowercase `id`.
#[must_use]
pub fn resolve_all_companion_network_envs(
    upstream_port: u16,
    doc: &NetworkStacksDoc,
) -> BTreeMap<String, ResolvedCompanionNetwork> {
    let mut map = BTreeMap::new();
    // Match the single lookup's first enabled entry even for unvalidated
    // documents. Never rescan the full stack list for each active row.
    for stack in &doc.stacks {
        let id = stack.id.trim();
        if stack.enabled && !id.is_empty() {
            map.entry(id.to_ascii_lowercase())
                .or_insert_with(|| resolve_stack(stack, upstream_port));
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
    let mut sha_writer = crate::sync::Sha256Writer::new();
    serde_json::to_writer(&mut sha_writer as &mut dyn std::io::Write, doc)?;
    let source_sha256 = sha_writer.finalize_hex();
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

    Some(resolve_stack(stack, upstream_port))
}

fn resolve_stack(
    stack: &super::types::NetworkStackSpec,
    upstream_port: u16,
) -> ResolvedCompanionNetwork {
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

    ResolvedCompanionNetwork {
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
    }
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
    let val = crate::to_json_value(doc)?;
    let local_p = crate::pool::update_config_local_overlay(&base_p, &[("/stacks", val)], false)?;
    crate::config_plane::global_config_plane_pool().invalidate(main_dir);
    Ok(local_p)
}
