use super::cached_policy_or_default;
use crate::config::ConfigTargetKind;
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn complete_impl(
    main_dir: &Path,
    ref_obj: &Value,
    arg_name: &str,
    arg_value: &str,
) -> std::result::Result<Value, (i64, String)> {
    let prefix = arg_value.trim().to_ascii_lowercase();
    let ref_type = ref_obj.get("type").and_then(Value::as_str).unwrap_or("");
    let ref_name = if ref_type == "ref/resource" {
        ref_obj.get("uri")
    } else {
        ref_obj.get("name")
    }
    .and_then(Value::as_str)
    .unwrap_or("");
    let mut candidates: Vec<String> = match (ref_type, arg_name.trim()) {
        ("ref/resource", "scope") => vec!["all", "core", "third_party"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        ("ref/resource", "window") | (_, "window") => {
            vec!["24h", "7d", "14d", "30d", "calendar_week"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect()
        }
        (_, "bucket") => vec!["auto", "hour", "day"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        (_, "preset") => if ref_name.contains("disk") || ref_name.contains("storage") {
            vec!["read_only", "silent_hygiene", "dev_aggressive"]
        } else {
            vec![
                "neutral",
                "auto_proxy",
                "local_ports",
                "relay_doh",
                "read_only",
                "silent_hygiene",
                "dev_aggressive",
                "balanced_hygiene",
                "full_lifecycle_vault",
                "distill_and_lzx",
            ]
        }
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
        (_, "governancePreset") => maint_governance::GovernancePresetId::ALL
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        (_, "stackId") => {
            let net = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| std::sync::Arc::clone(&s.network))
                .unwrap_or_else(|_| {
                    std::sync::Arc::new(maint_core::config::NetworkConfig::default())
                });
            net.stacks.stacks.iter().map(|s| s.id.clone()).collect()
        }
        (_, "target") => ConfigTargetKind::ALL
            .iter()
            .map(|t| t.id().to_owned())
            .chain(
                ["clean", "storage_reclaim", "dedup", "sessions", "all"]
                    .into_iter()
                    .map(ToOwned::to_owned),
            )
            .collect(),
        (_, "domain") => vec![
            "core_host",
            "storage_gc",
            "network",
            "observability_logs",
            "daemon_runtime",
            "sessions_memory",
            "governance_ssot",
            "user_extensions",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
        (_, "kind") => vec![
            "logs",
            "memory_file_cache",
            "storage_reclaim",
            "sessions",
            "digest",
            "network",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
        (_, "section") => vec![
            "summary",
            "agent",
            "trace",
            "categories",
            "daily",
            "recent",
            "kpis",
            "curves",
            "domains",
            "insights",
            "openmetrics",
            "otlp",
            "schema",
            "health",
            "all",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
        (_, "scope") => vec!["Quick", "Full", "Security", "Network", "Context"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        (_, "component") => vec![
            "memory_bridge",
            "context_governance",
            "inference_governance",
            "session_governance",
            "session_auto_lifecycle",
            "subagent_gc",
            "agent_storage_governance",
            "telemetry_digest",
            "extras",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
        (_, "id") => {
            let pol = cached_policy_or_default(main_dir);
            let mut ids: Vec<String> = pol
                .companion_supervisors
                .iter()
                .map(|c| c.id.clone())
                .collect();
            for ad in &pol.agent_adapters {
                ids.push(ad.id.clone());
            }
            if let Ok(cat) = maint_core::cached_agent_catalog(main_dir) {
                for ad in &cat.adapters {
                    ids.push(ad.id.clone());
                }
            }
            ids.sort();
            ids.dedup();
            ids
        }
        _ => Vec::new(),
    };
    if !prefix.is_empty() {
        candidates.retain(|c| c.to_ascii_lowercase().starts_with(&prefix));
    }
    let total = candidates.len();
    let has_more = total > 100;
    candidates.truncate(100);
    Ok(json!({
        "completion": {
            "values": candidates,
            "total": total,
            "hasMore": has_more
        }
    }))
}
