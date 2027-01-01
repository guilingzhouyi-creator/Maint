use super::{AuditFindingProjCtx, AutoGcCandProjCtx, HostRuleEvaluator};
use crate::autogc_scan::AutoGcCandidate;
use crate::autogc_scan::scanners::scan_dormant_tools;
use crate::clean_catalog::build_host_path_env;
use crate::json_extract::AuditFinding;
use maint_core::config::Policy;
use maint_core::config::catalog::{ACCESS_TIER_READ_ONLY, ACCESS_TIER_REVERSIBLE_LOCAL};
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_core::rules::resolve_origin_path;
use maint_core::{
    AutoGcPathRuleSpec, HostPathEnv, PathOriginSpec, ProbeEvaluation, ProbeProjection,
    RegisteredRuleSpec, RuleEvaluatorPort, RuleMatcherSpec, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE,
};
use maint_win32::filesystem_ntfs::{
    HotspotScanOpts, get_dir_stats_kernel, probe_dir_hotspot_tree, select_adaptive_hotspot_nodes,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Read-only preview returned by MCP `probe_candidate`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpProbePreview {
    pub ok: bool,
    pub mode: String,
    pub evaluation: ProbeEvaluation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_finding_preview: Option<AuditFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autogc_candidate_preview: Option<AutoGcCandidate>,
}

/// Discovered storage-reclaim path suggestion emitted by MCP `discover_autogc_paths` and CLI zone discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredAutoGcSuggestion {
    pub label: String,
    pub scope: String,
    pub path: String,
    pub bytes: u64,
    pub mb: f64,
    pub age_days: f64,
    pub suggested_rule: AutoGcPathRuleSpec,
}

/// Evaluate a declarative [`RegisteredRuleSpec`] with full [`HostRuleEvaluator`] accuracy.
pub fn evaluate_registered_rule_host(
    rule: &RegisteredRuleSpec,
    env: &HostPathEnv,
    policy: &Policy,
    full_scan: bool,
) -> Result<ProbeEvaluation> {
    let eval = HostRuleEvaluator {
        sys_drive_len_probe: true,
        compute_physical: true,
        probe_wof_physical: rule.use_phys && full_scan,
        dedup_hardlinks: true,
        include_total_bytes: false,
    };
    let trie = policy.compiled_protected_trie();
    eval.evaluate_rule(rule.origin.as_ref(), &rule.matcher, env, &|p| {
        trie.contains_or_is_descendant(p)
    })
}

/// Evaluate an arbitrary MCP dry-run probe for either an audit rule or a custom path rule.
pub fn preview_mcp_probe(
    policy: &Policy,
    mode: &str,
    rule_opt: Option<&RegisteredRuleSpec>,
    autogc_opt: Option<&AutoGcPathRuleSpec>,
    ad_hoc_path: Option<&str>,
    ad_hoc_matcher: Option<&RuleMatcherSpec>,
) -> Result<McpProbePreview> {
    let env = build_host_path_env(policy);
    let evaluator = HostRuleEvaluator::default();
    let norm_mode = mode.trim().to_ascii_lowercase();
    let trie = policy.compiled_protected_trie();

    if let Some(ar) = autogc_opt {
        let eval = evaluator.evaluate_rule(Some(&ar.origin), &ar.matcher, &env, &|p| {
            trie.contains_or_is_descendant(p)
        })?;
        let cand = ar.project(
            &eval,
            &AutoGcCandProjCtx {
                allocated_id: format!("PREVIEW-{}", ar.id),
                watermark_ok: true,
                locked: false,
            },
        );
        return Ok(McpProbePreview {
            ok: true,
            mode: "storage_reclaim".to_owned(),
            evaluation: eval,
            audit_finding_preview: None,
            autogc_candidate_preview: Some(cand),
        });
    }

    if let Some(r) = rule_opt {
        let eval = evaluator.evaluate_rule(r.origin.as_ref(), &r.matcher, &env, &|p| {
            trie.contains_or_is_descendant(p)
        })?;
        let finding = r.project(
            &eval,
            &AuditFindingProjCtx {
                cleanable_eff: r.cleanable && eval.matched_physical_bytes > 0 && !eval.is_protected,
                running_lock: false,
                fallback_recycle_root: format!("{}\\$Recycle.Bin", env.system_drive_prefix()),
            },
        );
        return Ok(McpProbePreview {
            ok: true,
            mode: "audit".to_owned(),
            evaluation: eval,
            audit_finding_preview: Some(finding),
            autogc_candidate_preview: None,
        });
    }

    let raw_p = ad_hoc_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "probe_candidate requires `rule`, `autogcRule`, or `path`".to_owned(),
            )
        })?;
    let ori = PathOriginSpec::Absolute {
        path: raw_p.to_owned(),
    };
    let matcher = ad_hoc_matcher.cloned().unwrap_or(RuleMatcherSpec::DirSize);
    let eval = evaluator.evaluate_rule(Some(&ori), &matcher, &env, &|p| {
        trie.contains_or_is_descendant(p)
    })?;
    Ok(McpProbePreview {
        ok: true,
        mode: if norm_mode == "autogc" || norm_mode == "storage_reclaim" {
            "storage_reclaim".to_owned()
        } else {
            "audit".to_owned()
        },
        evaluation: eval,
        audit_finding_preview: None,
        autogc_candidate_preview: None,
    })
}

fn sanitize_id_slug(raw: &str) -> String {
    let mut out = String::from("AG-CUSTOM-");
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if matches!(ch, '-' | '_') {
            out.push(ch);
        }
        if out.len() >= 28 {
            break;
        }
    }
    if out == "AG-CUSTOM-" {
        out.push_str("DIR");
    }
    out
}

fn is_safe_cache_leaf_name(rel_path: &str) -> bool {
    maint_core::config::catalog::is_safe_cache_leaf_segment(rel_path)
}

#[doc(hidden)]
pub fn find_safe_program_cache_subdir(root: &Path, policy: &Policy) -> Option<(PathBuf, u64)> {
    const MIN_CACHE_BYTES: u64 = maint_core::config::catalog::DEFAULT_DORMANT_CACHE_MIN_BYTES;
    let mut best_cache: Option<(PathBuf, u64)> = None;
    for sub in maint_core::config::catalog::DEFAULT_SAFE_PROGRAM_CACHE_SUBDIRS {
        let cand = root.join(sub);
        if cand.is_dir() && !policy.is_protected_path(&cand) {
            let b = get_dir_stats_kernel(&cand, HostRuleEvaluator::default().kernel_opts())
                .physical_bytes;
            if b >= MIN_CACHE_BYTES && best_cache.as_ref().is_none_or(|(_, bb)| b > *bb) {
                best_cache = Some((cand, b));
            }
        }
    }
    if best_cache.is_some() {
        return best_cache;
    }
    let nodes = probe_dir_hotspot_tree(
        root,
        HotspotScanOpts {
            max_hotspot_depth: 4,
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            workers: 2,
            bg_priority: true,
            ..Default::default()
        },
    );
    let drilled = select_adaptive_hotspot_nodes(
        &nodes,
        MIN_CACHE_BYTES,
        8,
        |n| !is_safe_cache_leaf_name(&n.rel_path),
        |n| is_safe_cache_leaf_name(&n.rel_path),
    );
    drilled
        .into_iter()
        .find(|n| is_safe_cache_leaf_name(&n.rel_path) && !policy.is_protected_path(&n.path))
        .map(|n| (n.path, n.physical_bytes))
}

/// Discover unmanaged dormant tool/cache directories suitable for user registration into `policy.registered_autogc_paths`.
/// Never recommends `aged_entries` deletion on `%LOCALAPPDATA%\Programs\<App>` binary roots; instead drills into verified cache subdirs or emits `read_only`.
#[must_use]
pub fn discover_autogc_candidate_paths(
    policy: &Policy,
    limit: usize,
) -> Vec<DiscoveredAutoGcSuggestion> {
    let env = build_host_path_env(policy);
    let mut registered_paths: BTreeSet<String> = BTreeSet::new();
    for ar in &policy.registered_autogc_paths {
        if let Some(p) = resolve_origin_path(&ar.origin, &env) {
            registered_paths.insert(p.to_string_lossy().to_ascii_lowercase());
        }
    }
    let home_dir = env.home().unwrap_or_else(|| Path::new(""));
    let localapp = env
        .user_data()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let appdata = env
        .user_config()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dormant_main_dir = maint_core::resolve_maint_home(None, None).main_dir;
    let dormant = scan_dormant_tools(
        &dormant_main_dir,
        home_dir,
        &localapp,
        &appdata,
        env.dev_workspace(),
        policy,
    );
    let mut out = Vec::new();
    for d in dormant {
        if policy.is_protected_path(&d.path) {
            continue;
        }
        let mut target_path = d.path.clone();
        let mut target_bytes = d.logical_bytes;
        let mut is_uninstall_advisory = d.scope == "Programs";
        if (d.scope == "Programs" || d.scope == "AppData")
            && let Some((cp, cb)) = find_safe_program_cache_subdir(&d.path, policy)
        {
            target_path = cp;
            target_bytes = cb;
            is_uninstall_advisory = false;
        }
        let low = target_path.to_string_lossy().to_ascii_lowercase();
        if registered_paths.contains(&low) {
            continue;
        }
        let leaf = d
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cache");
        let origin = PathOriginSpec::Absolute {
            path: target_path.display().to_string(),
        };
        let (matcher, action_tier, action_kind, title, note, scope_label) = if is_uninstall_advisory
        {
            (
                RuleMatcherSpec::DirSize,
                ACCESS_TIER_READ_ONLY.to_owned(),
                "None".to_owned(),
                format!("Dormant application advisory (read-only): {}", d.label),
                format!(
                    "Detected idle installation directory (idle {:.1} days); verify before uninstalling rather than pruning files directly",
                    d.age_days
                ),
                "ProgramsAdvisory".to_owned(),
            )
        } else {
            (
                RuleMatcherSpec::AgedEntries {
                    min_age_days: 14,
                    exclude_regex: String::new(),
                    stale_swap_vhdx_hours: None,
                },
                ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                "RemovePathsSidecar".to_owned(),
                format!("Discovered aged cache candidate: {}", d.label),
                format!(
                    "Detected idle cache directory (idle {:.1} days); gated for explicit reversible cleanup",
                    d.age_days
                ),
                d.scope.to_owned(),
            )
        };
        let suggested_rule = AutoGcPathRuleSpec {
            id: sanitize_id_slug(leaf),
            zone_id: if d.scope == "DevDrive" {
                ZONE_DEV_DRIVE.to_owned()
            } else {
                ZONE_CACHES_BLINDSPOT.to_owned()
            },
            category: "CustomStorageReclaim".to_owned(),
            title,
            origin,
            matcher,
            action_tier,
            action_kind,
            safe_auto: false,
            min_reclaim_mb: 32,
            trigger_watermark: "YELLOW".to_owned(),
            lock_procs: Vec::new(),
            wof_compress_only: false,
            min_age_days: None,
            deferred_trigger: String::new(),
            exit_debounce_sec: None,
            deferred_ttl_hours: None,
            deferred_cooldown_hours: None,
            note,
            enabled: true,
        };
        out.push(DiscoveredAutoGcSuggestion {
            label: d.label,
            scope: scope_label,
            path: target_path.display().to_string(),
            bytes: target_bytes,
            mb: round_n(target_bytes as f64 / 1_048_576.0, 1),
            age_days: d.age_days,
            suggested_rule,
        });
        if out.len() >= limit.clamp(1, 50) {
            break;
        }
    }
    if out.len() < limit.clamp(1, 50) {
        let min_days = policy.autogc.resolved_dormant_min_age_days();
        let min_bytes = policy.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
        let (eco_hits, _) = crate::autogc_scan::evaluate_ecosystem_artifacts(
            policy, home_dir, min_days, min_bytes, true,
        );
        for h in eco_hits {
            let low = h.path.to_string_lossy().to_ascii_lowercase();
            if registered_paths.contains(&low)
                || out
                    .iter()
                    .any(|s| s.path.eq_ignore_ascii_case(&h.path.display().to_string()))
            {
                continue;
            }
            let slug = sanitize_id_slug(&format!("{}_{}", h.ecosystem, h.pkg_name));
            let is_rust_target = h.ecosystem == "rust-target";
            let suggested_rule = AutoGcPathRuleSpec {
                id: slug,
                zone_id: ZONE_DEV_DRIVE.to_owned(),
                category: if is_rust_target {
                    "IncrementalPrune".to_owned()
                } else {
                    "DormantProjectArtifact".to_owned()
                },
                title: format!("{} dormant build artifact ({})", h.ecosystem, h.pkg_name),
                origin: PathOriginSpec::Absolute {
                    path: h.path.display().to_string(),
                },
                matcher: RuleMatcherSpec::DirSize,
                action_tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                action_kind: if is_rust_target {
                    "CargoSweep".to_owned()
                } else {
                    "RemoveDir".to_owned()
                },
                safe_auto: h.safe_auto,
                min_reclaim_mb: (h.effective_reclaimable_bytes / 1_048_576).max(32),
                trigger_watermark: "YELLOW".to_owned(),
                lock_procs: Vec::new(),
                wof_compress_only: false,
                min_age_days: Some(min_days.round().max(1.0) as u32),
                deferred_trigger: String::new(),
                exit_debounce_sec: None,
                deferred_ttl_hours: None,
                deferred_cooldown_hours: None,
                note: h.reason,
                enabled: true,
            };
            out.push(DiscoveredAutoGcSuggestion {
                label: format!("{} ({})", h.pkg_name, h.ecosystem),
                scope: "CodeRootArtifact".to_owned(),
                path: h.path.display().to_string(),
                bytes: h.effective_reclaimable_bytes,
                mb: round_n(h.effective_reclaimable_bytes as f64 / 1_048_576.0, 1),
                age_days: (h.age_days * 10.0).round() / 10.0,
                suggested_rule,
            });
            if out.len() >= limit.clamp(1, 50) {
                break;
            }
        }
    }
    out
}
