//! Bounded, atomic, symlink-safe deferred AutoGC trigger queue (`state/deferred-gc-queue.json`).

#[cfg(all(windows, feature = "full-scanners"))]
use crate::autogc::AutoGcCandidate;
use maint_core::OutPaths;
#[cfg(all(windows, feature = "full-scanners"))]
use maint_core::UtcTimestamp;
use maint_core::config::catalog::FILE_DEFERRED_GC_QUEUE_JSON;
use maint_core::config::{DeferredTriggerMode, Policy};
use maint_core::error::Result;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFERRED_QUEUE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeferredGcEntry {
    pub rule_id: String,
    pub trigger_mode: DeferredTriggerMode,
    pub lock_procs: Vec<String>,
    pub requires_elevation: bool,
    pub queued_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub debounce_sec: u64,
    pub cooldown_hours: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeferredGcQueueDoc {
    pub schema_version: u32,
    pub items: Vec<DeferredGcEntry>,
    #[serde(default)]
    pub last_triggered_by_rule: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default)]
pub struct DeferredHostSnapshot {
    pub running_procs_lower: BTreeSet<String>,
    pub on_ac_power: bool,
    pub power_saver: bool,
    pub foreground_fullscreen: bool,
    pub user_idle_sec: u64,
    pub uptime_sec: u64,
    pub wsl_running: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeferredEvalOutcome {
    pub to_execute: Vec<String>,
    pub plan_ready_elevated: Vec<String>,
    pub cleared_lock_rule_ids: Vec<String>,
    pub expired_removed: usize,
    pub invalid_removed: usize,
    pub queue_changed: bool,
}

#[must_use]
pub fn deferred_queue_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir)
        .state_dir()
        .join(FILE_DEFERRED_GC_QUEUE_JSON)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        maint_win32::metadata_is_reparse_or_symlink(meta)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[must_use]
pub fn load_deferred_queue(out_dir: &Path) -> DeferredGcQueueDoc {
    let p = deferred_queue_path(out_dir);
    if let Ok(meta) = fs::symlink_metadata(&p)
        && (!meta.is_file() || is_symlink_or_reparse(&meta))
    {
        return DeferredGcQueueDoc::default();
    }
    read_json_no_bom::<DeferredGcQueueDoc>(&p).unwrap_or_default()
}

pub fn save_deferred_queue(out_dir: &Path, doc: &DeferredGcQueueDoc) -> Result<()> {
    let p = deferred_queue_path(out_dir);
    if let Ok(meta) = fs::symlink_metadata(&p)
        && (!meta.is_file() || is_symlink_or_reparse(&meta))
    {
        return Err(maint_core::MaintError::ProtectedPath {
            path: format!("refusing symlink/reparse deferred queue: {}", p.display()),
        });
    }
    if let Some(par) = p.parent() {
        fs::create_dir_all(par)?;
    }
    let mut normalized = doc.clone();
    normalized.schema_version = DEFERRED_QUEUE_SCHEMA_VERSION;
    write_atomic_utf8(
        &p,
        &format!("{}\n", maint_core::to_pretty_json(&normalized)?),
    )
}

fn rule_requires_elevation(action_tier: &str, action_kind: &str) -> bool {
    action_tier == maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM
        || action_tier == maint_core::config::catalog::ACCESS_TIER_ELEVATED_BATCH
        || action_kind == maint_core::config::catalog::ACTION_KIND_VHDX_COMPACT
}

/// Inspect candidates from an AutoGC pass and enqueue locked/offline rule entries when opted in.
/// Strict zero-side-effect invariant: `dry_run = true` returns preview IDs without touching disk.
#[cfg(all(windows, feature = "full-scanners"))]
pub fn collect_or_enqueue_deferred_rules(
    out_dir: &Path,
    policy: &Policy,
    candidates: &[AutoGcCandidate],
    dry_run: bool,
) -> Vec<String> {
    let cfg = &policy.autogc.deferred_gc;
    if !cfg.enabled || policy.registered_autogc_paths.is_empty() {
        return Vec::new();
    }
    let now_epoch = UtcTimestamp::now().timestamp();
    let max_items = cfg.resolved_max_queue_items();
    let mut doc = load_deferred_queue(out_dir);
    let mut queued_ids = Vec::new();
    let mut changed = false;

    let before_len = doc.items.len();
    doc.items.retain(|it| it.expires_at_epoch > now_epoch);
    if doc.items.len() != before_len {
        changed = true;
    }

    for cand in candidates {
        if cand.executed || (!cand.locked && cand.safe_auto) {
            continue;
        }
        let Some(rule_id) = cand
            .action_meta
            .get("customRuleId")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let Some(rule) = policy
            .registered_autogc_paths
            .iter()
            .find(|r| r.enabled && r.id.eq_ignore_ascii_case(rule_id))
        else {
            continue;
        };
        let Some(mode) = DeferredTriggerMode::parse_str(&rule.deferred_trigger) else {
            continue;
        };
        if mode == DeferredTriggerMode::None {
            continue;
        }
        let req_elev = rule_requires_elevation(&rule.action_tier, &rule.action_kind);
        // Only enqueue `safe_auto` user-scope rules or explicitly elevated offline maintenance rules.
        if !rule.safe_auto && !req_elev {
            continue;
        }
        let ttl_h = rule
            .deferred_ttl_hours
            .unwrap_or_else(|| cfg.resolved_default_ttl_hours())
            .clamp(1, maint_core::config::MAX_DEFERRED_TTL_HOURS);
        let debounce_s = rule
            .exit_debounce_sec
            .unwrap_or_else(|| cfg.resolved_default_debounce_sec())
            .min(maint_core::config::MAX_DEFERRED_DEBOUNCE_SEC);
        let cooldown_h = rule
            .deferred_cooldown_hours
            .unwrap_or_else(|| cfg.resolved_default_cooldown_hours())
            .min(maint_core::config::MAX_DEFERRED_COOLDOWN_HOURS);
        let entry = DeferredGcEntry {
            rule_id: rule.id.clone(),
            trigger_mode: mode,
            lock_procs: rule
                .lock_procs
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            requires_elevation: req_elev,
            queued_at_epoch: now_epoch,
            expires_at_epoch: now_epoch.saturating_add((ttl_h as i64).saturating_mul(3600)),
            debounce_sec: debounce_s,
            cooldown_hours: cooldown_h,
        };
        if !queued_ids
            .iter()
            .any(|s: &String| s.eq_ignore_ascii_case(&rule.id))
        {
            queued_ids.push(rule.id.clone());
        }
        if let Some(pos) = doc
            .items
            .iter()
            .position(|it| it.rule_id.eq_ignore_ascii_case(&rule.id))
        {
            if doc.items[pos].trigger_mode != entry.trigger_mode
                || doc.items[pos].lock_procs != entry.lock_procs
                || doc.items[pos].requires_elevation != entry.requires_elevation
                || doc.items[pos].debounce_sec != entry.debounce_sec
                || doc.items[pos].cooldown_hours != entry.cooldown_hours
            {
                doc.items[pos] = entry;
                changed = true;
            }
        } else {
            doc.items.push(entry);
            changed = true;
        }
    }

    if doc.items.len() > max_items {
        doc.items.sort_by(|a, b| {
            a.expires_at_epoch
                .cmp(&b.expires_at_epoch)
                .then_with(|| a.queued_at_epoch.cmp(&b.queued_at_epoch))
        });
        let drop_n = doc.items.len() - max_items;
        doc.items.drain(0..drop_n);
        changed = true;
    }

    if !dry_run && changed {
        let _ = save_deferred_queue(out_dir, &doc);
    }
    queued_ids
}

/// Pure evaluator used by `maintd-user` and unit tests to decide which deferred queue entries
/// are eligible to run without ever killing processes or escalating privileges unattended.
#[must_use]
pub fn evaluate_due_deferred_entries(
    doc: &mut DeferredGcQueueDoc,
    policy: &Policy,
    snap: &DeferredHostSnapshot,
    lock_gone_elapsed_sec: &BTreeMap<String, u64>,
    now_epoch: i64,
) -> DeferredEvalOutcome {
    let mut out = DeferredEvalOutcome::default();
    let cfg = &policy.autogc.deferred_gc;
    let mut retained = Vec::with_capacity(doc.items.len());
    for item in std::mem::take(&mut doc.items) {
        if item.expires_at_epoch <= now_epoch {
            out.expired_removed += 1;
            out.queue_changed = true;
            continue;
        }
        let Some(rule) = policy
            .registered_autogc_paths
            .iter()
            .find(|r| r.enabled && r.id.eq_ignore_ascii_case(&item.rule_id))
        else {
            out.invalid_removed += 1;
            out.queue_changed = true;
            continue;
        };
        let Some(cur_mode) = DeferredTriggerMode::parse_str(&rule.deferred_trigger) else {
            out.invalid_removed += 1;
            out.queue_changed = true;
            continue;
        };
        if cur_mode == DeferredTriggerMode::None {
            out.invalid_removed += 1;
            out.queue_changed = true;
            continue;
        }
        let req_elev = rule_requires_elevation(&rule.action_tier, &rule.action_kind);
        if !rule.safe_auto && !req_elev {
            out.invalid_removed += 1;
            out.queue_changed = true;
            continue;
        }
        if let Some(&last_ts) = doc.last_triggered_by_rule.get(&item.rule_id) {
            let cool_secs = (item.cooldown_hours as i64).saturating_mul(3600);
            if now_epoch.saturating_sub(last_ts) < cool_secs {
                retained.push(item);
                continue;
            }
        }
        let procs_clear = item
            .lock_procs
            .iter()
            .all(|lp| !snap.running_procs_lower.contains(lp));
        let offline_ok = !req_elev || !snap.wsl_running;
        if procs_clear && offline_ok {
            out.cleared_lock_rule_ids.push(item.rule_id.clone());
        }
        let ready = match cur_mode {
            DeferredTriggerMode::None => false,
            DeferredTriggerMode::OnProcessExit => {
                let waited = lock_gone_elapsed_sec
                    .get(&item.rule_id)
                    .copied()
                    .unwrap_or(0);
                procs_clear && offline_ok && waited >= item.debounce_sec
            }
            DeferredTriggerMode::OnIdleWindow => {
                procs_clear
                    && offline_ok
                    && snap.on_ac_power
                    && !snap.power_saver
                    && !snap.foreground_fullscreen
                    && snap.user_idle_sec >= cfg.idle_min_sec
            }
            DeferredTriggerMode::OnBootQuiet => {
                procs_clear
                    && offline_ok
                    && snap.uptime_sec >= cfg.boot_quiet_min_sec
                    && snap.uptime_sec <= cfg.boot_quiet_max_uptime_sec
            }
        };
        if ready {
            if req_elev {
                out.plan_ready_elevated.push(item.rule_id.clone());
            } else {
                out.to_execute.push(item.rule_id.clone());
            }
        }
        retained.push(item);
    }
    doc.items = retained;
    out
}

pub fn record_deferred_trigger(
    out_dir: &Path,
    rule_id: &str,
    remove_entry: bool,
    now_epoch: i64,
) -> Result<()> {
    let mut doc = load_deferred_queue(out_dir);
    doc.last_triggered_by_rule
        .insert(rule_id.to_owned(), now_epoch);
    if remove_entry {
        doc.items
            .retain(|it| !it.rule_id.eq_ignore_ascii_case(rule_id));
    }
    save_deferred_queue(out_dir, &doc)
}
