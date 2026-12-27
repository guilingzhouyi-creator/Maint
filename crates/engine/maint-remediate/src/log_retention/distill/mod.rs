mod bundle;

use bundle::{
    BundleEmitCtx, BundleIndexWriteCtx, emit_incident_bundles, prune_bundles_and_write_indices,
};
use maint_core::UtcTimestamp;
use maint_core::config::expand_env_vars;
use maint_core::error::Result;
use maint_core::logging::get_line_utc;
use maint_core::redaction::{anomaly_domain, anomaly_signature, redact_text};
use maint_core::sync::named_mutex_key;
use maint_core::with_named_lock;
use maint_observe::logs::tail_reader::{compile_opt_regex, load_spike_rows, resolve_log_dirs};
use maint_observe::logs::types::{
    DayOriginGroup, DistillFileCursor, DistillIndex, DistillStatsEntry, DistillSummary,
    IncidentMeta, IncidentsIndex, SigAgg,
};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default)]
#[serde(default)]
struct DistillLogLine<'a> {
    #[serde(borrow)]
    component: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "opId")]
    op_id: Option<Cow<'a, str>>,
}

/// Deduplicated ±N-day anomaly distill engine matching `Invoke-MaintLogDistill` (v4).
pub fn invoke_maint_log_distill(
    out_dir: Option<&Path>,
    main_dir: &Path,
    skip_external: bool,
) -> Result<DistillSummary> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    if !cfg.distill.enabled {
        return Ok(DistillSummary {
            bundles_created: 0,
            anomalies_seen: 0,
            skipped_existing: 0,
            structured_index: String::new(),
        });
    }

    let (log_dir, rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    if !inc_dir.exists() {
        std::fs::create_dir_all(&inc_dir)?;
    }

    let idx_path = inc_dir.join(maint_core::config::catalog::FILE_DISTILL_INDEX_JSON);
    let s_idx_path = inc_dir.join(maint_core::config::catalog::FILE_INCIDENTS_INDEX_JSON);
    let adj_days = cfg.distill.adjacent_days;
    let Some(anom_rx) = compile_opt_regex(&cfg.distill.anomaly_regex) else {
        return Ok(DistillSummary {
            bundles_created: 0,
            anomalies_seen: 0,
            skipped_existing: 0,
            structured_index: s_idx_path.display().to_string(),
        });
    };
    let ign_rx = compile_opt_regex(&cfg.distill.ignore_line_regex);
    let max_bytes = cfg.distill.max_bundle_bytes.max(4096);

    let mut created = 0usize;
    let mut seen = 0usize;
    let mut skipped = 0usize;

    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_LOG_DISTILL);
    with_named_lock(&mtx_name, 1500, || {
        let mut seen_keys: maint_core::FastHashSet<String> = maint_core::FastHashSet::default();
        let mut seen_stats: maint_core::FastHashMap<String, DistillStatsEntry> =
            maint_core::FastHashMap::default();
        let prev_idx = maint_core::sync::read_json_no_bom::<DistillIndex>(&idx_path).ok();
        if let Some(ref parsed) = prev_idx {
            for k in &parsed.extracted_days {
                seen_keys.insert(k.to_ascii_lowercase());
            }
            for (k, v) in &parsed.extracted_stats {
                seen_stats.insert(k.to_ascii_lowercase(), v.clone());
            }
        }

        let mut inc_meta_map: BTreeMap<String, IncidentMeta> = BTreeMap::new();
        let prev_s_idx = maint_core::sync::read_json_no_bom::<IncidentsIndex>(&s_idx_path).ok();
        if let Some(ref parsed) = prev_s_idx {
            for im in &parsed.incidents {
                if !im.id.is_empty() {
                    inc_meta_map.insert(im.id.to_ascii_lowercase(), im.clone());
                }
            }
        }

        let mut scan_files: Vec<(PathBuf, String)> = Vec::new();
        let mut root_log_entries: Vec<(UtcTimestamp, PathBuf, String)> = Vec::new();
        let has_central_jsonl = log_dir.join(&cfg.central_jsonl).is_file();
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "log" | "jsonl" | "gz")
                    && !name.starts_with("boot-opt-backup-")
                    && !matches!(
                        name,
                        "maintenance.log"
                            | "audit.log"
                            | "boot-snapshots.jsonl"
                            | "resource-spikes.jsonl"
                    )
                    && let Ok(mt) = ent.metadata().and_then(|m| m.modified())
                {
                    root_log_entries.push((UtcTimestamp::from(mt), p.clone(), name.to_owned()));
                }
                if !matches!(ext, "log" | "jsonl") {
                    continue;
                }
                if name == "boot-snapshots.jsonl" || name == "resource-spikes.jsonl" {
                    continue;
                }
                if has_central_jsonl
                    && (name.eq_ignore_ascii_case(&cfg.central_text)
                        || name.eq_ignore_ascii_case("audit.log"))
                {
                    continue;
                }
                scan_files.push((p, "Maint".to_owned()));
            }
        }

        if !skip_external {
            for ext_raw in &cfg.distill.external_read_only_sources {
                let ep = PathBuf::from(expand_env_vars(ext_raw.path()));
                if ep.is_file() {
                    let orig = ext_raw.origin().map(str::to_owned).unwrap_or_else(|| {
                        ep.parent()
                            .and_then(|d| d.file_name())
                            .and_then(|s| s.to_str())
                            .unwrap_or("external")
                            .to_owned()
                    });
                    scan_files.push((ep, orig));
                }
            }
        }

        let mut anoms_by_day: BTreeMap<String, DayOriginGroup> = BTreeMap::new();
        let mut next_cursors: BTreeMap<String, DistillFileCursor> = BTreeMap::new();

        for (fpath, origin) in &scan_files {
            let Ok(meta) = std::fs::metadata(fpath) else {
                continue;
            };
            let file_len = meta.len();
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let cursor_key = maint_core::config::normalize_win_path(fpath).to_ascii_lowercase();
            if let Some(prev_c) = prev_idx
                .as_ref()
                .and_then(|p| p.file_cursors.get(&cursor_key))
                && prev_c.len == file_len
                && prev_c.mtime_ns == mtime_ns
                && prev_c.days_seen.iter().all(|dk| seen_keys.contains(dk))
            {
                next_cursors.insert(cursor_key, prev_c.clone());
                continue;
            }
            let fallback_utc: UtcTimestamp = meta
                .modified()
                .map(UtcTimestamp::from)
                .unwrap_or_else(|_| UtcTimestamp::now());
            let Ok(f) = File::open(fpath) else {
                continue;
            };
            let fname = fpath.file_name().and_then(|s| s.to_str()).unwrap_or("log");
            let mut file_days_seen: BTreeSet<String> = BTreeSet::new();
            let _ = maint_core::for_each_line_memchr(f, |idx, raw_line| {
                if raw_line.len() < 4 {
                    return;
                }
                let ln = String::from_utf8_lossy(raw_line);
                if let Some(irx) = &ign_rx
                    && irx.is_match(&ln)
                {
                    return;
                }
                if !anom_rx.is_match(&ln) {
                    return;
                }
                seen += 1;
                let utc = get_line_utc(&ln, fallback_utc);
                let day_str = utc.to_ymd();
                let day_key = format!("{day_str}|{origin}");
                file_days_seen.insert(day_key.to_ascii_lowercase());
                let day_utc = utc.date_utc().to_utc_midnight();

                let grp = anoms_by_day
                    .entry(day_key)
                    .or_insert_with(|| DayOriginGroup {
                        day_utc,
                        day_str: day_str.clone(),
                        origin: origin.clone(),
                        sig_map: maint_core::FastHashMap::default(),
                        domains: BTreeSet::new(),
                        raw_hits: 0,
                    });
                grp.raw_hits += 1;

                let mut comp = origin.as_str();
                let mut op_id_val = String::new();
                let trimmed = ln.trim_start();
                let parsed_json = if trimmed.starts_with('{') {
                    maint_core::from_json_bytes::<DistillLogLine<'_>>(trimmed.as_bytes()).ok()
                } else {
                    None
                };
                if let Some(ref jo) = parsed_json {
                    if let Some(c) = jo.component.as_deref().filter(|s| !s.is_empty()) {
                        comp = c;
                    }
                    if let Some(oid) = jo.op_id.as_deref() {
                        op_id_val = oid.to_owned();
                    }
                }
                let dom = anomaly_domain(comp, &ln).to_owned();
                grp.domains.insert(dom.clone());
                let sig = anomaly_signature(&ln);
                let sample_ln = format!("[{fname}:L{}] {}", idx + 1, redact_text(&ln));

                let agg = grp.sig_map.entry(sig.clone()).or_insert_with(|| SigAgg {
                    signature: sig,
                    domain: dom,
                    count: 0,
                    first_utc: utc,
                    last_utc: utc,
                    op_ids: BTreeSet::new(),
                    sample: sample_ln.clone(),
                });
                agg.count += 1;
                if utc < agg.first_utc {
                    agg.first_utc = utc;
                }
                if utc > agg.last_utc {
                    agg.last_utc = utc;
                    agg.sample = sample_ln;
                }
                if !op_id_val.is_empty() {
                    agg.op_ids.insert(op_id_val);
                }
            });
            next_cursors.insert(
                cursor_key,
                DistillFileCursor {
                    len: file_len,
                    mtime_ns,
                    days_seen: file_days_seen.into_iter().collect(),
                },
            );
        }

        let spike_rows = if anoms_by_day.is_empty() {
            Vec::new()
        } else {
            let mut rows = load_spike_rows(&log_dir);
            rows.sort_by_key(|sp| sp.utc);
            rows
        };

        let mut win_log_candidates: Vec<(UtcTimestamp, PathBuf)> = root_log_entries
            .into_iter()
            .map(|(mt, p, _)| (mt, p))
            .collect();
        let arch_dir = log_dir.join(maint_core::config::catalog::DIR_ARCHIVE);
        if let Ok(rd) = std::fs::read_dir(&arch_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(ext, "log" | "jsonl" | "gz")
                    || name.starts_with("boot-opt-backup-")
                    || matches!(
                        name,
                        "maintenance.log"
                            | "audit.log"
                            | "boot-snapshots.jsonl"
                            | "resource-spikes.jsonl"
                    )
                {
                    continue;
                }
                if let Ok(mt) = ent.metadata().and_then(|m| m.modified()) {
                    win_log_candidates.push((UtcTimestamp::from(mt), p));
                }
            }
        }
        win_log_candidates.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        let mut win_extra_candidates: Vec<(UtcTimestamp, PathBuf)> = Vec::new();
        for rep_name in ["audit-latest.md", "autogc-latest.md"] {
            let rp = rep_dir.join(rep_name);
            if let Ok(mt) = std::fs::metadata(&rp).and_then(|m| m.modified()) {
                win_extra_candidates.push((UtcTimestamp::from(mt), rp));
            }
        }
        if !skip_external {
            for ext_raw in &cfg.distill.external_read_only_sources {
                let ep = PathBuf::from(expand_env_vars(ext_raw.path()));
                if let Ok(mt) = std::fs::metadata(&ep).and_then(|m| m.modified()) {
                    win_extra_candidates.push((UtcTimestamp::from(mt), ep));
                }
            }
        }

        let (c_inc, s_inc) = emit_incident_bundles(
            &BundleEmitCtx {
                cfg: &cfg,
                inc_dir: &inc_dir,
                adj_days,
                max_bytes,
                spike_rows: &spike_rows,
                win_log_candidates: &win_log_candidates,
                win_extra_candidates: &win_extra_candidates,
            },
            &anoms_by_day,
            &mut seen_keys,
            &mut seen_stats,
            &mut inc_meta_map,
        )?;
        created += c_inc;
        skipped += s_inc;

        prune_bundles_and_write_indices(BundleIndexWriteCtx {
            cfg: &cfg,
            inc_dir: &inc_dir,
            idx_path: &idx_path,
            s_idx_path: &s_idx_path,
            prev_idx: prev_idx.as_ref(),
            prev_s_idx: prev_s_idx.as_ref(),
            seen_keys,
            seen_stats,
            next_cursors,
            inc_meta_map,
        })?;

        Ok(())
    })?;

    // Outbound CloudEvents HTTP push / DLQ moved out of `maint-observe` into `maint-bus` (Wave 2).
    let _ = (created, seen, out_dir, main_dir);

    Ok(DistillSummary {
        bundles_created: created,
        anomalies_seen: seen,
        skipped_existing: skipped,
        structured_index: s_idx_path.display().to_string(),
    })
}
