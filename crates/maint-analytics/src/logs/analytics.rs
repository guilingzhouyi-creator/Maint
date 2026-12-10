use super::helpers::{compile_opt_regex, load_spike_rows, read_tail_lines, resolve_log_dirs};
use super::types::{
    ClusterAccum, CorrelatedSpikeSummary, DomainCount, ExtAnomaly, IncidentsIndex,
    LastByComponentEntry, LogAnalyticsReport, LogCluster, LogFilterOpts, LogHealthSnapshot,
    OpTraceEntry, RecentWarnErr,
};
use crate::shared::{val_f64, val_str_arr};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::expand_env_vars;
use maint_core::error::Result;
use maint_core::logging::{
    for_each_any_log_line, get_line_utc, log_metrics_snapshot, parse_utc_datetime as parse_utc_flex,
};
use maint_core::math::round_n;
use maint_core::redaction::{
    anomaly_domain, anomaly_signature, domain_hint_cmd, event_signature, redact_text_cow, sha1_hex8,
};
use maint_core::{FastHashMap, StringInterner, SymId};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default)]
#[serde(default)]
struct MaintLogRow<'a> {
    ts: Option<&'a str>,
    #[serde(rename = "opId")]
    op_id: Option<&'a str>,
    #[serde(rename = "traceId")]
    trace_id: Option<&'a str>,
    #[serde(rename = "parentOpId")]
    parent_op_id: Option<&'a str>,
    level: Option<&'a str>,
    component: Option<&'a str>,
    event: Option<&'a str>,
    domain: Option<&'a str>,
    #[serde(rename = "sourceScope")]
    source_scope: Option<&'a str>,
    outcome: Option<&'a str>,
    #[serde(rename = "durationMs")]
    duration_ms: Option<u64>,
    #[serde(rename = "sigId")]
    sig_id: Option<&'a str>,
    #[serde(rename = "hintCmd")]
    hint_cmd: Option<&'a str>,
    #[serde(rename = "suppressedCount")]
    suppressed_count: Option<u64>,
    message: Option<&'a str>,
}

/// Compute disk usage, budget ratio, pending compression shards, and live runtime counters for `logs/`.
#[must_use]
pub fn build_log_health_snapshot(out_dir: Option<&Path>, main_dir: &Path) -> LogHealthSnapshot {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, _rep_dir, _inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let mut total_bytes = 0u64;
    let mut pending_files = 0usize;
    let mut central_jsonl_bytes = 0u64;
    let jsonl_p = log_dir.join(&cfg.central_jsonl);
    if let Ok(meta) = std::fs::metadata(&jsonl_p) {
        central_jsonl_bytes = meta.len();
    }
    for dir in [
        log_dir.clone(),
        log_dir.join(maint_core::config::catalog::DIR_ARCHIVE),
    ] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                if let Ok(md) = ent.metadata() {
                    total_bytes = total_bytes.saturating_add(md.len());
                }
                if p.extension().is_some_and(|e| e == "pending") {
                    pending_files += 1;
                }
            }
        }
    }
    let total_mb = round_n(total_bytes as f64 / (1024.0 * 1024.0), 2);
    let mut third_party_bytes = 0u64;
    let mut third_party_files = 0usize;
    let sep = cfg.third_party.separate_dir.trim();
    if !sep.is_empty() && !sep.contains("..") && !sep.contains(['/', '\\']) {
        let tp_dir = log_dir.join(sep);
        if let Ok(rd) = std::fs::read_dir(&tp_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    third_party_files += 1;
                    if let Ok(md) = ent.metadata() {
                        third_party_bytes = third_party_bytes.saturating_add(md.len());
                    }
                }
            }
        }
    }
    let tp_mb = round_n(third_party_bytes as f64 / (1024.0 * 1024.0), 2);
    let budget_mb = cfg.lifecycle.max_total_storage_mb;
    let budget_pct = if budget_mb > 0.0 {
        round_n((total_mb / budget_mb) * 100.0, 1)
    } else {
        0.0
    };
    LogHealthSnapshot {
        total_storage_mb: total_mb,
        budget_mb,
        budget_used_pct: budget_pct,
        central_jsonl_bytes,
        pending_compress_files: pending_files,
        third_party_storage_mb: tp_mb,
        third_party_log_files: third_party_files,
        runtime_metrics: log_metrics_snapshot(),
    }
}

/// Structured log clustering, external anomaly scanner & spike correlation (`Get-MaintLogAnalytics` v4).
pub fn get_maint_log_analytics(
    out_dir: Option<&Path>,
    main_dir: &Path,
    opts: &LogFilterOpts,
) -> Result<LogAnalyticsReport> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, _rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let s_idx_path = inc_dir.join(maint_core::config::catalog::FILE_INCIDENTS_INDEX_JSON);

    let hours = if opts.hours <= 0 { 24 } else { opts.hours };
    let cutoff_utc = Utc::now() - Duration::hours(hours);

    let mut arena = StringInterner::with_capacity(64, 4096);
    let mut by_level_id: FastHashMap<SymId, usize> = FastHashMap::default();
    for init_lv in ["ERROR", "INFO", "WARN"] {
        by_level_id.insert(arena.intern(init_lv), 0);
    }
    let mut by_comp_id: FastHashMap<SymId, usize> = FastHashMap::default();
    let mut by_dom_id: FastHashMap<SymId, DomainCount> = FastHashMap::default();
    let mut by_scope_id: FastHashMap<SymId, usize> = FastHashMap::default();
    for init_sc in ["core", "third_party"] {
        by_scope_id.insert(arena.intern(init_sc), 0);
    }
    struct LastCompSlot {
        ts_ms: i64,
        event: SymId,
        level: SymId,
        domain: SymId,
        op_id: String,
        source_scope: SymId,
        msg: String,
    }
    let mut last_by_comp_id: FastHashMap<SymId, LastCompSlot> = FastHashMap::default();
    let scope_filter = opts
        .source_scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_ascii_lowercase);
    let mut warn_err: maint_core::BoundedRing<RecentWarnErr, 25> = maint_core::BoundedRing::new();
    let mut cluster_map: maint_core::FastHashMap<String, ClusterAccum> = Default::default();
    let mut op_trace_list: Vec<OpTraceEntry> = Vec::new();
    let mut matched_lines = 0usize;

    let j_base = Path::new(&cfg.central_jsonl)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("maintenance");
    let j_ext = Path::new(&cfg.central_jsonl)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{s}"))
        .unwrap_or_default();
    let rot_rx_str = format!(
        r"^{}(?:\.\d{{8}}[-T]\d{{6}}(?:-\d+)?Z?{}|-\d{{8}}[-T]\d{{6}}(?:-\d+)?Z?(?:\.log|{}))\.gz$",
        regex::escape(j_base),
        regex::escape(&j_ext),
        regex::escape(&j_ext),
    );
    let mut sources: Vec<PathBuf> = Vec::new();
    if let Ok(rot_rx) = maint_core::global_regex_pool().get_or_compile(&rot_rx_str) {
        let mut arch_hits: Vec<(DateTime<Utc>, PathBuf)> = Vec::new();
        for scan_dir in [
            &log_dir,
            &log_dir.join(maint_core::config::catalog::DIR_ARCHIVE),
        ] {
            let Ok(rd) = std::fs::read_dir(scan_dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let Some(nm) = p.file_name().map(|s| s.to_string_lossy().into_owned()) else {
                    continue;
                };
                if !rot_rx.is_match(&nm) {
                    continue;
                }
                let mt = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                if !opts.op_id.is_empty() || !opts.trace_id.is_empty() || mt >= cutoff_utc {
                    arch_hits.push((mt, p));
                }
            }
        }
        let max_arch = if opts.op_id.is_empty() && opts.trace_id.is_empty() {
            6
        } else {
            16
        };
        let mut arch =
            maint_core::select_top_k_unstable_by(arch_hits, max_arch, |a, b| b.0.cmp(&a.0));
        arch.sort_by_key(|a| a.0);
        sources.extend(arch.into_iter().map(|(_, p)| p));
    }
    if jsonl_path.is_file() {
        sources.push(jsonl_path);
    }

    let lv_filters: maint_core::FastHashSet<String> =
        opts.levels.iter().map(|s| s.to_ascii_uppercase()).collect();
    let cp_filters: maint_core::FastHashSet<String> = opts.components.iter().cloned().collect();
    let dm_filters: maint_core::FastHashSet<String> = opts
        .domains
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    for src in sources {
        let src_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("maintenance.jsonl")
            .to_owned();
        let _ = for_each_any_log_line(&src, |ln| {
            if ln.trim().is_empty() {
                return;
            }
            let Ok(row) = serde_json::from_str::<MaintLogRow<'_>>(ln) else {
                return;
            };
            let oid = row.op_id.unwrap_or("");
            let tid = row.trace_id.unwrap_or("");
            if !opts.op_id.is_empty() && oid != opts.op_id {
                return;
            }
            if !opts.trace_id.is_empty() && tid != opts.trace_id {
                return;
            }
            let lu = row
                .ts
                .and_then(parse_utc_flex)
                .unwrap_or_else(|| get_line_utc(ln, Utc::now()));
            let explicit_corr = (!opts.op_id.is_empty() && oid == opts.op_id)
                || (!opts.trace_id.is_empty() && tid == opts.trace_id);
            if lu < cutoff_utc && !explicit_corr {
                return;
            }
            let lv = row.level.unwrap_or("");
            let cp = row.component.unwrap_or("");
            let ev = row.event.unwrap_or("");
            let msg_raw = row.message.unwrap_or("");
            if !lv_filters.is_empty() && !lv_filters.contains(&lv.to_ascii_uppercase()) {
                return;
            }
            if !cp_filters.is_empty() && !cp_filters.contains(cp) {
                return;
            }
            let red_msg_cow = redact_text_cow(msg_raw);
            let dom: std::borrow::Cow<'_, str> = match row.domain.filter(|s| !s.is_empty()) {
                Some(d) => std::borrow::Cow::Borrowed(d),
                None => std::borrow::Cow::Borrowed(anomaly_domain(cp, red_msg_cow.as_ref())),
            };
            if !dm_filters.is_empty() && !dm_filters.contains(&dom.to_ascii_uppercase()) {
                return;
            }
            let src_scope = row
                .source_scope
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| maint_core::logging::component_source_scope(cp, Some(&dom)));
            if let Some(ref sf) = scope_filter {
                if !src_scope.eq_ignore_ascii_case(sf) {
                    return;
                }
            }

            matched_lines += 1;
            let lv_id = arena.intern(lv);
            let cp_id = arena.intern(cp);
            let ev_id = arena.intern(ev);
            let dom_id = arena.intern(dom.as_ref());
            let sc_id = arena.intern(src_scope);

            *by_level_id.entry(lv_id).or_insert(0) += 1;
            *by_comp_id.entry(cp_id).or_insert(0) += 1;
            *by_scope_id.entry(sc_id).or_insert(0) += 1;
            let dc = by_dom_id.entry(dom_id).or_insert(DomainCount {
                total: 0,
                warn_error: 0,
            });
            dc.total += 1;

            let need_warn = matches!(lv, "WARN" | "ERROR" | "FATAL");
            let need_trace = !opts.op_id.is_empty() || !opts.trace_id.is_empty();
            let lu_ms = lu.timestamp_millis();

            if let Some(slot) = last_by_comp_id.get_mut(&cp_id) {
                slot.ts_ms = lu_ms;
                slot.event = ev_id;
                slot.level = lv_id;
                slot.domain = dom_id;
                slot.source_scope = sc_id;
                slot.op_id.clear();
                slot.op_id.push_str(oid);
                slot.msg.clear();
                slot.msg.push_str(red_msg_cow.as_ref());
            } else {
                last_by_comp_id.insert(
                    cp_id,
                    LastCompSlot {
                        ts_ms: lu_ms,
                        event: ev_id,
                        level: lv_id,
                        domain: dom_id,
                        op_id: oid.to_owned(),
                        source_scope: sc_id,
                        msg: red_msg_cow.as_ref().to_owned(),
                    },
                );
            }

            let lu_iso = if need_trace || need_warn {
                lu.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
            } else {
                String::new()
            };

            if need_trace {
                op_trace_list.push(OpTraceEntry {
                    ts: lu_iso.clone(),
                    source: src_name.clone(),
                    level: lv.to_owned(),
                    domain: dom.as_ref().to_owned(),
                    component: cp.to_owned(),
                    event: ev.to_owned(),
                    op_id: oid.to_owned(),
                    trace_id: (!tid.is_empty()).then(|| tid.to_owned()),
                    parent_op_id: row
                        .parent_op_id
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    outcome: row.outcome.filter(|s| !s.is_empty()).map(ToOwned::to_owned),
                    duration_ms: row.duration_ms,
                    suppressed_count: row.suppressed_count,
                    source_scope: src_scope.to_owned(),
                    message: red_msg_cow.as_ref().to_owned(),
                });
            }

            if need_warn {
                let extra_sup = row.suppressed_count.unwrap_or(0);
                dc.warn_error += 1;
                let red_msg = red_msg_cow.into_owned();
                warn_err.push(RecentWarnErr {
                    ts: lu_iso.clone(),
                    level: lv.to_owned(),
                    domain: dom.as_ref().to_owned(),
                    component: cp.to_owned(),
                    event: ev.to_owned(),
                    op_id: oid.to_owned(),
                    suppressed_count: row.suppressed_count,
                    source_scope: src_scope.to_owned(),
                    message: red_msg.clone(),
                });
                let pre_sig_id = row.sig_id.filter(|s| !s.is_empty());
                // Avoid second serde_json parse: derive signature directly from parsed (cp, ev, red_msg).
                let cluster_key = pre_sig_id
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| event_signature(cp, ev, &red_msg));
                let cl = if let Some(existing) = cluster_map.get_mut(&cluster_key) {
                    existing
                } else {
                    let computed_id = pre_sig_id
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("{dom}-{}", sha1_hex8(&cluster_key)));
                    cluster_map
                        .entry(cluster_key)
                        .or_insert_with(|| ClusterAccum {
                            sig_id: computed_id,
                            domain: dom.as_ref().to_owned(),
                            level: lv.to_owned(),
                            component: cp.to_owned(),
                            event: ev.to_owned(),
                            count: 0,
                            suppressed_total: 0,
                            first_ts: lu_iso.clone(),
                            last_ts: lu_iso.clone(),
                            latest_op_id: oid.to_owned(),
                            op_ids: maint_core::FastHashSet::default(),
                            sample_msg: red_msg.clone(),
                            hint_cmd: row
                                .hint_cmd
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                                .unwrap_or_else(|| domain_hint_cmd(&dom)),
                            source_scope: src_scope.to_owned(),
                        })
                };
                cl.count += 1;
                cl.suppressed_total = cl.suppressed_total.saturating_add(extra_sup);
                if matches!(lv, "ERROR" | "FATAL") {
                    cl.level.clear();
                    cl.level.push_str(lv);
                }
                if lu_iso < cl.first_ts {
                    cl.first_ts = lu_iso.clone();
                }
                if lu_iso >= cl.last_ts {
                    cl.last_ts = lu_iso;
                    cl.latest_op_id.clear();
                    cl.latest_op_id.push_str(oid);
                    cl.sample_msg = red_msg;
                }
                if !oid.is_empty() && !cl.op_ids.contains(oid) {
                    cl.op_ids.insert(oid.to_owned());
                }
            }
        });
    }

    let by_level: BTreeMap<String, usize> = by_level_id
        .into_iter()
        .map(|(id, c)| (arena.resolve(id).to_owned(), c))
        .collect();
    let by_comp: BTreeMap<String, usize> = by_comp_id
        .into_iter()
        .map(|(id, c)| (arena.resolve(id).to_owned(), c))
        .collect();
    let by_dom: BTreeMap<String, DomainCount> = by_dom_id
        .into_iter()
        .map(|(id, c)| (arena.resolve(id).to_owned(), c))
        .collect();
    let by_source_scope: BTreeMap<String, usize> = by_scope_id
        .into_iter()
        .map(|(id, c)| (arena.resolve(id).to_owned(), c))
        .collect();
    let last_by_comp: BTreeMap<String, LastByComponentEntry> = last_by_comp_id
        .into_iter()
        .map(|(id, s)| {
            let ts = DateTime::<Utc>::from_timestamp_millis(s.ts_ms)
                .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
                .unwrap_or_default();
            (
                arena.resolve(id).to_owned(),
                LastByComponentEntry {
                    ts,
                    event: arena.resolve(s.event).to_owned(),
                    level: arena.resolve(s.level).to_owned(),
                    domain: arena.resolve(s.domain).to_owned(),
                    op_id: s.op_id,
                    source_scope: arena.resolve(s.source_scope).to_owned(),
                    msg: s.msg,
                },
            )
        })
        .collect();

    let mut latest_warn_errs: Vec<RecentWarnErr> = warn_err.iter().cloned().collect();
    latest_warn_errs.reverse();

    let uniq_clusters_count = cluster_map.len();
    let cluster_top =
        maint_core::select_top_k_unstable_by(cluster_map.into_values(), 15, |a, b| {
            let rank = |lvl: &str| match lvl {
                "FATAL" => 3u8,
                "ERROR" => 2u8,
                _ => 1u8,
            };
            rank(&b.level)
                .cmp(&rank(&a.level))
                .then_with(|| b.last_ts.cmp(&a.last_ts))
        });
    let clusters: Vec<LogCluster> = cluster_top
        .into_iter()
        .map(|c| LogCluster {
            sig_id: c.sig_id,
            domain: c.domain,
            level: c.level,
            component: c.component,
            event: c.event,
            count: c.count,
            suppressed_total: c.suppressed_total,
            first_ts: c.first_ts,
            last_ts: c.last_ts,
            latest_op_id: c.latest_op_id,
            op_count: c.op_ids.len(),
            sample_msg: c.sample_msg,
            hint_cmd: c.hint_cmd,
            source_scope: c.source_scope,
        })
        .collect();

    // Correlated hardware spikes
    let sp_rows = load_spike_rows(&log_dir);
    let mut corr_spikes: Vec<CorrelatedSpikeSummary> = sp_rows
        .into_iter()
        .filter(|sp| sp.utc >= cutoff_utc)
        .filter_map(|sp| {
            let trigs = val_str_arr(&sp.obj, "triggers");
            if !dm_filters.is_empty()
                && !trigs
                    .iter()
                    .any(|t| dm_filters.contains(&t.to_ascii_uppercase()))
            {
                return None;
            }
            let mem = sp.obj.get("mem");
            let cpu = sp.obj.get("cpu");
            let gpu = sp.obj.get("gpu");
            let disk = sp.obj.get("disk");
            Some(CorrelatedSpikeSummary {
                ts: sp.utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                triggers: trigs,
                mem_used_gb: mem.and_then(|m| val_f64(m, "usedGb")),
                commit_pct: mem.and_then(|m| val_f64(m, "commitPct")),
                standby_gb: mem.and_then(|m| val_f64(m, "standbyGb")),
                rt_ok: mem.and_then(|m| m.get("rtOk").and_then(Value::as_bool)),
                cpu_pct: cpu.and_then(|c| val_f64(c, "loadPct")),
                gpu_temp_c: gpu.and_then(|g| val_f64(g, "tempC")),
                disk_lat_ms: disk.and_then(|d| val_f64(d, "maxLatMs")),
            })
        })
        .collect();
    if corr_spikes.len() > 6 {
        corr_spikes = corr_spikes.split_off(corr_spikes.len() - 6);
    }
    corr_spikes.reverse();

    // External read-only anomalies
    let mut ext_anoms: Vec<ExtAnomaly> = Vec::new();
    if opts.include_external {
        if let Some(anom_rx) = compile_opt_regex(&cfg.distill.anomaly_regex) {
            let ign_rx = compile_opt_regex(&cfg.distill.ignore_line_regex);
            let ext_noise = compile_opt_regex(&cfg.distill.external_noise_regex);
            let ext_tail = cfg.distill.external_tail_lines.max(1);
            let mut ext_map: maint_core::FastHashMap<String, ExtAnomaly> = Default::default();
            for ext_raw in &cfg.distill.external_read_only_sources {
                let ep = PathBuf::from(expand_env_vars(ext_raw));
                let Ok(meta) = std::fs::metadata(&ep) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let mt_utc = meta
                    .modified()
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(|_| Utc::now());
                if mt_utc < cutoff_utc {
                    continue;
                }
                let mut orig = ep
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("external")
                    .to_owned();
                if orig == "runtime" {
                    orig = "dev-memory".to_owned();
                }
                let ef_name = ep
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                for el in read_tail_lines(&ep, ext_tail) {
                    if el.len() < 4 {
                        continue;
                    }
                    if ext_noise.as_ref().is_some_and(|r| r.is_match(&el)) {
                        continue;
                    }
                    if ign_rx.as_ref().is_some_and(|r| r.is_match(&el)) {
                        continue;
                    }
                    if !anom_rx.is_match(&el) {
                        continue;
                    }
                    let eu = get_line_utc(&el, mt_utc);
                    if eu < cutoff_utc {
                        continue;
                    }
                    let dom_e = anomaly_domain(&orig, &el).to_owned();
                    if !dm_filters.is_empty() && !dm_filters.contains(&dom_e) {
                        continue;
                    }
                    let sig_e = format!("{orig}|{}", anomaly_signature(&el));
                    let eu_iso = eu.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                    let mut sample_raw = el.clone();
                    if el.trim_start().starts_with('{') {
                        if let Ok(je) = serde_json::from_str::<Value>(el.trim_start()) {
                            if let Some(m) = je.get("message").and_then(Value::as_str) {
                                sample_raw = m.to_owned();
                            }
                        }
                    }
                    let red_sample = redact_text_cow(&sample_raw).into_owned();
                    let entry = ext_map.entry(sig_e).or_insert_with(|| ExtAnomaly {
                        origin: orig.clone(),
                        file: ef_name.clone(),
                        domain: dom_e,
                        count: 0,
                        first_ts: eu_iso.clone(),
                        last_ts: eu_iso.clone(),
                        sample: red_sample.clone(),
                    });
                    entry.count += 1;
                    if eu_iso < entry.first_ts {
                        entry.first_ts = eu_iso.clone();
                    }
                    if eu_iso >= entry.last_ts {
                        entry.last_ts = eu_iso;
                        entry.sample = red_sample;
                    }
                }
            }
            ext_anoms = maint_core::select_top_k_unstable_by(ext_map.into_values(), 8, |a, b| {
                b.last_ts.cmp(&a.last_ts)
            });
        }
    }

    let mut recent_incidents = Vec::new();
    if let Ok(io) = maint_core::sync::read_json_no_bom::<IncidentsIndex>(&s_idx_path) {
        recent_incidents = io.incidents.into_iter().take(8).collect();
    }

    let err_cnt =
        by_level.get("ERROR").copied().unwrap_or(0) + by_level.get("FATAL").copied().unwrap_or(0);
    let wrn_cnt = *by_level.get("WARN").unwrap_or(&0);
    let log_health = build_log_health_snapshot(out_dir, main_dir);
    let verdict = if err_cnt > 0 {
        "ERROR_ACTIVE"
    } else if wrn_cnt > 0 || !ext_anoms.is_empty() {
        "WARN_ACTIVE"
    } else {
        "CLEAN"
    }
    .to_owned();
    let top_next = clusters
        .first()
        .map(|c| c.hint_cmd.clone())
        .unwrap_or_else(|| {
            format!(
                "{} audit --scope Quick --no-wsl --agent-summary",
                maint_core::discovery::maint_exe_display()
            )
        });

    Ok(LogAnalyticsReport {
        schema: 3,
        schema_version: "4.0".to_owned(),
        contract:
            "tz=UTC-ISO8601; units=GB/MB/ms/%/C; warnErrorClusters=signature-deduped; correlations=traceId+opId+15mWindow"
                .to_owned(),
        window_hours: hours,
        triage_verdict: verdict,
        total_matched_events: matched_lines,
        by_level,
        by_component: by_comp,
        by_domain: by_dom,
        by_source_scope,
        warn_error_count: wrn_cnt + err_cnt,
        unique_clusters_count: uniq_clusters_count,
        warn_error_clusters: clusters,
        recent_warn_errors: latest_warn_errs,
        correlated_spikes: corr_spikes,
        external_anomalies: ext_anoms,
        op_trace: op_trace_list,
        last_by_component: last_by_comp,
        recent_incidents,
        log_health,
        top_next_cmd: top_next,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_trace_reads_archived_jsonl_gz_and_records_real_shard_name() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let arch_dir = log_dir.join("archive");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&arch_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let shard_plain = arch_dir.join("maintenance-20261206T010203Z.jsonl");
        let row = r#"{"ts":"2026-12-06T01:02:03Z","opId":"audit-20261206T010203Z-abcd","level":"INFO","component":"audit","event":"audit_done","message":"scope=Quick verdict=HEALTHY"}"#;
        let _ = std::fs::write(&shard_plain, format!("{row}\n"));
        let gz_res = maint_core::logging::compress_file_to_gz(&shard_plain, true);
        assert!(gz_res.is_ok());
        let opts = LogFilterOpts {
            op_id: "audit-20261206T010203Z-abcd".to_owned(),
            ..Default::default()
        };
        let rep = get_maint_log_analytics(Some(td.path()), &main_dir, &opts);
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.op_trace.len(), 1);
            assert_eq!(
                r.op_trace[0].source,
                "maintenance-20261206T010203Z.jsonl.gz"
            );
        }
    }

    #[test]
    fn trace_id_and_precomputed_fields_and_log_health_work() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let row1 = r#"{"ts":"2026-12-08T01:02:03Z","opId":"op-a","traceId":"tr-xyz","level":"WARN","sev":13,"component":"maintd-user","event":"proxy_retry","domain":"NET","sigId":"NET-deadbeef","suppressedCount":4,"message":"proxy warning"}"#;
        let row2 = r#"{"ts":"2026-12-08T01:02:05Z","opId":"op-b","traceId":"tr-xyz","parentOpId":"op-a","level":"ERROR","sev":17,"component":"uac","event":"uac_step","domain":"UAC","sigId":"UAC-cafebabe","outcome":"failure","durationMs":42,"message":"step fail"}"#;
        let _ = std::fs::write(
            log_dir.join("maintenance.jsonl"),
            format!("{row1}\n{row2}\n"),
        );

        let rep = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                trace_id: "tr-xyz".to_owned(),
                ..Default::default()
            },
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.triage_verdict, "ERROR_ACTIVE");
            assert_eq!(r.op_trace.len(), 2);
            assert_eq!(r.op_trace[1].parent_op_id.as_deref(), Some("op-a"));
            assert_eq!(r.op_trace[1].duration_ms, Some(42));
            assert_eq!(r.warn_error_clusters[0].sig_id, "UAC-cafebabe");
            assert_eq!(r.warn_error_clusters[1].suppressed_total, 4);
            assert!(r.log_health.central_jsonl_bytes > 0);
        }
    }

    #[test]
    fn source_scope_separates_core_and_third_party_events() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let comp_dir = log_dir.join("companions");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&comp_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let now_ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let core_row = format!(
            r#"{{"ts":"{now_ts}","opId":"op-core","level":"INFO","component":"maintd-user","event":"gov_tick","domain":"NET","message":"core ok"}}"#
        );
        let tp_row = format!(
            r#"{{"ts":"{now_ts}","opId":"op-tp","level":"WARN","component":"companion:qq-agent-stack","event":"liveness_failed","domain":"EXT","sourceScope":"third_party","message":"onebot logged out"}}"#
        );
        let _ = std::fs::write(
            log_dir.join("maintenance.jsonl"),
            format!("{core_row}\n{tp_row}\n"),
        );
        let _ = std::fs::write(
            comp_dir.join("qq-agent-stack.log"),
            "sample companion line\n",
        );

        let all_rep = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                hours: 24,
                ..Default::default()
            },
        );
        assert!(all_rep.is_ok());
        if let Ok(r) = all_rep {
            assert_eq!(r.total_matched_events, 2);
            assert_eq!(r.by_source_scope.get("core").copied(), Some(1));
            assert_eq!(r.by_source_scope.get("third_party").copied(), Some(1));
            assert_eq!(r.log_health.third_party_log_files, 1);
        }

        let tp_only = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                hours: 24,
                source_scope: Some("third_party".to_owned()),
                ..Default::default()
            },
        );
        assert!(tp_only.is_ok());
        if let Ok(r) = tp_only {
            assert_eq!(r.total_matched_events, 1);
            assert_eq!(r.by_domain.get("EXT").map(|d| d.warn_error), Some(1));
        }
    }
}
