use super::helpers::{compile_opt_regex, load_spike_rows, read_tail_lines, resolve_log_dirs};
use super::types::{
    ClusterAccum, CorrelatedSpikeSummary, DomainCount, ExtAnomaly, IncidentsIndex,
    LastByComponentEntry, LogAnalyticsReport, LogCluster, LogFilterOpts, OpTraceEntry,
    RecentWarnErr,
};
use crate::charts::{val_f64, val_str, val_str_arr};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::{expand_env_vars, LoggingPolicy};
use maint_core::error::Result;
use maint_core::logging::{get_line_utc, read_any_log_lines};
use maint_core::redaction::{
    anomaly_domain, anomaly_signature, domain_hint_cmd, redact_text, sha1_hex8,
};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Structured log clustering, external anomaly scanner & spike correlation (`Get-MaintLogAnalytics` v4).
pub fn get_maint_log_analytics(
    out_dir: Option<&Path>,
    main_dir: &Path,
    opts: &LogFilterOpts,
) -> Result<LogAnalyticsReport> {
    let cfg = LoggingPolicy::load_or_default(main_dir);
    let (log_dir, _rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let s_idx_path = inc_dir.join("incidents-index.json");

    let hours = if opts.hours <= 0 { 24 } else { opts.hours };
    let cutoff_utc = Utc::now() - Duration::hours(hours);

    let mut by_level: BTreeMap<String, usize> = BTreeMap::from([
        ("ERROR".to_owned(), 0),
        ("INFO".to_owned(), 0),
        ("WARN".to_owned(), 0),
    ]);
    let mut by_comp: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_dom: BTreeMap<String, DomainCount> = BTreeMap::new();
    let mut warn_err: Vec<RecentWarnErr> = Vec::new();
    let mut cluster_map: HashMap<String, ClusterAccum> = HashMap::new();
    let mut last_by_comp: BTreeMap<String, LastByComponentEntry> = BTreeMap::new();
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
        r"^{}\.\d{{8}}-\d{{6}}Z{}\.gz$",
        regex::escape(j_base),
        regex::escape(&j_ext)
    );
    let mut sources: Vec<PathBuf> = Vec::new();
    if let (Ok(rot_rx), Ok(rd)) = (Regex::new(&rot_rx_str), std::fs::read_dir(&log_dir)) {
        let mut arch: Vec<(DateTime<Utc>, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_file() {
                    return None;
                }
                let nm = p.file_name()?.to_string_lossy().into_owned();
                if !rot_rx.is_match(&nm) {
                    return None;
                }
                let mt = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                if !opts.op_id.is_empty() || mt >= cutoff_utc {
                    Some((mt, p))
                } else {
                    None
                }
            })
            .collect();
        arch.sort_by_key(|a| std::cmp::Reverse(a.0));
        arch.truncate(4);
        arch.sort_by_key(|a| a.0);
        sources.extend(arch.into_iter().map(|(_, p)| p));
    }
    if jsonl_path.is_file() {
        sources.push(jsonl_path);
    }

    let lv_filters: HashSet<String> = opts.levels.iter().map(|s| s.to_ascii_uppercase()).collect();
    let cp_filters: HashSet<String> = opts.components.iter().cloned().collect();
    let dm_filters: HashSet<String> = opts
        .domains
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    for src in sources {
        let Ok(lines) = read_any_log_lines(&src) else {
            continue;
        };
        for ln in lines {
            if ln.trim().is_empty() {
                continue;
            }
            let Ok(jo) = serde_json::from_str::<Value>(&ln) else {
                continue;
            };
            let lu = get_line_utc(&ln, Utc::now());
            let oid = val_str(&jo, "opId").unwrap_or_default();
            if lu < cutoff_utc && (opts.op_id.is_empty() || oid != opts.op_id) {
                continue;
            }
            let lv = val_str(&jo, "level").unwrap_or_default();
            let cp = val_str(&jo, "component").unwrap_or_default();
            let ev = val_str(&jo, "event").unwrap_or_default();
            let msg_raw = val_str(&jo, "message").unwrap_or_default();
            let red_msg = redact_text(&msg_raw);
            let dom = anomaly_domain(&cp, &red_msg).to_owned();

            if !opts.op_id.is_empty() && oid != opts.op_id {
                continue;
            }
            if !lv_filters.is_empty() && !lv_filters.contains(&lv.to_ascii_uppercase()) {
                continue;
            }
            if !cp_filters.is_empty() && !cp_filters.contains(&cp) {
                continue;
            }
            if !dm_filters.is_empty() && !dm_filters.contains(&dom.to_ascii_uppercase()) {
                continue;
            }

            matched_lines += 1;
            *by_level.entry(lv.clone()).or_insert(0) += 1;
            *by_comp.entry(cp.clone()).or_insert(0) += 1;
            let dc = by_dom.entry(dom.clone()).or_insert(DomainCount {
                total: 0,
                warn_error: 0,
            });
            dc.total += 1;
            let lu_iso = lu.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();

            last_by_comp.insert(
                cp.clone(),
                LastByComponentEntry {
                    ts: lu_iso.clone(),
                    event: ev.clone(),
                    level: lv.clone(),
                    domain: dom.clone(),
                    op_id: oid.clone(),
                    msg: red_msg.clone(),
                },
            );

            if !opts.op_id.is_empty() {
                op_trace_list.push(OpTraceEntry {
                    ts: lu_iso.clone(),
                    source: "maintenance.jsonl".to_owned(),
                    level: lv.clone(),
                    domain: dom.clone(),
                    component: cp.clone(),
                    event: ev.clone(),
                    message: red_msg.clone(),
                });
            }

            if matches!(lv.as_str(), "WARN" | "ERROR") {
                dc.warn_error += 1;
                warn_err.push(RecentWarnErr {
                    ts: lu_iso.clone(),
                    level: lv.clone(),
                    domain: dom.clone(),
                    component: cp.clone(),
                    event: ev.clone(),
                    op_id: oid.clone(),
                    message: red_msg.clone(),
                });
                let sig = anomaly_signature(&ln);
                let cl = cluster_map.entry(sig.clone()).or_insert_with(|| {
                    let h = sha1_hex8(&sig);
                    ClusterAccum {
                        sig_id: format!("{dom}-{h}"),
                        domain: dom.clone(),
                        level: lv.clone(),
                        component: cp,
                        event: ev,
                        count: 0,
                        first_ts: lu_iso.clone(),
                        last_ts: lu_iso.clone(),
                        latest_op_id: oid.clone(),
                        op_ids: HashSet::new(),
                        sample_msg: red_msg.clone(),
                        hint_cmd: domain_hint_cmd(&dom).to_owned(),
                    }
                });
                cl.count += 1;
                if lv == "ERROR" {
                    cl.level = "ERROR".to_owned();
                }
                if lu_iso < cl.first_ts {
                    cl.first_ts = lu_iso.clone();
                }
                if lu_iso >= cl.last_ts {
                    cl.last_ts = lu_iso;
                    cl.latest_op_id = oid.clone();
                    cl.sample_msg = red_msg;
                }
                if !oid.is_empty() {
                    cl.op_ids.insert(oid);
                }
            }
        }
    }

    let mut latest_warn_errs = if warn_err.len() > 25 {
        warn_err.split_off(warn_err.len() - 25)
    } else {
        warn_err
    };
    latest_warn_errs.reverse();

    let mut cluster_vals: Vec<ClusterAccum> = cluster_map.into_values().collect();
    cluster_vals.sort_by(|a, b| {
        let ra = if a.level == "ERROR" { 2u8 } else { 1u8 };
        let rb = if b.level == "ERROR" { 2u8 } else { 1u8 };
        rb.cmp(&ra).then_with(|| b.last_ts.cmp(&a.last_ts))
    });
    let uniq_clusters_count = cluster_vals.len();
    let clusters: Vec<LogCluster> = cluster_vals
        .into_iter()
        .take(15)
        .map(|c| LogCluster {
            sig_id: c.sig_id,
            domain: c.domain,
            level: c.level,
            component: c.component,
            event: c.event,
            count: c.count,
            first_ts: c.first_ts,
            last_ts: c.last_ts,
            latest_op_id: c.latest_op_id,
            op_count: c.op_ids.len(),
            sample_msg: c.sample_msg,
            hint_cmd: c.hint_cmd,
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
            let mut ext_map: HashMap<String, ExtAnomaly> = HashMap::new();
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
                    let red_sample = redact_text(&sample_raw);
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
            let mut vals: Vec<ExtAnomaly> = ext_map.into_values().collect();
            vals.sort_by(|a, b| b.last_ts.cmp(&a.last_ts));
            vals.truncate(8);
            ext_anoms = vals;
        }
    }

    let mut recent_incidents = Vec::new();
    if let Ok(raw_sidx) = std::fs::read_to_string(&s_idx_path) {
        let trimmed = raw_sidx.strip_prefix('\u{FEFF}').unwrap_or(&raw_sidx);
        if let Ok(io) = serde_json::from_str::<IncidentsIndex>(trimmed) {
            recent_incidents = io.incidents.into_iter().take(8).collect();
        }
    }

    let err_cnt = *by_level.get("ERROR").unwrap_or(&0);
    let wrn_cnt = *by_level.get("WARN").unwrap_or(&0);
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
        schema: 2,
        schema_version: "4.0".to_owned(),
        contract:
            "tz=UTC-ISO8601; units=GB/MB/ms/%/C; warnErrorClusters=signature-deduped; correlations=opId+15mWindow"
                .to_owned(),
        window_hours: hours,
        triage_verdict: verdict,
        total_matched_events: matched_lines,
        by_level,
        by_component: by_comp,
        by_domain: by_dom,
        warn_error_count: wrn_cnt + err_cnt,
        unique_clusters_count: uniq_clusters_count,
        warn_error_clusters: clusters,
        recent_warn_errors: latest_warn_errs,
        correlated_spikes: corr_spikes,
        external_anomalies: ext_anoms,
        op_trace: op_trace_list,
        last_by_component: last_by_comp,
        recent_incidents,
        top_next_cmd: top_next,
    })
}
