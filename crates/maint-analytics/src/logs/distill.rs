use super::helpers::{
    compile_opt_regex, load_spike_rows, noise_context_rx, read_first_lines, read_tail_lines,
    resolve_log_dirs, sanitize_origin,
};
use super::types::{
    DayOriginGroup, DistillFileCursor, DistillIndex, DistillStatsEntry, DistillSummary,
    IncidentMeta, IncidentsIndex, SigAgg, SpikeRow,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use maint_core::config::expand_env_vars;
use maint_core::error::Result;
use maint_core::logging::get_line_utc;
use maint_core::redaction::{anomaly_domain, anomaly_signature, redact_text};
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::truncate_chars_ellipsis;
use maint_win32::sync::with_named_mutex;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
    let ext_noise_rx = compile_opt_regex(&cfg.distill.external_noise_regex);
    let max_bytes = cfg.distill.max_bundle_bytes.max(4096);

    let mut created = 0usize;
    let mut seen = 0usize;
    let mut skipped = 0usize;

    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_LOG_DISTILL);
    with_named_mutex(&mtx_name, 1500, || {
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut seen_stats: HashMap<String, DistillStatsEntry> = HashMap::new();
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
        let mut root_log_entries: Vec<(DateTime<Utc>, PathBuf, String)> = Vec::new();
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
                {
                    if let Ok(mt) = ent.metadata().and_then(|m| m.modified()) {
                        root_log_entries.push((
                            DateTime::<Utc>::from(mt),
                            p.clone(),
                            name.to_owned(),
                        ));
                    }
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
                let ep = PathBuf::from(expand_env_vars(ext_raw));
                if ep.is_file() {
                    let mut orig = ep
                        .parent()
                        .and_then(|d| d.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("external")
                        .to_owned();
                    if orig == "runtime" {
                        orig = "dev-memory".to_owned();
                    }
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
            {
                if prev_c.len == file_len
                    && prev_c.mtime_ns == mtime_ns
                    && prev_c.days_seen.iter().all(|dk| seen_keys.contains(dk))
                {
                    next_cursors.insert(cursor_key, prev_c.clone());
                    continue;
                }
            }
            let fallback_utc: DateTime<Utc> = meta
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(|_| Utc::now());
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
                if let Some(irx) = &ign_rx {
                    if irx.is_match(&ln) {
                        return;
                    }
                }
                if !anom_rx.is_match(&ln) {
                    return;
                }
                seen += 1;
                let utc = get_line_utc(&ln, fallback_utc);
                let day_str = utc.format("%Y-%m-%d").to_string();
                let day_key = format!("{day_str}|{origin}");
                file_days_seen.insert(day_key.to_ascii_lowercase());
                let day_utc = Utc
                    .from_utc_datetime(&utc.date_naive().and_hms_opt(0, 0, 0).unwrap_or_default());

                let grp = anoms_by_day
                    .entry(day_key)
                    .or_insert_with(|| DayOriginGroup {
                        day_utc,
                        day_str: day_str.clone(),
                        origin: origin.clone(),
                        sig_map: HashMap::new(),
                        domains: BTreeSet::new(),
                        raw_hits: 0,
                    });
                grp.raw_hits += 1;

                let mut comp = origin.as_str();
                let mut op_id_val = String::new();
                let trimmed = ln.trim_start();
                let parsed_json = if trimmed.starts_with('{') {
                    serde_json::from_str::<DistillLogLine<'_>>(trimmed).ok()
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

        let max_files = cfg.distill.max_context_files.max(1);
        let tail_lines = cfg.distill.context_tail_lines.max(1);
        let noise_rx = noise_context_rx();

        // Reuse already-scanned root `log_dir` entries plus `logs/archive`, reports, and external sources once.
        let mut win_log_candidates: Vec<(DateTime<Utc>, PathBuf)> = root_log_entries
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
                    win_log_candidates.push((DateTime::<Utc>::from(mt), p));
                }
            }
        }
        win_log_candidates.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        let mut win_extra_candidates: Vec<(DateTime<Utc>, PathBuf)> = Vec::new();
        for rep_name in ["audit-latest.md", "autogc-latest.md"] {
            let rp = rep_dir.join(rep_name);
            if let Ok(mt) = std::fs::metadata(&rp).and_then(|m| m.modified()) {
                win_extra_candidates.push((DateTime::<Utc>::from(mt), rp));
            }
        }
        if !skip_external {
            for ext_raw in &cfg.distill.external_read_only_sources {
                let ep = PathBuf::from(expand_env_vars(ext_raw));
                if let Ok(mt) = std::fs::metadata(&ep).and_then(|m| m.modified()) {
                    win_extra_candidates.push((DateTime::<Utc>::from(mt), ep));
                }
            }
        }

        for (dk, grp) in &anoms_by_day {
            let dk_low = dk.to_ascii_lowercase();
            let safe_origin = sanitize_origin(&grp.origin);
            let bundle_name = format!("incident-{}-{safe_origin}.md", grp.day_str);
            let bundle_path = inc_dir.join(&bundle_name);

            let mut sorted_sigs: Vec<&SigAgg> = grp.sig_map.values().collect();
            sorted_sigs.sort_by_key(|a| std::cmp::Reverse(a.count));
            let top_sig = sorted_sigs
                .first()
                .map(|s| truncate_chars_ellipsis(&s.signature, 160))
                .unwrap_or_default();
            let dom_list: Vec<String> = grp.domains.iter().cloned().collect();

            let mut needs_refresh = true;
            if seen_keys.contains(&dk_low) && bundle_path.is_file() {
                let head_txt = read_first_lines(&bundle_path, 10);
                let is_v4 = head_txt.contains("领域分类：");
                if let Some(prev_st) = seen_stats.get(&dk_low) {
                    if is_v4
                        && prev_st.hits_raw == grp.raw_hits
                        && prev_st.hits_unique == sorted_sigs.len()
                    {
                        needs_refresh = false;
                    }
                }
            }
            if !needs_refresh {
                skipped += 1;
                inc_meta_map.entry(dk_low).or_insert_with(|| {
                    let mtime_utc = std::fs::metadata(&bundle_path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .map(|t| {
                            DateTime::<Utc>::from(t)
                                .format("%Y-%m-%dT%H:%M:%SZ")
                                .to_string()
                        })
                        .unwrap_or_default();
                    IncidentMeta {
                        id: dk.clone(),
                        day: grp.day_str.clone(),
                        origin: grp.origin.clone(),
                        domains: dom_list,
                        hits_raw: grp.raw_hits,
                        hits_unique: sorted_sigs.len(),
                        top_signature: top_sig,
                        bundle_file: bundle_name,
                        mtime_utc,
                    }
                });
                continue;
            }

            let win_start = grp.day_utc - Duration::days(adj_days);
            let win_end = grp.day_utc + Duration::days(adj_days + 1);
            let now_utc_str = maint_core::now_iso_utc();

            let mut sb = String::with_capacity(4096);
            sb.push_str(&format!(
                "# 异常日志提纯事故包 ({} · {})\n",
                grp.day_str, grp.origin
            ));
            sb.push_str(&format!(
                "- 提取时间：{now_utc_str} ｜ 相邻窗口：**±{adj_days} 天** ｜ 领域分类：**{}** ｜ 原始命中：**{}** → 去重签名：**{}**\n\n",
                dom_list.join(","),
                grp.raw_hits,
                sorted_sigs.len()
            ));
            let top_show = sorted_sigs.len().min(25);
            sb.push_str(&format!("## 去重异常签名 Top {top_show}\n```text\n"));
            for sg in sorted_sigs.iter().take(25) {
                let t_range = format!(
                    "{}..{}",
                    sg.first_utc.format("%H:%M:%S"),
                    sg.last_utc.format("%H:%M:%S")
                );
                let ops: Vec<&str> = sg.op_ids.iter().take(2).map(String::as_str).collect();
                let op_frag = if ops.is_empty() {
                    String::new()
                } else {
                    format!(" | op={}", ops.join(","))
                };
                sb.push_str(&format!(
                    "[x{} | {} | {t_range}{op_frag}] {}\n",
                    sg.count, sg.domain, sg.sample
                ));
            }
            sb.push_str("```\n");

            let mut matched_idx = Vec::new();
            if !spike_rows.is_empty() {
                let win15 = Duration::minutes(15);
                let mut mark = vec![false; spike_rows.len()];
                for sg in &sorted_sigs {
                    for center in [sg.first_utc, sg.last_utc] {
                        let lo = center - win15;
                        let hi = center + win15;
                        let start = spike_rows.partition_point(|sp| sp.utc < lo);
                        for (idx, sp) in spike_rows[start..].iter().enumerate() {
                            if sp.utc > hi {
                                break;
                            }
                            mark[start + idx] = true;
                        }
                    }
                }
                for (i, is_hit) in mark.into_iter().enumerate() {
                    if is_hit {
                        matched_idx.push(i);
                    }
                }
            }
            let corr_spikes: Vec<&SpikeRow> = maint_core::select_top_k_unstable_by(
                matched_idx.into_iter().map(|i| &spike_rows[i]),
                5,
                |a, b| b.utc.cmp(&a.utc),
            );
            if !corr_spikes.is_empty() {
                sb.push_str("\n## 关联硬件突刺现场 (±15 分钟)\n```text\n");
                for cs in corr_spikes {
                    let ts_s = if cs.ts_iso.is_empty() {
                        cs.data.ts.as_str()
                    } else {
                        cs.ts_iso.as_str()
                    };
                    let trig_s = cs.data.triggers.join(",");
                    let m_part = cs
                        .data
                        .mem
                        .as_ref()
                        .map(|m| {
                            format!(
                                "MEM={}GB(Commit={}%,Standby={}GB,rtOk={})",
                                m.used_gb,
                                m.commit_pct,
                                m.standby_gb,
                                m.rt_ok.unwrap_or(false)
                            )
                        })
                        .unwrap_or_default();
                    let c_part = cs
                        .data
                        .cpu
                        .as_ref()
                        .map(|c| format!("CPU={}% (Q={})", c.load_pct, c.queue))
                        .unwrap_or_default();
                    let g_part = cs
                        .data
                        .gpu
                        .as_ref()
                        .map(|g| format!("GPU={}C/{}%", g.temp_c, g.vram_pct))
                        .unwrap_or_default();
                    let d_part = cs
                        .data
                        .disk
                        .as_ref()
                        .map(|d| format!("DiskLat={}ms", d.max_lat_ms))
                        .unwrap_or_default();
                    sb.push_str(&format!(
                        "[{ts_s} | {trig_s}] {m_part} {c_part} {g_part} {d_part}\n"
                    ));
                }
                sb.push_str("```\n");
            }

            sb.push_str(&format!("\n## 降噪上下文切片 (±{adj_days} 天)\n"));
            let mut win_items: Vec<(DateTime<Utc>, PathBuf)> = win_log_candidates
                .iter()
                .filter(|(dt, _)| *dt >= win_start && *dt <= win_end)
                .take(6)
                .cloned()
                .collect();
            for (dt, p) in &win_extra_candidates {
                if *dt >= win_start && *dt <= win_end {
                    win_items.push((*dt, p.clone()));
                }
            }
            win_items.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
            let mut seen_win_paths: maint_core::FastHashSet<String> = Default::default();
            win_items
                .retain(|(_, p)| seen_win_paths.insert(p.to_string_lossy().to_ascii_lowercase()));

            for (dt, wf) in win_items.into_iter().take(max_files) {
                if sb.len() >= max_bytes.saturating_sub(2048) {
                    break;
                }
                let candidate_lines: Vec<String> =
                    if wf.extension().and_then(|s| s.to_str()) == Some("gz") {
                        maint_core::logging::read_any_log_lines(&wf).unwrap_or_default()
                    } else {
                        read_tail_lines(&wf, tail_lines)
                    };
                let mut raw_lines: Vec<String> = candidate_lines
                    .into_iter()
                    .filter(|l| {
                        !l.is_empty()
                            && !noise_rx.is_match(l.as_bytes())
                            && ext_noise_rx.as_ref().is_none_or(|rx| !rx.is_match(l))
                    })
                    .collect();
                if raw_lines.len() > tail_lines {
                    raw_lines = raw_lines.split_off(raw_lines.len() - tail_lines);
                }
                if raw_lines.is_empty() {
                    continue;
                }
                let wf_name = wf.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                sb.push_str(&format!(
                    "### {wf_name} ({})\n```text\n",
                    dt.format("%Y-%m-%dT%H:%M:%SZ")
                ));
                for rl in raw_lines {
                    let lu = get_line_utc(&rl, dt);
                    if lu >= win_start && lu <= win_end {
                        sb.push_str(&redact_text(&rl));
                        sb.push('\n');
                    }
                    if sb.len() >= max_bytes.saturating_sub(512) {
                        break;
                    }
                }
                sb.push_str("```\n");
            }

            write_atomic_utf8(&bundle_path, &sb)?;
            seen_keys.insert(dk_low.clone());
            seen_stats.insert(
                dk_low.clone(),
                DistillStatsEntry {
                    hits_raw: grp.raw_hits,
                    hits_unique: sorted_sigs.len(),
                    updated_utc: now_utc_str.clone(),
                },
            );
            created += 1;
            inc_meta_map.insert(
                dk_low,
                IncidentMeta {
                    id: dk.clone(),
                    day: grp.day_str.clone(),
                    origin: grp.origin.clone(),
                    domains: dom_list,
                    hits_raw: grp.raw_hits,
                    hits_unique: sorted_sigs.len(),
                    top_signature: top_sig,
                    bundle_file: bundle_name,
                    mtime_utc: now_utc_str,
                },
            );
        }

        // Enforce maxBundleCount cap (sort primarily by incident YYYY-MM-DD day descending, then mtime)
        if let Ok(rd) = std::fs::read_dir(&inc_dir) {
            let mut bundles: Vec<(String, std::time::SystemTime, PathBuf)> = rd
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    if p.is_file() && name.starts_with("incident-") && name.ends_with(".md") {
                        let day_key = name
                            .get(9..19)
                            .filter(|s| s.bytes().filter(|&b| b == b'-').count() == 2)
                            .unwrap_or("0000-00-00")
                            .to_owned();
                        let mt = e
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                        Some((day_key, mt, p))
                    } else {
                        None
                    }
                })
                .collect();
            bundles.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            for (_, _, old_p) in bundles.into_iter().skip(cfg.distill.max_bundle_count) {
                let _ = std::fs::remove_file(old_p);
            }
        }

        let live_bundle_names: HashSet<String> = std::fs::read_dir(&inc_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if e.path().is_file() && name.starts_with("incident-") && name.ends_with(".md") {
                    Some(name.to_ascii_lowercase())
                } else {
                    None
                }
            })
            .collect();

        let mut live_meta: Vec<IncidentMeta> = inc_meta_map
            .into_values()
            .filter(|im| live_bundle_names.contains(&im.bundle_file.to_ascii_lowercase()))
            .collect();
        live_meta.sort_by(|a, b| b.day.cmp(&a.day));

        let now_iso = maint_core::now_iso_utc();
        let mut extracted_days: Vec<String> = seen_keys.into_iter().collect();
        extracted_days.sort();
        let mut stats_btree = BTreeMap::new();
        for (k, v) in seen_stats {
            stats_btree.insert(k, v);
        }
        let idx_unchanged = idx_path.is_file()
            && prev_idx.as_ref().is_some_and(|p| {
                p.schema == 2
                    && p.extracted_days == extracted_days
                    && p.extracted_stats == stats_btree
                    && p.file_cursors == next_cursors
            });
        if !idx_unchanged {
            let idx_out = DistillIndex {
                schema: 2,
                updated_utc: now_iso.clone(),
                extracted_days,
                extracted_stats: stats_btree,
                file_cursors: next_cursors,
            };
            let mut idx_json = maint_core::to_pretty_json(&idx_out)?;
            idx_json.push('\n');
            write_atomic_utf8(&idx_path, &idx_json)?;
        }

        let s_idx_unchanged = s_idx_path.is_file()
            && prev_s_idx.as_ref().is_some_and(|p| {
                p.schema == 3 && p.total_bundles == live_meta.len() && p.incidents == live_meta
            });
        if s_idx_unchanged {
            if let Ok(f) = std::fs::File::options().write(true).open(&s_idx_path) {
                let _ = f.set_modified(std::time::SystemTime::now());
            }
        } else {
            let s_idx_out = IncidentsIndex {
                schema: 3,
                updated_utc: now_iso,
                total_bundles: live_meta.len(),
                incidents: live_meta,
            };
            let mut s_idx_json = maint_core::to_pretty_json(&s_idx_out)?;
            s_idx_json.push('\n');
            write_atomic_utf8(&s_idx_path, &s_idx_json)?;
        }

        Ok(())
    })?;

    #[cfg(feature = "telemetry-digest")]
    if created > 0 {
        if let Some(od) = out_dir {
            let obs_cfg = maint_core::cached_logging_policy(main_dir);
            if obs_cfg.telemetry_digest.enabled && obs_cfg.telemetry_digest.push.enabled {
                let _ = crate::telemetry_digest::emit_lifecycle_cloud_event(
                    od,
                    main_dir,
                    "dev.maint.telemetry.log.alert.v1",
                    "distill_incident",
                    vec![
                        format!("bundlesCreated={created}"),
                        format!("anomaliesSeen={seen}"),
                    ],
                    &obs_cfg.telemetry_digest,
                );
            }
        }
    }

    Ok(DistillSummary {
        bundles_created: created,
        anomalies_seen: seen,
        skipped_existing: skipped,
        structured_index: s_idx_path.display().to_string(),
    })
}
