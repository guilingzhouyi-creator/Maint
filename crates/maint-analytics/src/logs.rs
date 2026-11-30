use crate::charts::{parse_utc_flex, val_f64, val_str, val_str_arr};
use chrono::{DateTime, Duration, TimeZone, Utc};
use maint_core::config::{expand_env_vars, LoggingPolicy};
use maint_core::error::Result;
use maint_core::logging::{
    compress_file_to_gz, decode_win_cli_bytes, get_line_utc, read_any_log_lines, rotate_log_file,
};
use maint_core::redaction::{
    anomaly_domain, anomaly_signature, domain_hint_cmd, redact_text, sha1_hex8,
};
use maint_core::sync::{named_mutex_key, with_named_mutex, write_atomic_utf8};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn trim_char_limit(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn read_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    if !path.is_file() || max_lines == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return Vec::new();
    }
    // Bound tail seek to 512KB so huge logs never blow memory.
    let seek_back = len.min(524_288);
    if len > seek_back && f.seek(SeekFrom::End(-(seek_back as i64))).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(seek_back as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = decode_win_cli_bytes(&buf);
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let mut lines: Vec<String> = if len > seek_back {
        // Drop potentially partial first line after mid-file seek
        trimmed
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        trimmed
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    lines
}

fn read_first_lines(path: &Path, count: usize) -> String {
    let Ok(f) = File::open(path) else {
        return String::new();
    };
    let reader = BufReader::new(f);
    let mut parts = Vec::with_capacity(count);
    for l in reader.lines().take(count).flatten() {
        parts.push(l);
    }
    parts.join("\n")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistillSummary {
    #[serde(rename = "bundlesCreated")]
    pub bundles_created: usize,
    #[serde(rename = "anomaliesSeen")]
    pub anomalies_seen: usize,
    #[serde(rename = "skippedExisting")]
    pub skipped_existing: usize,
    #[serde(rename = "structuredIndex")]
    pub structured_index: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentMeta {
    pub id: String,
    pub day: String,
    pub origin: String,
    pub domains: Vec<String>,
    #[serde(rename = "hitsRaw")]
    pub hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    pub hits_unique: usize,
    #[serde(rename = "topSignature")]
    pub top_signature: String,
    #[serde(rename = "bundleFile")]
    pub bundle_file: String,
    #[serde(rename = "mtimeUtc")]
    pub mtime_utc: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DistillStatsEntry {
    #[serde(rename = "hitsRaw")]
    hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    hits_unique: usize,
    #[serde(rename = "updatedUtc")]
    updated_utc: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DistillIndex {
    schema: u32,
    #[serde(rename = "updatedUtc")]
    updated_utc: String,
    #[serde(rename = "extractedDays")]
    extracted_days: Vec<String>,
    #[serde(rename = "extractedStats")]
    extracted_stats: BTreeMap<String, DistillStatsEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct IncidentsIndex {
    schema: u32,
    #[serde(rename = "updatedUtc")]
    updated_utc: String,
    #[serde(rename = "totalBundles")]
    total_bundles: usize,
    incidents: Vec<IncidentMeta>,
}

struct SigAgg {
    signature: String,
    domain: String,
    count: usize,
    first_utc: DateTime<Utc>,
    last_utc: DateTime<Utc>,
    op_ids: BTreeSet<String>,
    sample: String,
}

struct DayOriginGroup {
    day_utc: DateTime<Utc>,
    day_str: String,
    origin: String,
    sig_map: HashMap<String, SigAgg>,
    domains: BTreeSet<String>,
    raw_hits: usize,
}

struct SpikeRow {
    utc: DateTime<Utc>,
    obj: Value,
}

fn noise_context_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| {
        Regex::new(
            r#"(?:SyncFiles OK:|UAC_START |UAC_DONE |M1_POST_UAC=|GitCommit \(0\)|Starting elevated batch|"event":"uac_step")"#,
        )
        .expect("static regex")
    })
}

fn junk_legacy_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| {
        Regex::new(r"^(junk-latest\.json|manual-log-fragment\.txt|scan\.log)$")
            .expect("static regex")
    })
}

fn resolve_log_dirs(out_dir: Option<&Path>, cfg: &LoggingPolicy) -> (PathBuf, PathBuf, PathBuf) {
    match out_dir {
        Some(base) => (
            base.join("logs"),
            base.join("reports"),
            base.join("logs").join("incidents"),
        ),
        None => (
            PathBuf::from(expand_env_vars(&cfg.log_dir)),
            PathBuf::from(expand_env_vars(&cfg.report_dir)),
            PathBuf::from(expand_env_vars(&cfg.incident_dir)),
        ),
    }
}

fn compile_opt_regex(raw: &str) -> Option<Regex> {
    if raw.trim().is_empty() {
        None
    } else {
        Regex::new(raw).ok()
    }
}

fn sanitize_origin(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn load_spike_rows(log_dir: &Path) -> Vec<SpikeRow> {
    let sp_path = log_dir.join("resource-spikes.jsonl");
    let Ok(lines) = read_any_log_lines(&sp_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ln in lines {
        if ln.trim().is_empty() {
            continue;
        }
        let Ok(mut val) = serde_json::from_str::<Value>(&ln) else {
            continue;
        };
        let Some(ts_raw) = val_str(&val, "ts") else {
            continue;
        };
        let su = parse_utc_flex(&ts_raw).unwrap_or_else(|| {
            let probe = format!(r#""ts":"{ts_raw}""#);
            get_line_utc(&probe, Utc::now())
        });
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "ts".to_owned(),
                Value::String(su.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            );
        }
        out.push(SpikeRow { utc: su, obj: val });
    }
    out
}

/// Deduplicated ±N-day anomaly distill engine matching `Invoke-MaintLogDistill` (v4).
pub fn invoke_maint_log_distill(
    out_dir: Option<&Path>,
    main_dir: &Path,
    skip_external: bool,
) -> Result<DistillSummary> {
    let cfg = LoggingPolicy::load_or_default(main_dir);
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

    let idx_path = inc_dir.join("distill-index.json");
    let s_idx_path = inc_dir.join("incidents-index.json");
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

    let mtx_name = named_mutex_key("Distill");
    with_named_mutex(&mtx_name, 1500, || {
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut seen_stats: HashMap<String, DistillStatsEntry> = HashMap::new();
        if let Ok(raw_idx) = std::fs::read_to_string(&idx_path) {
            let trimmed = raw_idx.strip_prefix('\u{FEFF}').unwrap_or(&raw_idx);
            if let Ok(parsed) = serde_json::from_str::<DistillIndex>(trimmed) {
                for k in parsed.extracted_days {
                    seen_keys.insert(k.to_ascii_lowercase());
                }
                for (k, v) in parsed.extracted_stats {
                    seen_stats.insert(k.to_ascii_lowercase(), v);
                }
            }
        }

        let mut inc_meta_map: BTreeMap<String, IncidentMeta> = BTreeMap::new();
        if let Ok(raw_sidx) = std::fs::read_to_string(&s_idx_path) {
            let trimmed = raw_sidx.strip_prefix('\u{FEFF}').unwrap_or(&raw_sidx);
            if let Ok(parsed) = serde_json::from_str::<IncidentsIndex>(trimmed) {
                for im in parsed.incidents {
                    if !im.id.is_empty() {
                        inc_meta_map.insert(im.id.to_ascii_lowercase(), im);
                    }
                }
            }
        }

        let mut scan_files: Vec<(PathBuf, String)> = Vec::new();
        let has_central_jsonl = log_dir.join(&cfg.central_jsonl).is_file();
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(ext, "log" | "jsonl") {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name == "boot-snapshots.jsonl" || name == "resource-spikes.jsonl" {
                    continue;
                }
                if has_central_jsonl
                    && (name.eq_ignore_ascii_case(&cfg.central_text)
                        || name.eq_ignore_ascii_case("audit.log"))
                {
                    continue;
                }
                scan_files.push((p, "PC-Maintenance".to_owned()));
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

        let spike_rows = load_spike_rows(&log_dir);
        let mut anoms_by_day: BTreeMap<String, DayOriginGroup> = BTreeMap::new();

        for (fpath, origin) in &scan_files {
            let Ok(meta) = std::fs::metadata(fpath) else {
                continue;
            };
            let fallback_utc: DateTime<Utc> = meta
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(|_| Utc::now());
            let Ok(f) = File::open(fpath) else {
                continue;
            };
            let fname = fpath.file_name().and_then(|s| s.to_str()).unwrap_or("log");
            let reader = BufReader::new(f);
            for (idx, line_res) in reader.lines().enumerate() {
                let Ok(ln) = line_res else { continue };
                if ln.len() < 4 {
                    continue;
                }
                if let Some(irx) = &ign_rx {
                    if irx.is_match(&ln) {
                        continue;
                    }
                }
                if !anom_rx.is_match(&ln) {
                    continue;
                }
                seen += 1;
                let utc = get_line_utc(&ln, fallback_utc);
                let day_str = utc.format("%Y-%m-%d").to_string();
                let day_key = format!("{day_str}|{origin}");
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
                    serde_json::from_str::<Value>(trimmed).ok()
                } else {
                    None
                };
                if let Some(ref jo) = parsed_json {
                    if let Some(c) = jo.get("component").and_then(Value::as_str) {
                        if !c.is_empty() {
                            comp = c;
                        }
                    }
                    if let Some(oid) = jo.get("opId").and_then(Value::as_str) {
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
            }
        }

        let max_files = cfg.distill.max_context_files.max(1);
        let tail_lines = cfg.distill.context_tail_lines.max(1);
        let noise_rx = noise_context_rx();

        for (dk, grp) in &anoms_by_day {
            let dk_low = dk.to_ascii_lowercase();
            let safe_origin = sanitize_origin(&grp.origin);
            let bundle_name = format!("incident-{}-{safe_origin}.md", grp.day_str);
            let bundle_path = inc_dir.join(&bundle_name);

            let mut sorted_sigs: Vec<&SigAgg> = grp.sig_map.values().collect();
            sorted_sigs.sort_by_key(|a| std::cmp::Reverse(a.count));
            let top_sig = sorted_sigs
                .first()
                .map(|s| trim_char_limit(&s.signature, 160))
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
            let now_utc_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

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

            let mut corr_spikes: Vec<&SpikeRow> = spike_rows
                .iter()
                .filter(|sp| {
                    sorted_sigs.iter().any(|sg| {
                        (sp.utc - sg.last_utc).num_minutes().abs() <= 15
                            || (sp.utc - sg.first_utc).num_minutes().abs() <= 15
                    })
                })
                .collect();
            corr_spikes.sort_by_key(|a| std::cmp::Reverse(a.utc));
            corr_spikes.truncate(5);
            if !corr_spikes.is_empty() {
                sb.push_str("\n## 关联硬件突刺现场 (±15 分钟)\n```text\n");
                for cs in corr_spikes {
                    let ts_s = cs.obj.get("ts").and_then(Value::as_str).unwrap_or("");
                    let trig_s = val_str_arr(&cs.obj, "triggers").join(",");
                    let m_part = cs
                        .obj
                        .get("mem")
                        .map(|m| {
                            format!(
                                "MEM={}GB(Commit={}%,Standby={}GB,rtOk={})",
                                m.get("usedGb").and_then(Value::as_f64).unwrap_or(0.0),
                                m.get("commitPct").and_then(Value::as_f64).unwrap_or(0.0),
                                m.get("standbyGb").and_then(Value::as_f64).unwrap_or(0.0),
                                m.get("rtOk").and_then(Value::as_bool).unwrap_or(false)
                            )
                        })
                        .unwrap_or_default();
                    let c_part = cs
                        .obj
                        .get("cpu")
                        .map(|c| {
                            format!(
                                "CPU={}% (Q={})",
                                c.get("loadPct").and_then(Value::as_f64).unwrap_or(0.0),
                                c.get("queue").and_then(Value::as_i64).unwrap_or(0)
                            )
                        })
                        .unwrap_or_default();
                    let g_part = cs
                        .obj
                        .get("gpu")
                        .map(|g| {
                            format!(
                                "GPU={}C/{}%",
                                g.get("tempC").and_then(Value::as_f64).unwrap_or(0.0),
                                g.get("vramPct").and_then(Value::as_f64).unwrap_or(0.0)
                            )
                        })
                        .unwrap_or_default();
                    let d_part = cs
                        .obj
                        .get("disk")
                        .map(|d| {
                            format!(
                                "DiskLat={}ms",
                                d.get("maxLatMs").and_then(Value::as_f64).unwrap_or(0.0)
                            )
                        })
                        .unwrap_or_default();
                    sb.push_str(&format!(
                        "[{ts_s} | {trig_s}] {m_part} {c_part} {g_part} {d_part}\n"
                    ));
                }
                sb.push_str("```\n");
            }

            sb.push_str(&format!("\n## 降噪上下文切片 (±{adj_days} 天)\n"));
            let mut win_items: Vec<(DateTime<Utc>, PathBuf)> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&log_dir) {
                let mut local_cands = Vec::new();
                for ent in rd.flatten() {
                    let p = ent.path();
                    if !p.is_file() {
                        continue;
                    }
                    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !matches!(ext, "log" | "jsonl")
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
                        let dt = DateTime::<Utc>::from(mt);
                        if dt >= win_start && dt <= win_end {
                            local_cands.push((dt, p));
                        }
                    }
                }
                local_cands.sort_by_key(|a| std::cmp::Reverse(a.0));
                win_items.extend(local_cands.into_iter().take(6));
            }
            for rep_name in ["audit-latest.md", "autogc-latest.md"] {
                let rp = rep_dir.join(rep_name);
                if let Ok(mt) = std::fs::metadata(&rp).and_then(|m| m.modified()) {
                    let dt = DateTime::<Utc>::from(mt);
                    if dt >= win_start && dt <= win_end {
                        win_items.push((dt, rp));
                    }
                }
            }
            if !skip_external {
                for ext_raw in &cfg.distill.external_read_only_sources {
                    let ep = PathBuf::from(expand_env_vars(ext_raw));
                    if let Ok(mt) = std::fs::metadata(&ep).and_then(|m| m.modified()) {
                        let dt = DateTime::<Utc>::from(mt);
                        if dt >= win_start && dt <= win_end {
                            win_items.push((dt, ep));
                        }
                    }
                }
            }
            win_items.sort_by_key(|a| std::cmp::Reverse(a.0));
            let mut seen_win_paths: HashSet<String> = HashSet::new();
            win_items
                .retain(|(_, p)| seen_win_paths.insert(p.to_string_lossy().to_ascii_lowercase()));

            for (dt, wf) in win_items.into_iter().take(max_files) {
                if sb.len() >= max_bytes.saturating_sub(2048) {
                    break;
                }
                let raw_lines: Vec<String> = read_tail_lines(&wf, tail_lines)
                    .into_iter()
                    .filter(|l| {
                        !l.is_empty()
                            && !noise_rx.is_match(l)
                            && ext_noise_rx.as_ref().is_none_or(|rx| !rx.is_match(l))
                    })
                    .collect();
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

        // Enforce maxBundleCount cap
        if let Ok(rd) = std::fs::read_dir(&inc_dir) {
            let mut bundles: Vec<(std::time::SystemTime, PathBuf)> = rd
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    if p.is_file() && name.starts_with("incident-") && name.ends_with(".md") {
                        let mt = e
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                        Some((mt, p))
                    } else {
                        None
                    }
                })
                .collect();
            bundles.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, old_p) in bundles.into_iter().skip(cfg.distill.max_bundle_count) {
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

        let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut extracted_days: Vec<String> = seen_keys.into_iter().collect();
        extracted_days.sort();
        let mut stats_btree = BTreeMap::new();
        for (k, v) in seen_stats {
            stats_btree.insert(k, v);
        }
        let idx_out = DistillIndex {
            schema: 2,
            updated_utc: now_iso.clone(),
            extracted_days,
            extracted_stats: stats_btree,
        };
        let mut idx_json = serde_json::to_string_pretty(&idx_out)?;
        idx_json.push('\n');
        write_atomic_utf8(&idx_path, &idx_json)?;

        let s_idx_out = IncidentsIndex {
            schema: 3,
            updated_utc: now_iso,
            total_bundles: live_meta.len(),
            incidents: live_meta,
        };
        let mut s_idx_json = serde_json::to_string_pretty(&s_idx_out)?;
        s_idx_json.push('\n');
        write_atomic_utf8(&s_idx_path, &s_idx_json)?;

        Ok(())
    })?;

    Ok(DistillSummary {
        bundles_created: created,
        anomalies_seen: seen,
        skipped_existing: skipped,
        structured_index: s_idx_path.display().to_string(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct LogFilterOpts {
    pub hours: i64,
    pub levels: Vec<String>,
    pub components: Vec<String>,
    pub domains: Vec<String>,
    pub op_id: String,
    pub include_external: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub total: usize,
    #[serde(rename = "warnError")]
    pub warn_error: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogCluster {
    #[serde(rename = "sigId")]
    pub sig_id: String,
    pub domain: String,
    pub level: String,
    pub component: String,
    pub event: String,
    pub count: usize,
    #[serde(rename = "firstTs")]
    pub first_ts: String,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    #[serde(rename = "latestOpId")]
    pub latest_op_id: String,
    #[serde(rename = "opCount")]
    pub op_count: usize,
    #[serde(rename = "sampleMsg")]
    pub sample_msg: String,
    #[serde(rename = "hintCmd")]
    pub hint_cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentWarnErr {
    pub ts: String,
    pub level: String,
    pub domain: String,
    pub component: String,
    pub event: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelatedSpikeSummary {
    pub ts: String,
    pub triggers: Vec<String>,
    #[serde(rename = "memUsedGb")]
    pub mem_used_gb: Option<f64>,
    #[serde(rename = "commitPct")]
    pub commit_pct: Option<f64>,
    #[serde(rename = "standbyGb")]
    pub standby_gb: Option<f64>,
    #[serde(rename = "rtOk")]
    pub rt_ok: Option<bool>,
    #[serde(rename = "cpuPct")]
    pub cpu_pct: Option<f64>,
    #[serde(rename = "gpuTempC")]
    pub gpu_temp_c: Option<f64>,
    #[serde(rename = "diskLatMs")]
    pub disk_lat_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtAnomaly {
    pub origin: String,
    pub file: String,
    pub domain: String,
    pub count: usize,
    #[serde(rename = "firstTs")]
    pub first_ts: String,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    pub sample: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpTraceEntry {
    pub ts: String,
    pub source: String,
    pub level: String,
    pub domain: String,
    pub component: String,
    pub event: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastByComponentEntry {
    pub ts: String,
    pub event: String,
    pub level: String,
    pub domain: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub msg: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogAnalyticsReport {
    pub schema: u32,
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    pub contract: String,
    #[serde(rename = "windowHours")]
    pub window_hours: i64,
    #[serde(rename = "triageVerdict")]
    pub triage_verdict: String,
    #[serde(rename = "totalMatchedEvents")]
    pub total_matched_events: usize,
    #[serde(rename = "byLevel")]
    pub by_level: BTreeMap<String, usize>,
    #[serde(rename = "byComponent")]
    pub by_component: BTreeMap<String, usize>,
    #[serde(rename = "byDomain")]
    pub by_domain: BTreeMap<String, DomainCount>,
    #[serde(rename = "warnErrorCount")]
    pub warn_error_count: usize,
    #[serde(rename = "uniqueClustersCount")]
    pub unique_clusters_count: usize,
    #[serde(rename = "warnErrorClusters")]
    pub warn_error_clusters: Vec<LogCluster>,
    #[serde(rename = "recentWarnErrors")]
    pub recent_warn_errors: Vec<RecentWarnErr>,
    #[serde(rename = "correlatedSpikes")]
    pub correlated_spikes: Vec<CorrelatedSpikeSummary>,
    #[serde(rename = "externalAnomalies")]
    pub external_anomalies: Vec<ExtAnomaly>,
    #[serde(rename = "opTrace")]
    pub op_trace: Vec<OpTraceEntry>,
    #[serde(rename = "lastByComponent")]
    pub last_by_component: BTreeMap<String, LastByComponentEntry>,
    #[serde(rename = "recentIncidents")]
    pub recent_incidents: Vec<IncidentMeta>,
    #[serde(rename = "topNextCmd")]
    pub top_next_cmd: String,
}

struct ClusterAccum {
    sig_id: String,
    domain: String,
    level: String,
    component: String,
    event: String,
    count: usize,
    first_ts: String,
    last_ts: String,
    latest_op_id: String,
    op_ids: HashSet<String>,
    sample_msg: String,
    hint_cmd: String,
}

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
            r"pwsh -NoProfile -File C:\Maintenance\Invoke-Audit.ps1 -Scope Quick -NoWsl -AgentSummary"
                .to_owned()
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

/// Compact JSON summary matching `Get-MaintLogs.ps1 -AgentSummary` (under 4300 chars when unfiltered by OpId).
#[must_use]
pub fn format_logs_agent_summary(an: &LogAnalyticsReport, op_id: &str) -> String {
    let mut dom_summary = Map::new();
    for (k, v) in &an.by_domain {
        dom_summary.insert(
            k.clone(),
            Value::String(format!("{}/{}", v.warn_error, v.total)),
        );
    }
    let mut clusters: Vec<Value> = an
        .warn_error_clusters
        .iter()
        .take(6)
        .map(|c| {
            let f_hms = c.first_ts.get(11..19).unwrap_or(&c.first_ts);
            let l_hms = c.last_ts.get(11..19).unwrap_or(&c.last_ts);
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(c.sig_id));
            m.insert("dom".to_owned(), json!(c.domain));
            m.insert("lvl".to_owned(), json!(c.level));
            m.insert("cnt".to_owned(), json!(c.count));
            m.insert("span".to_owned(), json!(format!("{f_hms}..{l_hms}")));
            m.insert("op".to_owned(), json!(c.latest_op_id));
            m.insert("msg".to_owned(), json!(trim_char_limit(&c.sample_msg, 200)));
            if !c.hint_cmd.is_empty() && c.hint_cmd != an.top_next_cmd {
                m.insert("next".to_owned(), json!(c.hint_cmd));
            }
            Value::Object(m)
        })
        .collect();
    let mut ext_anoms: Vec<Value> = an
        .external_anomalies
        .iter()
        .take(4)
        .map(|ea| {
            json!({
                "orig": ea.origin,
                "dom": ea.domain,
                "cnt": ea.count,
                "ts": ea.last_ts,
                "msg": trim_char_limit(&ea.sample, 160),
            })
        })
        .collect();
    let mut spikes: Vec<Value> = an
        .correlated_spikes
        .iter()
        .take(4)
        .map(|sp| {
            json!({
                "ts": sp.ts,
                "trig": sp.triggers.join(","),
                "memGb": sp.mem_used_gb,
                "comP": sp.commit_pct,
                "rtOk": sp.rt_ok,
                "cpuP": sp.cpu_pct,
                "gpuC": sp.gpu_temp_c,
                "dLat": sp.disk_lat_ms,
            })
        })
        .collect();
    let mut incidents: Vec<Value> = an
        .recent_incidents
        .iter()
        .take(4)
        .map(|inc| {
            json!({
                "day": inc.day,
                "orig": inc.origin,
                "raw": inc.hits_raw,
                "uniq": inc.hits_unique,
                "file": inc.bundle_file,
            })
        })
        .collect();

    let build_json = |cl: &[Value], ea: &[Value], sp: &[Value], inc: &[Value]| -> String {
        let mut root = Map::new();
        root.insert("v".to_owned(), json!(an.schema_version));
        root.insert("contract".to_owned(), json!(an.contract));
        root.insert("hours".to_owned(), json!(an.window_hours));
        root.insert("verdict".to_owned(), json!(an.triage_verdict));
        root.insert("events".to_owned(), json!(an.total_matched_events));
        root.insert("warnErr".to_owned(), json!(an.warn_error_count));
        root.insert("uniqClust".to_owned(), json!(an.unique_clusters_count));
        root.insert("byDomWarn".to_owned(), Value::Object(dom_summary.clone()));
        root.insert("clusters".to_owned(), Value::Array(cl.to_vec()));
        root.insert("extAnoms".to_owned(), Value::Array(ea.to_vec()));
        root.insert("spikes".to_owned(), Value::Array(sp.to_vec()));
        root.insert("incidents".to_owned(), Value::Array(inc.to_vec()));
        root.insert("nextCmd".to_owned(), json!(an.top_next_cmd));
        if !op_id.is_empty() {
            root.insert("opId".to_owned(), json!(op_id));
            let tr: Vec<String> = an
                .op_trace
                .iter()
                .take(25)
                .map(|t| {
                    let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                    format!("{hms} [{}|{}] {}", t.level, t.component, t.message)
                })
                .collect();
            root.insert("opTrace".to_owned(), json!(tr));
        }
        serde_json::to_string(&Value::Object(root)).unwrap_or_default()
    };

    let mut out_txt = build_json(&clusters, &ext_anoms, &spikes, &incidents);
    if op_id.is_empty() && out_txt.chars().count() > 4300 {
        ext_anoms.truncate(2);
        spikes.truncate(3);
        incidents.truncate(3);
        clusters.truncate(5);
        out_txt = build_json(&clusters, &ext_anoms, &spikes, &incidents);
    }
    out_txt
}

/// Human-readable Markdown report matching `Get-MaintLogs.ps1` default output.
#[must_use]
pub fn format_logs_markdown(an: &LogAnalyticsReport, op_id: &str) -> String {
    let mut lines = Vec::new();
    let warn_c = an.by_level.get("WARN").copied().unwrap_or(0);
    let err_c = an.by_level.get("ERROR").copied().unwrap_or(0);
    lines.push(format!(
        "# PC-Maintenance 结构化日志排查报告 (v{} · 最近 {}h · UTC)",
        an.schema_version, an.window_hours
    ));
    lines.push(format!(
        "- **状态裁决**：**{}** ｜ 匹配事件：{} ｜ WARN={} ｜ ERROR={} ｜ 去重告警簇=**{}** ｜ 外部异常={}",
        an.triage_verdict,
        an.total_matched_events,
        warn_c,
        err_c,
        an.unique_clusters_count,
        an.external_anomalies.len()
    ));
    if !an.by_domain.is_empty() {
        let d_txt: Vec<String> = an
            .by_domain
            .iter()
            .map(|(k, v)| format!("{k}:{}/{}", v.warn_error, v.total))
            .collect();
        lines.push(format!(
            "- **领域分布 (warnErr/total)**：{}",
            d_txt.join(", ")
        ));
    }
    if !an.warn_error_clusters.is_empty() {
        lines.push(format!(
            "## 去重告警簇 Top {}",
            an.warn_error_clusters.len()
        ));
        for cl in &an.warn_error_clusters {
            lines.push(format!(
                "- **[{}|{}|{}]** x{} ({} .. {}, op={}): {}",
                cl.level,
                cl.domain,
                cl.sig_id,
                cl.count,
                cl.first_ts,
                cl.last_ts,
                cl.latest_op_id,
                cl.sample_msg
            ));
            lines.push(format!("  - 下一步：`{}`", cl.hint_cmd));
        }
    }
    if !an.external_anomalies.is_empty() {
        lines.push(format!(
            "## 外部只读源异常 ({})",
            an.external_anomalies.len()
        ));
        for ea in &an.external_anomalies {
            lines.push(format!(
                "- [{}|{}] x{} ({}): {}",
                ea.origin, ea.domain, ea.count, ea.last_ts, ea.sample
            ));
        }
    }
    if !an.correlated_spikes.is_empty() {
        lines.push(format!(
            "## 关联硬件突刺现场 (Top {})",
            an.correlated_spikes.len()
        ));
        for sp in &an.correlated_spikes {
            lines.push(format!(
                "- [{} | {}] MEM={}GB(Commit={}%,rtOk={}) CPU={}% GPU={}C DiskLat={}ms",
                sp.ts,
                sp.triggers.join(","),
                sp.mem_used_gb.unwrap_or(0.0),
                sp.commit_pct.unwrap_or(0.0),
                sp.rt_ok.unwrap_or(false),
                sp.cpu_pct.unwrap_or(0.0),
                sp.gpu_temp_c.unwrap_or(0.0),
                sp.disk_lat_ms.unwrap_or(0.0)
            ));
        }
    }
    if !op_id.is_empty() && !an.op_trace.is_empty() {
        lines.push(format!("## OpId 全链路追踪 ({op_id})"));
        for tr in &an.op_trace {
            lines.push(format!(
                "- {} [{}|{}|{}] {}",
                tr.ts, tr.level, tr.component, tr.event, tr.message
            ));
        }
    }
    if !an.recent_incidents.is_empty() {
        lines.push("## 事故提纯包索引".to_owned());
        for inc in &an.recent_incidents {
            lines.push(format!(
                "- [{}|{}] raw={} -> unique={} | `{}` :: {}",
                inc.day,
                inc.origin,
                inc.hits_raw,
                inc.hits_unique,
                inc.bundle_file,
                inc.top_signature
            ));
        }
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Serialize)]
pub struct BootSnapshotSaveResult {
    pub changed: bool,
    pub rows: usize,
    pub before: usize,
}

fn format_boot_iso(raw: Option<&Value>) -> String {
    let Some(s) = raw.and_then(Value::as_str).map(str::trim) else {
        return String::new();
    };
    parse_utc_flex(s)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Deduplicate & bound `boot-snapshots.jsonl` keyed by `bootTimeUtc` keeping lowest `uptimeHours`.
pub fn save_maint_boot_snapshot_entry(
    boot_snap_path: &Path,
    new_entry: Option<&Value>,
    max_rows: usize,
    keep_days: i64,
) -> Result<BootSnapshotSaveResult> {
    let mtx_name = named_mutex_key("BootSnapshots");
    with_named_mutex(&mtx_name, 1500, || {
        let mut raw_lines: Vec<String> = Vec::new();
        let mut by_boot: BTreeMap<String, Value> = BTreeMap::new();

        let mut insert_row = |mut row: Value| {
            let b_iso = format_boot_iso(row.get("bootTimeUtc"));
            if b_iso.is_empty() {
                return;
            }
            if let Some(obj) = row.as_object_mut() {
                obj.insert("bootTimeUtc".to_owned(), Value::String(b_iso.clone()));
                if obj.contains_key("capturedAt") {
                    let cap_iso = format_boot_iso(obj.get("capturedAt"));
                    if !cap_iso.is_empty() {
                        obj.insert("capturedAt".to_owned(), Value::String(cap_iso));
                    }
                }
            }
            let new_up = val_f64(&row, "uptimeHours").unwrap_or(f64::MAX);
            match by_boot.get(&b_iso) {
                Some(cur) => {
                    let cur_up = val_f64(cur, "uptimeHours").unwrap_or(f64::MAX);
                    if new_up < cur_up {
                        by_boot.insert(b_iso, row);
                    }
                }
                None => {
                    by_boot.insert(b_iso, row);
                }
            }
        };

        if let Ok(lines) = read_any_log_lines(boot_snap_path) {
            for bl in lines {
                if bl.trim().is_empty() {
                    continue;
                }
                raw_lines.push(bl.clone());
                if let Ok(bo) = serde_json::from_str::<Value>(&bl) {
                    insert_row(bo);
                }
            }
        }
        if let Some(ent) = new_entry {
            insert_row(ent.clone());
        }

        let mut ordered: Vec<(String, Value)> = by_boot.into_iter().collect();
        if keep_days > 0 && ordered.len() > max_rows {
            let cut_iso = (Utc::now() - Duration::days(keep_days))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            ordered.retain(|(b, _)| b.as_str() >= cut_iso.as_str());
        }
        if max_rows > 0 && ordered.len() > max_rows {
            ordered = ordered.split_off(ordered.len() - max_rows);
        }
        let out_lines: Vec<String> = ordered
            .iter()
            .filter_map(|(_, v)| serde_json::to_string(v).ok())
            .collect();
        let changed = new_entry.is_some() || out_lines != raw_lines;
        if changed {
            let txt = if out_lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", out_lines.join("\n"))
            };
            write_atomic_utf8(boot_snap_path, &txt)?;
        }
        Ok(BootSnapshotSaveResult {
            changed,
            rows: out_lines.len(),
            before: raw_lines.len(),
        })
    })
}

fn trim_stream_older_than_days(path: &Path, days: i64, archive_sub_dir: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 4096 {
        return None;
    }
    let fallback_utc = meta
        .modified()
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now());
    let all_lines = read_any_log_lines(path).ok()?;
    if all_lines.len() <= 40 {
        return None;
    }
    let cutoff = Utc::now() - Duration::days(days);
    let mut old_lines = Vec::new();
    let mut keep_lines = Vec::new();
    for ln in all_lines {
        if get_line_utc(&ln, fallback_utc) < cutoff {
            old_lines.push(ln);
        } else {
            keep_lines.push(ln);
        }
    }
    if old_lines.len() < 20 {
        return None;
    }
    let _ = std::fs::create_dir_all(archive_sub_dir);
    let base = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
    let arch_txt = archive_sub_dir.join(format!(
        "{base}-{}Z.log",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let old_txt = format!("{}\n", old_lines.join("\n"));
    write_atomic_utf8(&arch_txt, &old_txt).ok()?;
    let saved = compress_file_to_gz(&arch_txt, true)
        .ok()
        .flatten()
        .map(|(_, s)| s)
        .unwrap_or(0);
    let keep_txt = if keep_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", keep_lines.join("\n"))
    };
    write_atomic_utf8(path, &keep_txt).ok()?;
    Some(saved)
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionSummary {
    #[serde(rename = "distilledBundles")]
    pub distilled_bundles: usize,
    pub compressed: usize,
    pub reclaimed: usize,
    #[serde(rename = "savedKb")]
    pub saved_kb: f64,
}

/// Lifecycle retention engine v3 (`Invoke-MaintLogRetention`).
pub fn invoke_maint_log_retention(
    out_dir: Option<&Path>,
    main_dir: &Path,
    skip_external: bool,
) -> Result<RetentionSummary> {
    let cfg = LoggingPolicy::load_or_default(main_dir);
    let (log_dir, rep_dir, _) = resolve_log_dirs(out_dir, &cfg);
    let arch_sub_dir = log_dir.join("archive");

    let distill_stat = invoke_maint_log_distill(out_dir, main_dir, skip_external)?;
    let mut compressed = 0usize;
    let mut reclaimed = 0usize;
    let mut saved_bytes = 0u64;

    let mtx_name = named_mutex_key("Retention");
    with_named_mutex(&mtx_name, 2000, || {
        let lc = &cfg.lifecycle;
        let comp_secs = lc.compress_after_days * 86_400;
        let rec_gz_secs = lc.reclaim_compressed_after_days * 86_400;
        let rec_leg_secs = lc.reclaim_legacy_uncompressed_after_days * 86_400;
        let large_bytes = lc.compress_large_closed_logs_bytes.max(1024);
        let large_secs = lc.compress_large_closed_logs_after_hours * 3600;
        let now_utc = Utc::now();

        let never_set: HashSet<String> = lc
            .never_delete
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let prot_rxs: Vec<Regex> = lc
            .protected_patterns
            .iter()
            .filter_map(|p| Regex::new(p).ok())
            .collect();
        let is_prot = |name: &str| -> bool {
            never_set.contains(&name.to_ascii_lowercase())
                || prot_rxs.iter().any(|rx| rx.is_match(name))
        };

        for main_stream in [
            log_dir.join(&cfg.central_jsonl),
            log_dir.join(&cfg.central_text),
            log_dir.join("audit.log"),
        ] {
            if main_stream.is_file() {
                let _ = rotate_log_file(&main_stream, cfg.max_file_bytes, cfg.keep_archives, false);
                if let Some(saved) =
                    trim_stream_older_than_days(&main_stream, lc.compress_after_days, &arch_sub_dir)
                {
                    compressed += 1;
                    saved_bytes += saved;
                }
            }
        }

        let junk_rx = junk_legacy_rx();
        for dir_path in [&log_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(dir_path) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(ext, "log" | "md" | "txt" | "json" | "jsonl") {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if is_prot(name) {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let mt_utc = meta
                    .modified()
                    .map(DateTime::<Utc>::from)
                    .unwrap_or(now_utc);
                let age_secs = (now_utc - mt_utc).num_seconds();
                let f_len = meta.len();
                if name == "junk-latest.md" || (age_secs > rec_leg_secs && junk_rx.is_match(name)) {
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                    continue;
                }
                let is_large_closed =
                    ext == "log" && f_len >= large_bytes && age_secs >= large_secs;
                if age_secs > comp_secs || is_large_closed {
                    if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                        compressed += 1;
                        saved_bytes += sv;
                    }
                }
            }
        }

        // boot-opt-backup-* retention
        let rb_keep_secs = cfg.rollback_backup_keep_days * 86_400;
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !name.starts_with("boot-opt-backup-") {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let Ok(meta) = ent.metadata() else { continue };
                let age_secs = (now_utc
                    - meta
                        .modified()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or(now_utc))
                .num_seconds();
                if ext == "json" && age_secs > comp_secs {
                    if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                        compressed += 1;
                        saved_bytes += sv;
                    }
                } else if ext == "gz" && age_secs > rb_keep_secs {
                    let f_len = meta.len();
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                }
            }
        }

        // Bounded boot-snapshots.jsonl deduplication
        let boot_snap_path = log_dir.join("boot-snapshots.jsonl");
        if boot_snap_path.is_file() {
            if let Ok(bs_res) = save_maint_boot_snapshot_entry(
                &boot_snap_path,
                None,
                cfg.boot_snapshots_max_rows,
                cfg.boot_snapshot_keep_days,
            ) {
                if bs_res.changed {
                    reclaimed += 1;
                }
            }
        }

        // Prune retired legacy gemini analytics once unified sessions analytics is active
        if let Some(root_base) = log_dir.parent() {
            let uni_json = root_base
                .join("analytics")
                .join("sessions")
                .join("sessions-analytics-latest.json");
            let gem_legacy_dir = root_base.join("analytics").join("gemini");
            if uni_json.is_file() && gem_legacy_dir.is_dir() {
                for leg in [
                    "db-metrics-cache.json",
                    "gemini-analytics-latest.md",
                    "gemini-analytics-latest.json",
                    "sessions-index.jsonl",
                ] {
                    let lp = gem_legacy_dir.join(leg);
                    if let Ok(len) = std::fs::metadata(&lp).map(|m| m.len()) {
                        if std::fs::remove_file(&lp).is_ok() {
                            reclaimed += 1;
                            saved_bytes += len;
                        }
                    }
                }
                if std::fs::read_dir(&gem_legacy_dir)
                    .ok()
                    .is_some_and(|mut it| it.next().is_none())
                {
                    let _ = std::fs::remove_dir(&gem_legacy_dir);
                }
            }
        }

        // Reclaim expired .gz
        for gz_dir in [&log_dir, &arch_sub_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(gz_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("gz") {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let age_secs = (now_utc
                    - meta
                        .modified()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or(now_utc))
                .num_seconds();
                if age_secs > rec_gz_secs {
                    let f_len = meta.len();
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                }
            }
        }

        // Storage cap enforcement on non-protected .gz archives
        let max_cap_bytes = (lc.max_total_storage_mb * 1_048_576.0) as u64;
        let mut all_stored: Vec<(bool, std::time::SystemTime, u64, PathBuf)> = Vec::new();
        let mut cur_sum = 0u64;
        for d in [&log_dir, &arch_sub_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let len = meta.len();
                cur_sum = cur_sum.saturating_add(len);
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_gz = p.extension().and_then(|s| s.to_str()) == Some("gz");
                if is_gz && !is_prot(name) {
                    let mt = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    all_stored.push((true, mt, len, p));
                }
            }
        }
        if cur_sum > max_cap_bytes {
            all_stored.sort_by_key(|a| a.1);
            for (_, _, len, p) in all_stored {
                if cur_sum <= max_cap_bytes {
                    break;
                }
                if std::fs::remove_file(&p).is_ok() {
                    cur_sum = cur_sum.saturating_sub(len);
                    reclaimed += 1;
                    saved_bytes += len;
                }
            }
        }

        Ok(())
    })?;

    Ok(RetentionSummary {
        distilled_bundles: distill_stat.bundles_created,
        compressed,
        reclaimed,
        saved_kb: crate::charts::round_n(saved_bytes as f64 / 1024.0, 1),
    })
}
