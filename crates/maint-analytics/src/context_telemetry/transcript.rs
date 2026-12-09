use super::probes::ctx_rxs;
use crate::shared::{val_i64, val_str};
use maint_core::config::Policy;
use maint_core::sync::write_atomic_utf8;
use maint_sessions::usage_ledger::now_unix_secs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;
use std::sync::OnceLock;

const TRANSCRIPT_CACHE_VER: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct TranscriptCacheEntry {
    #[serde(default)]
    pub schema: u32,
    pub size: u64,
    pub mtime: f64,
    pub steps: usize,
    #[serde(rename = "sumIn")]
    pub sum_in: i64,
    #[serde(rename = "sumCache")]
    pub sum_cache: i64,
    #[serde(rename = "agyFastCalls", default)]
    pub agy_fast_calls: usize,
    #[serde(rename = "agyFastLogicalOps", default)]
    pub agy_fast_logical_ops: usize,
    #[serde(rename = "agyFastCliCalls", default)]
    pub agy_fast_cli_calls: usize,
    #[serde(rename = "skillReads")]
    pub skill_reads: BTreeMap<String, usize>,
    #[serde(rename = "subagentCalls")]
    pub subagent_calls: BTreeMap<String, usize>,
    #[serde(rename = "mcpCalls")]
    pub mcp_calls: BTreeMap<String, usize>,
}

fn count_agy_fast_logical_ops(tool_name: &str, args: &Value) -> usize {
    let parsed_storage: Option<Value> = match args {
        Value::String(s) => serde_json::from_str::<Value>(s).ok(),
        _ => None,
    };
    let effective = parsed_storage.as_ref().unwrap_or(args);
    if tool_name.ends_with("batch_search") || tool_name == "batch_search" {
        return effective
            .get("queries")
            .and_then(Value::as_array)
            .map_or(1, Vec::len)
            .max(1);
    }
    if tool_name.ends_with("apply_edits") || tool_name == "apply_edits" {
        if let Some(arr) = effective.get("edits").and_then(Value::as_array) {
            return arr.len().max(1);
        }
        if let Some(edits_str) = effective.get("edits").and_then(Value::as_str) {
            if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(edits_str) {
                return arr.len().max(1);
            }
        }
        return 1;
    }
    if tool_name.ends_with("run_checks") || tool_name == "run_checks" {
        return effective
            .get("commands")
            .and_then(Value::as_array)
            .map_or(1, Vec::len)
            .max(1);
    }
    if tool_name.ends_with("quick_outline") || tool_name == "quick_outline" {
        return effective
            .get("paths")
            .and_then(Value::as_array)
            .map_or(1, Vec::len)
            .max(1);
    }
    if tool_name.ends_with("read_slices") || tool_name == "read_slices" {
        let o = effective
            .get("outlines")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let s = effective
            .get("slices")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let lr = effective
            .get("lineRanges")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        return (o + s + lr).max(1);
    }
    1
}

fn planner_finder() -> &'static memchr::memmem::Finder<'static> {
    static F: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
    F.get_or_init(|| memchr::memmem::Finder::new(b"\"PLANNER_RESPONSE\""))
}

pub(super) fn parse_one_transcript(tpath: &Path, size: u64, mtime: f64) -> TranscriptCacheEntry {
    let mut rec = TranscriptCacheEntry {
        schema: TRANSCRIPT_CACHE_VER,
        size,
        mtime,
        ..Default::default()
    };
    let rx = ctx_rxs();
    let finder = planner_finder();
    let Ok(f) = File::open(tpath) else { return rec };
    let _ = maint_core::for_each_line_memchr(f, |_, line_bytes| {
        if finder.find(line_bytes).is_none() {
            return;
        }
        let Ok(obj) = serde_json::from_slice::<Value>(line_bytes) else {
            return;
        };
        rec.steps += 1;
        rec.sum_in += val_i64(&obj, "input_tokens").unwrap_or(0);
        rec.sum_cache += val_i64(&obj, "cache_read_tokens").unwrap_or(0);

        let tc_parsed: Option<Vec<Value>> = match obj.get("tool_calls") {
            Some(Value::Array(arr)) => Some(arr.clone()),
            Some(Value::String(s)) if !s.is_empty() && s != "[]" => {
                serde_json::from_str::<Vec<Value>>(s).ok()
            }
            _ => None,
        };
        let Some(tcs) = tc_parsed else { return };
        for tc in tcs {
            let Some(name) = val_str(&tc, "name") else {
                continue;
            };
            let Some(args) = tc.get("args") else { continue };
            if !args.is_object() {
                continue;
            }
            match name.as_str() {
                "read_file" | "view_file" => {
                    // INTEROP_EXTERNAL: support both `Path` and `AbsolutePath` across agent tool logs.
                    let raw_p = val_str(args, "Path")
                        .or_else(|| val_str(args, "AbsolutePath"))
                        .unwrap_or_default();
                    let cleaned_p = raw_p.trim().trim_matches('"').replace(r"\\", r"\");
                    if let Some(c) = rx.ws_skill.captures(&cleaned_p) {
                        *rec.skill_reads.entry(c[1].to_owned()).or_insert(0) += 1;
                    }
                }
                "invoke_subagent" => {
                    let tn = val_str(args, "TypeName")
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned();
                    if !tn.is_empty() && tn.len() < 60 {
                        *rec.subagent_calls.entry(tn).or_insert(0) += 1;
                    }
                }
                "call_mcp_tool" => {
                    let sn = val_str(args, "ServerName")
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned();
                    if !sn.is_empty() {
                        *rec.mcp_calls.entry(sn.clone()).or_insert(0) += 1;
                    }
                    if sn == "agy-fast_fast" {
                        rec.agy_fast_calls += 1;
                        let tn = val_str(args, "ToolName").unwrap_or_default();
                        let a_val = args.get("Arguments").unwrap_or(&Value::Null);
                        rec.agy_fast_logical_ops += count_agy_fast_logical_ops(&tn, a_val);
                    }
                }
                "run_command" => {
                    let cmd = val_str(args, "CommandLine").unwrap_or_default();
                    if cmd.contains("mcp-server.mjs") && cmd.contains("--cli") {
                        rec.agy_fast_cli_calls += 1;
                    }
                }
                other if other.starts_with("mcp_") => {
                    let mut it = other.split('_');
                    let _ = it.next();
                    if let Some(srv) = it.next() {
                        if !srv.is_empty() {
                            *rec.mcp_calls.entry(srv.to_owned()).or_insert(0) += 1;
                        }
                    }
                    if other.starts_with("mcp_agy-fast_fast_") {
                        rec.agy_fast_calls += 1;
                        rec.agy_fast_logical_ops += count_agy_fast_logical_ops(other, args);
                    }
                }
                _ => {}
            }
        }
    });
    rec
}

pub(super) struct TranscriptAgg {
    pub(super) sessions_total: usize,
    pub(super) sessions_30d: usize,
    pub(super) steps_30d: usize,
    pub(super) sum_in_30d: i64,
    pub(super) sum_cache_30d: i64,
    pub(super) agy_fast_calls_30d: usize,
    pub(super) agy_fast_ops_30d: usize,
    pub(super) agy_fast_cli_30d: usize,
    pub(super) skill_all: HashMap<String, usize>,
    pub(super) skill_30d: HashMap<String, usize>,
    pub(super) skill_14d: HashMap<String, usize>,
    pub(super) skill_sessions: HashMap<String, usize>,
    pub(super) sub_all: HashMap<String, usize>,
    pub(super) sub_30d: HashMap<String, usize>,
    pub(super) sub_sessions: HashMap<String, usize>,
    pub(super) mcp_all: HashMap<String, usize>,
    pub(super) mcp_30d: HashMap<String, usize>,
}

pub(super) fn collect_transcript_telemetry(
    home: &Path,
    policy: &Policy,
    cache_path: &Path,
    rolling_days: i64,
    recent_days: i64,
) -> (TranscriptAgg, usize) {
    let roam_app = std::env::var("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    let adapters =
        crate::discovery::resolve_effective_adapters_for_home(Some(policy), home, &roam_app, None);
    let mut brain_dirs: Vec<std::path::PathBuf> = Vec::new();
    for ad in &adapters {
        if !ad.enabled || !ad.kind.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        for raw_sp in &ad.store_paths {
            let b = crate::discovery::expand_adapter_path(raw_sp, home, &roam_app).join("brain");
            if b.is_dir() && !brain_dirs.contains(&b) {
                brain_dirs.push(b);
            }
        }
    }
    let cache: HashMap<String, TranscriptCacheEntry> = if brain_dirs.is_empty() {
        HashMap::new()
    } else {
        maint_core::sync::read_json_no_bom(cache_path).unwrap_or_default()
    };

    let now = now_unix_secs();
    let mut new_cache: BTreeMap<String, TranscriptCacheEntry> = BTreeMap::new();
    let mut agg = TranscriptAgg {
        sessions_total: 0,
        sessions_30d: 0,
        steps_30d: 0,
        sum_in_30d: 0,
        sum_cache_30d: 0,
        agy_fast_calls_30d: 0,
        agy_fast_ops_30d: 0,
        agy_fast_cli_30d: 0,
        skill_all: HashMap::new(),
        skill_30d: HashMap::new(),
        skill_14d: HashMap::new(),
        skill_sessions: HashMap::new(),
        sub_all: HashMap::new(),
        sub_30d: HashMap::new(),
        sub_sessions: HashMap::new(),
        mcp_all: HashMap::new(),
        mcp_30d: HashMap::new(),
    };
    if brain_dirs.is_empty() {
        return (agg, 0);
    }
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let cache_exists = cache_path.is_file();
    let mut entries: Vec<(String, std::path::PathBuf, u64, f64)> = Vec::new();
    for brain_dir in brain_dirs {
        if let Ok(rd) = std::fs::read_dir(&brain_dir) {
            for ent in rd.flatten() {
                let conv_dir = ent.path();
                let tpath = conv_dir
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                let Ok(meta) = std::fs::metadata(&tpath) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let sz = meta.len();
                let mt = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                let cid = conv_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                entries.push((cid, tpath, sz, mt));
            }
        }
    }

    let fresh_counter = AtomicUsize::new(0);
    let resolved: Vec<(String, f64, TranscriptCacheEntry)> =
        maint_sessions::pool::run_in_default_bounded_pool(|| {
            entries
                .into_par_iter()
                .map(|(cid, tpath, sz, mt)| {
                    let rec = match cache.get(&cid) {
                        Some(c)
                            if c.schema == TRANSCRIPT_CACHE_VER
                                && c.size == sz
                                && (c.mtime - mt).abs() < 0.01 =>
                        {
                            c.clone()
                        }
                        _ => {
                            fresh_counter.fetch_add(1, Ordering::Relaxed);
                            parse_one_transcript(&tpath, sz, mt)
                        }
                    };
                    (cid, mt, rec)
                })
                .collect()
        });
    let parsed_fresh = fresh_counter.load(Ordering::Relaxed);

    for (cid, mt, rec) in resolved {
        new_cache.insert(cid, rec.clone());
        let age_days = (now - mt) / 86_400.0;
        let in_roll = age_days <= rolling_days as f64;
        let in_recent = age_days <= recent_days as f64;
        agg.sessions_total += 1;
        if in_roll {
            agg.sessions_30d += 1;
            agg.steps_30d += rec.steps;
            agg.sum_in_30d += rec.sum_in;
            agg.sum_cache_30d += rec.sum_cache;
            agg.agy_fast_calls_30d += rec.agy_fast_calls;
            agg.agy_fast_ops_30d += rec.agy_fast_logical_ops;
            agg.agy_fast_cli_30d += rec.agy_fast_cli_calls;
        }
        for (sk, cnt) in &rec.skill_reads {
            *agg.skill_all.entry(sk.clone()).or_insert(0) += *cnt;
            *agg.skill_sessions.entry(sk.clone()).or_insert(0) += 1;
            if in_roll {
                *agg.skill_30d.entry(sk.clone()).or_insert(0) += *cnt;
            }
            if in_recent {
                *agg.skill_14d.entry(sk.clone()).or_insert(0) += *cnt;
            }
        }
        for (sb, cnt) in &rec.subagent_calls {
            *agg.sub_all.entry(sb.clone()).or_insert(0) += *cnt;
            *agg.sub_sessions.entry(sb.clone()).or_insert(0) += 1;
            if in_roll {
                *agg.sub_30d.entry(sb.clone()).or_insert(0) += *cnt;
            }
        }
        for (mc, cnt) in &rec.mcp_calls {
            *agg.mcp_all.entry(mc.clone()).or_insert(0) += *cnt;
            if in_roll {
                *agg.mcp_30d.entry(mc.clone()).or_insert(0) += *cnt;
            }
        }
    }

    if parsed_fresh > 0 || !cache_exists || new_cache.len() != cache.len() {
        if let Ok(js) = serde_json::to_string(&new_cache) {
            let _ = write_atomic_utf8(cache_path, &js);
        }
    }
    (agg, parsed_fresh)
}

#[cfg(test)]
mod tests {
    use super::count_agy_fast_logical_ops;
    use serde_json::json;

    #[test]
    fn count_agy_fast_logical_ops_handles_both_object_and_stringified_arguments() {
        assert_eq!(
            count_agy_fast_logical_ops(
                "batch_search",
                &json!("{\"queries\":[{\"type\":\"text\",\"pattern\":\"a\"},{\"type\":\"glob\",\"pattern\":\"*\"}]}")
            ),
            2
        );
        assert_eq!(
            count_agy_fast_logical_ops(
                "apply_edits",
                &json!({"edits": "[{\"path\":\"a.rs\",\"hunks\":[]},{\"path\":\"b.rs\",\"hunks\":[]},{\"path\":\"c.rs\",\"hunks\":[]}]"})
            ),
            3
        );
    }
}
