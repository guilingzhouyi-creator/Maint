use super::protobuf_db::AgyDbMetrics;
use crate::sessions_core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    redact_secret_text, strip_boilerplate, strip_media_bloat, summarize_tool_call,
    write_distilled_gz, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    WorkspaceNormCfg, DISTILL_SCHEMA_VERSION,
};
use crate::shared::val_str;
use maint_core::FastHashMap;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

pub(super) struct TranscriptDistillInput<'a> {
    pub agent_name: &'a str,
    pub uid: &'a str,
    pub is_sub: bool,
    pub eff_ts: f64,
    pub tr_path: &'a Path,
    pub distill_gz: &'a Path,
    pub db_m: &'a AgyDbMetrics,
    pub sm_title: &'a str,
    pub sm_parent_id: &'a str,
    pub sm_workspaces: &'a [String],
    pub sm_step_count: usize,
    pub eff_in_tok: i64,
    pub eff_out_tok: i64,
    pub eff_cache_tok: i64,
    pub eff_reqs: i64,
    pub noise_keywords: &'a [String],
    pub workspace_norm: &'a WorkspaceNormCfg,
}

pub(super) struct TranscriptDistillResult {
    pub signal_score: u32,
    pub kind_hint: String,
    pub ws_canonical: String,
    pub digest: DistilledDigest,
}

/// Distill an Antigravity JSONL transcript together with DB metadata into compressed V3 digest storage.
pub(super) fn distill_antigravity_transcript(
    inp: TranscriptDistillInput<'_>,
) -> Option<TranscriptDistillResult> {
    let mut user_msgs = Vec::new();
    let mut assistant_msgs = Vec::new();
    let mut errors = Vec::new();
    let mut tool_paths: Vec<String> = Vec::new();
    let mut tool_cmds: Vec<String> = Vec::new();
    let mut raw_turns: Vec<RawTurn> = Vec::new();
    let mut models_cnt: FastHashMap<String, usize> = FastHashMap::default();
    let mut req_cnt = 0i64;
    let (mut tr_in, mut tr_out, mut tr_cache) = (0i64, 0i64, 0i64);
    let mut lines_cnt = 0usize;

    if let Ok(f) = File::open(inp.tr_path) {
        for line_res in BufReader::new(f).lines() {
            let Ok(ln) = line_res else { continue };
            let t_ln = ln.trim();
            if t_ln.is_empty() {
                continue;
            }
            lines_cnt += 1;
            let Ok(rec) = serde_json::from_str::<Value>(t_ln) else {
                continue;
            };
            let rt = val_str(&rec, "type").unwrap_or_default();
            let c = val_str(&rec, "content").unwrap_or_default();
            let ts_r = val_str(&rec, "created_at").unwrap_or_default();
            let is_err = val_str(&rec, "status").is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
                || rec.get("error_details").is_some_and(|v| match v {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                    _ => true,
                });
            if rt == "USER_INPUT" {
                let cl = strip_boilerplate(&c);
                if !cl.is_empty() {
                    user_msgs.push(redact_secret_text(&cl, 450, true));
                    raw_turns.push(RawTurn {
                        role: "user".to_owned(),
                        ts: ts_r,
                        text: cl,
                        ..Default::default()
                    });
                }
            } else if rt == "PLANNER_RESPONSE" {
                req_cnt += 1;
                let mod_r = val_str(&rec, "model").unwrap_or_default();
                if !mod_r.is_empty() {
                    *models_cnt.entry(mod_r.clone()).or_insert(0) += 1;
                }
                tr_in += rec.get("input_tokens").and_then(Value::as_i64).unwrap_or(0);
                tr_out += rec
                    .get("output_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                tr_cache += rec
                    .get("cache_read_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let cl = strip_boilerplate(&c);
                let mut t_sums = Vec::new();
                if let Some(tcs) = rec.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        if tc.is_object() {
                            let tc_name = val_str(tc, "name").unwrap_or_default();
                            let tc_args = tc.get("args");
                            extract_tool_call_artifacts(
                                &tc_name,
                                tc_args,
                                &mut tool_paths,
                                &mut tool_cmds,
                            );
                            t_sums.push(summarize_tool_call(&tc_name, tc_args, "", ""));
                        }
                    }
                }
                if !cl.is_empty() {
                    assistant_msgs.push(cl.clone());
                }
                if !cl.is_empty() || !t_sums.is_empty() {
                    raw_turns.push(RawTurn {
                        role: "agent".to_owned(),
                        ts: ts_r,
                        model: mod_r,
                        text: cl,
                        tools: t_sums,
                        has_error: is_err,
                    });
                }
            } else if is_err {
                errors.push(strip_media_bloat(&c));
                if let Some(last) = raw_turns.last_mut() {
                    last.has_error = true;
                }
            }
        }
    }

    let mut texts_for_ws = user_msgs.clone();
    let a_tail = assistant_msgs.len().saturating_sub(6);
    texts_for_ws.extend(assistant_msgs[a_tail..].iter().cloned());
    texts_for_ws.extend(inp.db_m.cmds.iter().cloned());
    texts_for_ws.extend(tool_cmds.iter().cloned());
    let mut explicit_ws = inp.sm_workspaces.to_vec();
    explicit_ws.extend(tool_paths.iter().take(24).cloned());
    let (ws_can, mut raw_p) =
        infer_workspace_from_texts_with(&texts_for_ws, &explicit_ws, inp.workspace_norm);
    raw_p.extend(tool_paths);
    let mut merged_cmds = inp.db_m.cmds.clone();
    for tc in tool_cmds {
        if !merged_cmds.contains(&tc) {
            merged_cmds.push(tc);
        }
    }
    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
        aliases: &inp.workspace_norm.aliases,
        user_msgs: &user_msgs,
        assistant_msgs: &assistant_msgs,
        commands: &merged_cmds,
        raw_paths: &raw_p,
        workspace: &ws_can,
        title: inp.sm_title,
        errors: &errors,
        noise_keywords: inp.noise_keywords,
    });
    let title_eff = {
        let t = redact_secret_text(inp.sm_title, 160, true);
        if !t.is_empty() {
            t
        } else if let Some(u0) = user_msgs.first() {
            redact_secret_text(u0, 110, true)
        } else {
            inp.uid.chars().take(12).collect()
        }
    };
    let mut m_list: Vec<(String, usize)> = models_cnt.into_iter().collect();
    m_list.sort_by_key(|a| std::cmp::Reverse(a.1));
    let models: Vec<String> = m_list.into_iter().take(4).map(|(k, _)| k).collect();

    let digest = DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: inp.agent_name.to_owned(),
        id: inp.uid.to_owned(),
        title: title_eff,
        role: if inp.is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: inp.sm_parent_id.to_owned(),
        workspace: ws_can.clone(),
        last_modified_ts: inp.eff_ts,
        step_count: if inp.db_m.steps > 0 {
            inp.db_m.steps
        } else {
            inp.sm_step_count
        },
        transcript_lines: lines_cnt,
        requests: if inp.eff_reqs > 0 {
            inp.eff_reqs
        } else {
            req_cnt
        },
        models,
        tokens: DistilledTokens {
            in_tok: if inp.eff_in_tok > 0 {
                inp.eff_in_tok
            } else {
                tr_in
            },
            out_tok: if inp.eff_out_tok > 0 {
                inp.eff_out_tok
            } else {
                tr_out
            },
            cache: if inp.eff_cache_tok > 0 {
                inp.eff_cache_tok
            } else {
                tr_cache
            },
        },
        top_tools: inp.db_m.top_tools.clone(),
        headings: art.headings,
        file_paths: art.file_paths,
        symbols: art.symbols,
        commands: art.commands,
        kind_hint: art.kind_hint.clone(),
        signal_score: art.signal_score,
        user_head: user_msgs.into_iter().take(4).collect(),
        conclusions: art.conclusions,
        dialogue: compact_dialogue_turns(&raw_turns, 48, 24_000),
        errors_count: art.errors_count,
        errors_sample: art.errors_sample,
    };
    write_distilled_gz(&digest, inp.distill_gz).ok()?;
    Some(TranscriptDistillResult {
        signal_score: art.signal_score,
        kind_hint: art.kind_hint,
        ws_canonical: ws_can,
        digest,
    })
}

fn strip_rtk_wrapper(cmd: &str) -> String {
    let t = cmd.trim();
    for pfx in ["rtk err ", "rtk test ", "rtk bypass ", "rtk "] {
        if let Some(rest) = t.strip_prefix(pfx) {
            return rest.trim().to_owned();
        }
    }
    t.to_owned()
}

fn extract_tool_call_artifacts(
    name: &str,
    args_opt: Option<&Value>,
    paths_out: &mut Vec<String>,
    cmds_out: &mut Vec<String>,
) {
    let Some(obj) = args_opt.and_then(Value::as_object) else {
        return;
    };
    let push_path = |raw: &str, out: &mut Vec<String>| {
        let tr = raw.trim();
        if !tr.is_empty() && tr != "." && out.len() < 120 {
            out.push(tr.to_owned());
        }
    };
    let push_cmd = |raw: &str, out: &mut Vec<String>| {
        let clean = strip_rtk_wrapper(raw);
        if !clean.is_empty() && out.len() < 60 {
            out.push(clean);
        }
    };
    if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
        push_path(cwd, paths_out);
    }
    for k in [
        "Path",
        "AbsolutePath",
        "TargetFile",
        "SearchPath",
        "path",
        "file",
    ] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_path(s, paths_out);
        }
    }
    for k in ["CommandLine", "command", "verify"] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_cmd(s, cmds_out);
        }
    }
    if name.contains("apply_edits") {
        if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
            for ed in edits {
                if let Some(p) = ed
                    .get("path")
                    .or_else(|| ed.get("Path"))
                    .and_then(Value::as_str)
                {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("batch_search") {
        if let Some(qs) = obj.get("queries").and_then(Value::as_array) {
            for q in qs {
                if let Some(p) = q.get("path").and_then(Value::as_str) {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("run_checks") {
        if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
            for c in cmds {
                if let Some(s) = c
                    .get("command")
                    .or_else(|| c.as_str().map(|_| c))
                    .and_then(Value::as_str)
                {
                    push_cmd(s, cmds_out);
                }
            }
        }
    } else if name.contains("quick_outline") || name.contains("read_slices") {
        for key in ["paths", "outlines", "lineRanges"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let p = if key == "lineRanges" {
                            // strip trailing :start-end while keeping Windows C:\ drive prefix
                            if let Some(idx) = s.rfind(':') {
                                if idx > 2 {
                                    &s[..idx]
                                } else {
                                    s
                                }
                            } else {
                                s
                            }
                        } else {
                            s
                        };
                        push_path(p, paths_out);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_tool_call_artifacts_unpacks_agy_fast_and_strips_rtk_prefix() {
        let mut paths = Vec::new();
        let mut cmds = Vec::new();

        let apply_args = serde_json::json!({
            "cwd": "R:/CODE/pc-maintenance-rs",
            "edits": [
                { "path": "crates/maint-core/src/lib.rs" },
                { "path": "crates/maint-cli/src/main.rs" }
            ],
            "verify": "rtk err cargo test --workspace"
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_apply_edits",
            Some(&apply_args),
            &mut paths,
            &mut cmds,
        );

        let check_args = serde_json::json!({
            "commands": [
                { "name": "clippy", "command": "rtk cargo clippy" },
                { "name": "gate", "command": "npm run review:gate" }
            ]
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_run_checks",
            Some(&check_args),
            &mut paths,
            &mut cmds,
        );

        assert!(paths.iter().any(|p| p.contains("maint-core/src/lib.rs")));
        assert!(paths.iter().any(|p| p.contains("maint-cli/src/main.rs")));
        assert!(cmds.iter().any(|c| c == "cargo test --workspace"));
        assert!(cmds.iter().any(|c| c == "cargo clippy"));
        assert!(cmds.iter().any(|c| c == "npm run review:gate"));
    }
}
