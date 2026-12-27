mod db_fallback;

pub use db_fallback::{distill_antigravity_db_fallback, extract_tool_call_artifacts};

use super::protobuf_db::AgyDbMetrics;
use crate::core::{
    DISTILL_SCHEMA_VERSION, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    SubagentDescriptorMeta, WorkspaceNormCfg, compact_dialogue_turns,
    extract_engineering_artifacts, infer_workspace_from_texts_with, redact_secret_text,
    strip_boilerplate, strip_media_bloat, summarize_tool_call, write_distilled_gz,
};
use maint_core::FastHashMap;
use serde::Deserialize;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Default)]
struct NonEmptyJsonField(bool);

impl<'de> Deserialize<'de> for NonEmptyJsonField {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NonEmptyVisitor;
        impl<'de> Visitor<'de> for NonEmptyVisitor {
            type Value = NonEmptyJsonField;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(false))
            }
            fn visit_none<E: de::Error>(self) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(false))
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> Result<NonEmptyJsonField, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(!v.is_empty()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<NonEmptyJsonField, A::Error> {
                let first = seq.next_element::<IgnoredAny>()?.is_some();
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(NonEmptyJsonField(first))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<NonEmptyJsonField, A::Error> {
                let first = map.next_key::<IgnoredAny>()?.is_some();
                if first {
                    let _ = map.next_value::<IgnoredAny>()?;
                    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                }
                Ok(NonEmptyJsonField(first))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(true))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(true))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(true))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<NonEmptyJsonField, E> {
                Ok(NonEmptyJsonField(true))
            }
        }
        deserializer.deserialize_any(NonEmptyVisitor)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AgToolCall<'a> {
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    args: Option<Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AgTranscriptLine<'a> {
    #[serde(borrow, rename = "type")]
    rec_type: Option<Cow<'a, str>>,
    #[serde(borrow)]
    content: Option<Cow<'a, str>>,
    #[serde(borrow)]
    created_at: Option<Cow<'a, str>>,
    #[serde(borrow)]
    status: Option<Cow<'a, str>>,
    #[serde(borrow)]
    model: Option<Cow<'a, str>>,
    error_details: NonEmptyJsonField,
    input_tokens: i64,
    output_tokens: i64,
    cache_read_tokens: i64,
    #[serde(borrow)]
    tool_calls: Option<Vec<Option<AgToolCall<'a>>>>,
}

pub struct TranscriptDistillInput<'a> {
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
    pub subagent_meta: Option<&'a SubagentDescriptorMeta>,
    pub wire_map: Option<&'a maint_core::config::session_cfg::ProtobufWireMapSpec>,
}

pub struct TranscriptDistillResult {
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
        let mut rdr =
            BufReader::with_capacity(maint_core::config::catalog::DEFAULT_IO_BUF_BYTES, f);
        let mut ln = String::with_capacity(4096);
        loop {
            ln.clear();
            let Ok(n) = rdr.read_line(&mut ln) else {
                break;
            };
            if n == 0 {
                break;
            }
            let t_ln = ln.trim();
            if t_ln.is_empty() {
                continue;
            }
            lines_cnt += 1;
            let Ok(rec) = maint_core::from_json_bytes::<AgTranscriptLine<'_>>(t_ln.as_bytes())
            else {
                continue;
            };
            let rt = rec.rec_type.as_deref().unwrap_or("");
            let c = rec.content.as_deref().unwrap_or("");
            let ts_r = rec.created_at.as_deref().unwrap_or("");
            let is_err = rec
                .status
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
                || rec.error_details.0;
            if rt == "USER_INPUT" {
                let cl = strip_boilerplate(c);
                if !cl.is_empty() {
                    user_msgs.push(redact_secret_text(&cl, 450, true));
                    raw_turns.push(RawTurn {
                        role: "user".to_owned(),
                        ts: ts_r.to_owned(),
                        text: cl,
                        ..Default::default()
                    });
                }
            } else if rt == "PLANNER_RESPONSE" {
                req_cnt += 1;
                let mod_r = rec.model.as_deref().unwrap_or("");
                if !mod_r.is_empty() {
                    if let Some(cnt) = models_cnt.get_mut(mod_r) {
                        *cnt += 1;
                    } else {
                        models_cnt.insert(mod_r.to_owned(), 1);
                    }
                }
                tr_in += rec.input_tokens;
                tr_out += rec.output_tokens;
                tr_cache += rec.cache_read_tokens;
                let cl = strip_boilerplate(c);
                let mut t_sums = Vec::new();
                if let Some(tcs) = rec.tool_calls {
                    for tc in tcs.into_iter().flatten() {
                        let tc_name = tc.name.as_deref().unwrap_or("");
                        let tc_args = tc.args.as_ref();
                        extract_tool_call_artifacts(
                            tc_name,
                            tc_args,
                            &mut tool_paths,
                            &mut tool_cmds,
                        );
                        t_sums.push(summarize_tool_call(tc_name, tc_args, "", ""));
                    }
                }
                if !cl.is_empty() {
                    assistant_msgs.push(cl.clone());
                }
                if !cl.is_empty() || !t_sums.is_empty() {
                    raw_turns.push(RawTurn {
                        role: "agent".to_owned(),
                        ts: ts_r.to_owned(),
                        model: mod_r.to_owned(),
                        text: cl,
                        tools: t_sums,
                        has_error: is_err,
                    });
                }
            } else if is_err {
                errors.push(strip_media_bloat(c));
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
        subagent_meta: inp.subagent_meta.cloned(),
        subagent_rollups: Vec::new(),
    };
    write_distilled_gz(&digest, inp.distill_gz).ok()?;
    Some(TranscriptDistillResult {
        signal_score: art.signal_score,
        kind_hint: art.kind_hint,
        ws_canonical: ws_can,
        digest,
    })
}
