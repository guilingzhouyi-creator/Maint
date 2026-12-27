use crate::core::{
    DISTILL_SCHEMA_VERSION, DistilledDigest, DistilledTokens, EngineeringArtifacts, RawTurn,
    SubagentDescriptorMeta, compact_dialogue_turns, redact_secret_text,
};
use crate::line_reader::ExtractedText;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(super) struct CodexDigestBuildInput<'a> {
    pub(super) title: &'a str,
    pub(super) sid: &'a str,
    pub(super) agent_name: &'a str,
    pub(super) eff_is_sub: bool,
    pub(super) eff_parent_id: &'a str,
    pub(super) ws_inferred: &'a str,
    pub(super) eff_ts: f64,
    pub(super) steps_n: usize,
    pub(super) eff_reqs: i64,
    pub(super) eff_in: i64,
    pub(super) eff_out: i64,
    pub(super) eff_cache: i64,
    pub(super) art: EngineeringArtifacts,
    pub(super) u_msgs: Vec<String>,
    pub(super) raw_turns: &'a [RawTurn],
    pub(super) eff_sub_meta: Option<SubagentDescriptorMeta>,
}

pub(super) fn build_codex_digest(inp: CodexDigestBuildInput<'_>) -> DistilledDigest {
    let title_eff = {
        let t = redact_secret_text(inp.title, 160, true);
        if !t.is_empty() {
            t
        } else if let Some(u0) = inp.u_msgs.first() {
            redact_secret_text(u0, 110, true)
        } else {
            inp.sid.chars().take(12).collect()
        }
    };
    DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: inp.agent_name.to_owned(),
        id: inp.sid.to_owned(),
        title: title_eff,
        role: if inp.eff_is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: inp.eff_parent_id.to_owned(),
        workspace: inp.ws_inferred.to_owned(),
        last_modified_ts: inp.eff_ts,
        step_count: inp.steps_n,
        transcript_lines: inp.steps_n,
        requests: inp.eff_reqs,
        models: Vec::new(),
        tokens: DistilledTokens {
            in_tok: inp.eff_in,
            out_tok: inp.eff_out,
            cache: inp.eff_cache,
        },
        top_tools: BTreeMap::new(),
        headings: inp.art.headings,
        file_paths: inp.art.file_paths,
        symbols: inp.art.symbols,
        commands: inp.art.commands,
        kind_hint: inp.art.kind_hint,
        signal_score: inp.art.signal_score,
        user_head: inp.u_msgs.into_iter().take(4).collect(),
        conclusions: inp.art.conclusions,
        dialogue: compact_dialogue_turns(inp.raw_turns, 48, 24_000),
        errors_count: 0,
        errors_sample: Vec::new(),
        subagent_meta: inp.eff_sub_meta,
        subagent_rollups: Vec::new(),
    }
}

#[derive(Clone, Default)]
pub(super) struct CodexStateMeta {
    pub(super) cwd: String,
    pub(super) title: String,
    pub(super) ts: f64,
    pub(super) tokens: i64,
    pub(super) archived: bool,
    pub(super) pinned: bool,
    pub(super) first_msg: String,
    pub(super) is_sub: bool,
    pub(super) parent_id: String,
    pub(super) subagent_meta: Option<SubagentDescriptorMeta>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodexThreadSpawn<'a> {
    #[serde(borrow)]
    parent_thread_id: Option<Cow<'a, str>>,
    #[serde(borrow)]
    agent_role: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodexSubagentObj<'a> {
    #[serde(borrow)]
    thread_spawn: Option<CodexThreadSpawn<'a>>,
    #[serde(borrow)]
    other: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CodexSubagentField<'a> {
    Obj(#[serde(borrow)] CodexSubagentObj<'a>),
    Str(#[serde(borrow)] Cow<'a, str>),
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodexSourceField<'a> {
    #[serde(borrow)]
    subagent: Option<CodexSubagentField<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexChangeItem<'a> {
    #[serde(borrow)]
    pub(super) path: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexThreadItemJson<'a> {
    pub(super) content: Option<ExtractedText>,
    #[serde(borrow)]
    pub(super) text: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) command: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) changes: Option<Vec<CodexChangeItem<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexTokenUsage {
    pub(super) input_tokens: i64,
    pub(super) cached_input_tokens: i64,
    pub(super) output_tokens: i64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexInfo {
    pub(super) total_token_usage: Option<CodexTokenUsage>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexPayload<'a> {
    #[serde(borrow, rename = "type")]
    pub(super) ptype: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) cwd: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) role: Option<Cow<'a, str>>,
    pub(super) content: Option<ExtractedText>,
    #[serde(borrow)]
    pub(super) arguments: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) input: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) name: Option<Cow<'a, str>>,
    pub(super) info: Option<CodexInfo>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CodexLine<'a> {
    #[serde(borrow, rename = "type")]
    pub(super) rtype: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) timestamp: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) payload: Option<CodexPayload<'a>>,
}

pub(super) fn parse_codex_subagent_source(
    source_raw: Option<&str>,
    agent_role: Option<&str>,
    agent_nick: Option<&str>,
    attached_parent: Option<&str>,
) -> (bool, String, Option<SubagentDescriptorMeta>) {
    let mut parent = attached_parent.unwrap_or("").trim().to_ascii_lowercase();
    let mut is_sub = !parent.is_empty();
    let mut type_name = String::new();
    let mut role_label = agent_role.unwrap_or("").trim().to_owned();
    if role_label.is_empty()
        && let Some(nick) = agent_nick.map(str::trim).filter(|s| !s.is_empty())
    {
        role_label = nick.to_owned();
    }
    if let Some(src) = source_raw.map(str::trim).filter(|s| !s.is_empty()) {
        if src.starts_with('{') {
            if let Ok(v) = maint_core::from_json_bytes::<CodexSourceField<'_>>(src.as_bytes())
                && let Some(sa) = v.subagent
            {
                is_sub = true;
                type_name = "subagent".to_owned();
                match sa {
                    CodexSubagentField::Obj(obj) => {
                        if let Some(ts_obj) = obj.thread_spawn {
                            if parent.is_empty() {
                                parent = ts_obj
                                    .parent_thread_id
                                    .as_deref()
                                    .unwrap_or("")
                                    .trim()
                                    .to_ascii_lowercase();
                            }
                            if role_label.is_empty() {
                                role_label = ts_obj
                                    .agent_role
                                    .as_deref()
                                    .unwrap_or("thread_spawn")
                                    .trim()
                                    .to_owned();
                            }
                        } else if let Some(oth) = obj.other
                            && role_label.is_empty()
                        {
                            role_label = oth.trim().to_owned();
                        }
                    }
                    CodexSubagentField::Str(s) => {
                        if role_label.is_empty() {
                            role_label = s.trim().to_owned();
                        }
                    }
                }
            }
        } else if src.to_ascii_lowercase().contains("subagent") {
            is_sub = true;
            type_name = "subagent".to_owned();
        }
    }
    let meta = is_sub.then(|| SubagentDescriptorMeta {
        type_name: if type_name.is_empty() {
            "subagent".to_owned()
        } else {
            type_name
        },
        role_label,
        state: String::new(),
        spawn_step_index: 0,
    });
    (is_sub, parent, meta)
}
