use super::probes::extract_ws_skill_name;
pub(super) use super::transcript_owned::PlannerLine;
use super::transcript_owned::ToolCallRefOwned;
pub use super::transcript_owned::count_batch_tool_logical_ops;
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

pub(super) const TRANSCRIPT_CACHE_VER: u32 = 3;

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
    #[serde(rename = "batchToolCalls", default)]
    pub batch_tool_calls: usize,
    #[serde(rename = "batchToolLogicalOps", default)]
    pub batch_tool_logical_ops: usize,
    #[serde(rename = "batchToolCliCalls", default)]
    pub batch_tool_cli_calls: usize,
    #[serde(rename = "skillReads")]
    pub skill_reads: BTreeMap<String, usize>,
    #[serde(rename = "subagentCalls")]
    pub subagent_calls: BTreeMap<String, usize>,
    #[serde(rename = "mcpCalls")]
    pub mcp_calls: BTreeMap<String, usize>,
}

#[derive(Default, Clone, Copy)]
pub(super) struct SeqCount(usize);

impl<'de> Deserialize<'de> for SeqCount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqCountVisitor;
        impl<'de> Visitor<'de> for SeqCountVisitor {
            type Value = SeqCount;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence or non-sequence")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SeqCount, A::Error> {
                let mut n = 0usize;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    n += 1;
                }
                Ok(SeqCount(n))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<SeqCount, E> {
                if let Ok(sc) = maint_core::from_json_bytes::<SeqCount>(s.as_bytes()) {
                    Ok(sc)
                } else {
                    Ok(SeqCount(0))
                }
            }
            fn visit_none<E: de::Error>(self) -> Result<SeqCount, E> {
                Ok(SeqCount(0))
            }
            fn visit_unit<E: de::Error>(self) -> Result<SeqCount, E> {
                Ok(SeqCount(0))
            }
            fn visit_map<M: de::MapAccess<'de>>(self, mut m: M) -> Result<SeqCount, M::Error> {
                while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(SeqCount(0))
            }
        }
        deserializer.deserialize_any(SeqCountVisitor)
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct BatchToolArgsHint {
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
    line_ranges: Option<SeqCount>,
}

impl BatchToolArgsHint {
    pub(super) fn count_ops(&self, tool_name: &str) -> usize {
        if tool_name.ends_with("batch_search") || tool_name == "batch_search" {
            return self.queries.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("apply_edits") || tool_name == "apply_edits" {
            return self.edits.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("run_checks") || tool_name == "run_checks" {
            return self.commands.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("quick_outline") || tool_name == "quick_outline" {
            return self.paths.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("read_slices") || tool_name == "read_slices" {
            let o = self.outlines.map_or(0, |c| c.0);
            let s = self.slices.map_or(0, |c| c.0);
            let lr = self.line_ranges.map_or(0, |c| c.0);
            return (o + s + lr).max(1);
        }
        1
    }
}

#[derive(Default)]
pub(super) struct ArgumentsHint(pub(super) BatchToolArgsHint);

impl<'de> Deserialize<'de> for ArgumentsHint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ArgumentsHint;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object or json string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<ArgumentsHint, E> {
                Ok(ArgumentsHint(
                    maint_core::from_json_bytes::<BatchToolArgsHint>(s.as_bytes())
                        .unwrap_or_default(),
                ))
            }
            fn visit_map<M: de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<ArgumentsHint, M::Error> {
                let mut hint = BatchToolArgsHint::default();
                while let Some(k) = map.next_key::<Cow<'de, str>>()? {
                    match k.as_ref() {
                        "queries" => hint.queries = map.next_value()?,
                        "edits" => hint.edits = map.next_value()?,
                        "commands" => hint.commands = map.next_value()?,
                        "paths" => hint.paths = map.next_value()?,
                        "outlines" => hint.outlines = map.next_value()?,
                        "slices" => hint.slices = map.next_value()?,
                        "lineRanges" => hint.line_ranges = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(ArgumentsHint(hint))
            }
            fn visit_none<E: de::Error>(self) -> Result<ArgumentsHint, E> {
                Ok(ArgumentsHint::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<ArgumentsHint, E> {
                Ok(ArgumentsHint::default())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ArgumentsHint, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ArgumentsHint::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
pub(super) struct ToolArgsRef<'a> {
    pub(super) path: Option<Cow<'a, str>>,
    pub(super) abs_path: Option<Cow<'a, str>>,
    pub(super) type_name: Option<Cow<'a, str>>,
    pub(super) server_name: Option<Cow<'a, str>>,
    pub(super) tool_name: Option<Cow<'a, str>>,
    pub(super) arguments: Option<ArgumentsHint>,
    pub(super) command_line: Option<Cow<'a, str>>,
    pub(super) queries: Option<SeqCount>,
    pub(super) edits: Option<SeqCount>,
    pub(super) commands: Option<SeqCount>,
    pub(super) paths: Option<SeqCount>,
    pub(super) outlines: Option<SeqCount>,
    pub(super) slices: Option<SeqCount>,
    pub(super) line_ranges: Option<SeqCount>,
}

impl ToolArgsRef<'_> {
    fn count_direct_ops(&self, tool_name: &str) -> usize {
        if tool_name.ends_with("batch_search") || tool_name == "batch_search" {
            return self.queries.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("apply_edits") || tool_name == "apply_edits" {
            return self.edits.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("run_checks") || tool_name == "run_checks" {
            return self.commands.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("quick_outline") || tool_name == "quick_outline" {
            return self.paths.map_or(1, |c| c.0).max(1);
        }
        if tool_name.ends_with("read_slices") || tool_name == "read_slices" {
            let o = self.outlines.map_or(0, |c| c.0);
            let s = self.slices.map_or(0, |c| c.0);
            let lr = self.line_ranges.map_or(0, |c| c.0);
            return (o + s + lr).max(1);
        }
        1
    }
}

#[derive(Default)]
pub(super) struct OptToolArgs<'a>(pub(super) Option<ToolArgsRef<'a>>);

impl<'de: 'a, 'a> Deserialize<'de> for OptToolArgs<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptToolArgs<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object or ignored")
            }
            fn visit_map<M: de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<OptToolArgs<'de>, M::Error> {
                let mut inner = ToolArgsRef::default();
                while let Some(k) = map.next_key::<Cow<'de, str>>()? {
                    match k.as_ref() {
                        "Path" => inner.path = map.next_value()?,
                        "AbsolutePath" => inner.abs_path = map.next_value()?,
                        "TypeName" => inner.type_name = map.next_value()?,
                        "ServerName" => inner.server_name = map.next_value()?,
                        "ToolName" => inner.tool_name = map.next_value()?,
                        "Arguments" => inner.arguments = map.next_value()?,
                        "CommandLine" => inner.command_line = map.next_value()?,
                        "queries" => inner.queries = map.next_value()?,
                        "edits" => inner.edits = map.next_value()?,
                        "commands" => inner.commands = map.next_value()?,
                        "paths" => inner.paths = map.next_value()?,
                        "outlines" => inner.outlines = map.next_value()?,
                        "slices" => inner.slices = map.next_value()?,
                        "lineRanges" => inner.line_ranges = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(OptToolArgs(Some(inner)))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<OptToolArgs<'de>, E> {
                Ok(OptToolArgs(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<OptToolArgs<'de>, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptToolArgs(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct ToolCallRef<'a> {
    #[serde(borrow)]
    pub(super) name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub(super) args: OptToolArgs<'a>,
}

fn matches_tracked_batch_server(name: &str, tracked_batch_tools: &[String]) -> bool {
    tracked_batch_tools.iter().any(|t| {
        let tr = t.trim();
        !tr.is_empty() && (name == tr || name.starts_with(tr))
    })
}

pub(super) fn process_tool_calls_into(
    tcs: &[ToolCallRef<'_>],
    tracked_batch_tools: &[String],
    rec: &mut TranscriptCacheEntry,
) {
    for tc in tcs {
        let Some(name) = tc.name.as_deref() else {
            continue;
        };
        let Some(ref args) = tc.args.0 else { continue };
        match name {
            "read_file" | "view_file" => {
                let raw_p = args.path.as_deref().or(args.abs_path.as_deref());
                if let Some(rp) = raw_p {
                    let cleaned = rp.trim().trim_matches('"');
                    if let Some(sk) = extract_ws_skill_name(cleaned) {
                        *rec.skill_reads.entry(sk.to_owned()).or_insert(0) += 1;
                    }
                }
            }
            "invoke_subagent" => {
                let tn = args
                    .type_name
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');
                if !tn.is_empty() && tn.len() < 60 {
                    *rec.subagent_calls.entry(tn.to_owned()).or_insert(0) += 1;
                }
            }
            "call_mcp_tool" => {
                let sn = args
                    .server_name
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');
                if !sn.is_empty() {
                    *rec.mcp_calls.entry(sn.to_owned()).or_insert(0) += 1;
                }
                if matches_tracked_batch_server(sn, tracked_batch_tools) {
                    rec.batch_tool_calls += 1;
                    let tn = args.tool_name.as_deref().unwrap_or("");
                    let ops = args.arguments.as_ref().map_or(1, |h| h.0.count_ops(tn));
                    rec.batch_tool_logical_ops += ops;
                }
            }
            "run_command" => {
                let cmd = args.command_line.as_deref().unwrap_or("");
                if cmd.contains("--cli")
                    && tracked_batch_tools
                        .iter()
                        .any(|t| !t.trim().is_empty() && cmd.contains(t.trim()))
                {
                    rec.batch_tool_cli_calls += 1;
                }
            }
            other if other.starts_with("mcp_") => {
                let mut it = other.split('_');
                let _ = it.next();
                if let Some(srv) = it.next()
                    && !srv.is_empty()
                {
                    *rec.mcp_calls.entry(srv.to_owned()).or_insert(0) += 1;
                }
                let trimmed = other.trim_start_matches("mcp_");
                if matches_tracked_batch_server(trimmed, tracked_batch_tools) {
                    rec.batch_tool_calls += 1;
                    rec.batch_tool_logical_ops += args.count_direct_ops(other);
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
pub(super) struct ToolCallsField<'a>(pub(super) Vec<ToolCallRef<'a>>);

impl<'de: 'a, 'a> Deserialize<'de> for ToolCallsField<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ToolCallsField<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("array or json string")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<ToolCallsField<'de>, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<ToolCallRef<'de>>()? {
                    out.push(item);
                }
                Ok(ToolCallsField(out))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<ToolCallsField<'de>, E> {
                if s.is_empty() || s == "[]" {
                    return Ok(ToolCallsField(Vec::new()));
                }
                let parsed: Vec<ToolCallRef<'_>> =
                    maint_core::from_json_bytes::<Vec<ToolCallRefOwned>>(s.as_bytes())
                        .unwrap_or_default()
                        .into_iter()
                        .map(ToolCallRef::from)
                        .collect();
                Ok(ToolCallsField(parsed))
            }
            fn visit_none<E: de::Error>(self) -> Result<ToolCallsField<'de>, E> {
                Ok(ToolCallsField(Vec::new()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<ToolCallsField<'de>, E> {
                Ok(ToolCallsField(Vec::new()))
            }
        }
        deserializer.deserialize_any(V)
    }
}
