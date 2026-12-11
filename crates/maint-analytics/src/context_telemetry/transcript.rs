use super::probes::extract_ws_skill_name;
use maint_core::config::AgentAdapterSpec;
use maint_core::sync::write_atomic_utf8;
use maint_core::FastHashMap;
use maint_sessions::usage_ledger::now_unix_secs;
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
#[cfg(test)]
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::path::Path;
use std::sync::OnceLock;

const TRANSCRIPT_CACHE_VER: u32 = 3;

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
struct SeqCount(usize);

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
                if let Ok(sc) = serde_json::from_str::<SeqCount>(s) {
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
struct AgyFastArgsHint {
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
    line_ranges: Option<SeqCount>,
}

impl AgyFastArgsHint {
    fn count_ops(&self, tool_name: &str) -> usize {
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
struct ArgumentsHint(AgyFastArgsHint);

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
                    serde_json::from_str::<AgyFastArgsHint>(s).unwrap_or_default(),
                ))
            }
            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<ArgumentsHint, M::Error> {
                let hint =
                    AgyFastArgsHint::deserialize(de::value::MapAccessDeserializer::new(map))?;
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

#[derive(Deserialize, Default)]
#[serde(default)]
struct ToolArgsRef<'a> {
    // INTEROP_EXTERNAL: support both `Path` and `AbsolutePath` across agent tool logs.
    #[serde(borrow, rename = "Path")]
    path: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "AbsolutePath")]
    abs_path: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "TypeName")]
    type_name: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "ServerName")]
    server_name: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "ToolName")]
    tool_name: Option<Cow<'a, str>>,
    #[serde(rename = "Arguments")]
    arguments: Option<ArgumentsHint>,
    #[serde(borrow, rename = "CommandLine")]
    command_line: Option<Cow<'a, str>>,
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
    #[serde(rename = "lineRanges")]
    line_ranges: Option<SeqCount>,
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
struct OptToolArgs<'a>(Option<ToolArgsRef<'a>>);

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
                map: M,
            ) -> Result<OptToolArgs<'de>, M::Error> {
                let inner = ToolArgsRef::deserialize(de::value::MapAccessDeserializer::new(map))?;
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
struct ToolCallRef<'a> {
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    args: OptToolArgs<'a>,
}

fn matches_tracked_batch_server(name: &str, tracked_batch_tools: &[String]) -> bool {
    tracked_batch_tools.iter().any(|t| {
        let tr = t.trim();
        !tr.is_empty() && (name == tr || name.starts_with(tr))
    })
}

fn process_tool_calls_into(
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
                if let Some(srv) = it.next() {
                    if !srv.is_empty() {
                        *rec.mcp_calls.entry(srv.to_owned()).or_insert(0) += 1;
                    }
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
struct ToolCallsField<'a>(Vec<ToolCallRef<'a>>);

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
                // Deserialize owned JSON strings cleanly when agent logs stringify `tool_calls`.
                let parsed: Vec<ToolCallRefOwned> = serde_json::from_str(s).unwrap_or_default();
                Ok(ToolCallsField(
                    parsed.into_iter().map(ToolCallRef::from).collect(),
                ))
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

#[derive(Deserialize, Default)]
#[serde(default)]
struct ToolCallRefOwned {
    name: Option<String>,
    args: OptToolArgsOwned,
}

#[derive(Default)]
struct OptToolArgsOwned(Option<ToolArgsOwned>);

impl<'de> Deserialize<'de> for OptToolArgsOwned {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptToolArgsOwned;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object or ignored")
            }
            fn visit_map<M: de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<OptToolArgsOwned, M::Error> {
                Ok(OptToolArgsOwned(Some(ToolArgsOwned::deserialize(
                    de::value::MapAccessDeserializer::new(map),
                )?)))
            }
            fn visit_none<E: de::Error>(self) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<OptToolArgsOwned, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptToolArgsOwned(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ToolArgsOwned {
    #[serde(rename = "Path")]
    path: Option<String>,
    #[serde(rename = "AbsolutePath")]
    abs_path: Option<String>,
    #[serde(rename = "TypeName")]
    type_name: Option<String>,
    #[serde(rename = "ServerName")]
    server_name: Option<String>,
    #[serde(rename = "ToolName")]
    tool_name: Option<String>,
    #[serde(rename = "Arguments")]
    arguments: Option<ArgumentsHint>,
    #[serde(rename = "CommandLine")]
    command_line: Option<String>,
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
    #[serde(rename = "lineRanges")]
    line_ranges: Option<SeqCount>,
}

impl<'a> From<ToolCallRefOwned> for ToolCallRef<'a> {
    fn from(o: ToolCallRefOwned) -> Self {
        Self {
            name: o.name.map(Cow::Owned),
            args: OptToolArgs(o.args.0.map(|a| ToolArgsRef {
                path: a.path.map(Cow::Owned),
                abs_path: a.abs_path.map(Cow::Owned),
                type_name: a.type_name.map(Cow::Owned),
                server_name: a.server_name.map(Cow::Owned),
                tool_name: a.tool_name.map(Cow::Owned),
                arguments: a.arguments,
                command_line: a.command_line.map(Cow::Owned),
                queries: a.queries,
                edits: a.edits,
                commands: a.commands,
                paths: a.paths,
                outlines: a.outlines,
                slices: a.slices,
                line_ranges: a.line_ranges,
            })),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PlannerLine<'a> {
    input_tokens: i64,
    cache_read_tokens: i64,
    #[serde(borrow)]
    tool_calls: ToolCallsField<'a>,
}

#[cfg(test)]
fn count_agy_fast_logical_ops(tool_name: &str, args: &Value) -> usize {
    let parsed: ArgumentsHint = serde_json::from_value(args.clone()).unwrap_or_default();
    parsed.0.count_ops(tool_name)
}

fn planner_finder() -> &'static memchr::memmem::Finder<'static> {
    static F: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
    F.get_or_init(|| memchr::memmem::Finder::new(b"\"PLANNER_RESPONSE\""))
}

pub(super) fn parse_one_transcript(
    tpath: &Path,
    size: u64,
    mtime: f64,
    tracked_batch_tools: &[String],
) -> TranscriptCacheEntry {
    let mut rec = TranscriptCacheEntry {
        schema: TRANSCRIPT_CACHE_VER,
        size,
        mtime,
        ..Default::default()
    };
    let finder = planner_finder();
    let Ok(f) = File::open(tpath) else { return rec };
    let _ = maint_core::for_each_line_memchr(f, |_, line_bytes| {
        if finder.find(line_bytes).is_none() {
            return;
        }
        let Ok(pl) = serde_json::from_slice::<PlannerLine<'_>>(line_bytes) else {
            return;
        };
        rec.steps += 1;
        rec.sum_in += pl.input_tokens;
        rec.sum_cache += pl.cache_read_tokens;
        process_tool_calls_into(&pl.tool_calls.0, tracked_batch_tools, &mut rec);
    });
    rec
}

#[derive(Default)]
struct StringInterner {
    map: FastHashMap<String, usize>,
    names: Vec<String>,
}

impl StringInterner {
    fn intern(&mut self, s: &str) -> usize {
        if let Some(&id) = self.map.get(s) {
            id
        } else {
            let id = self.names.len();
            self.names.push(s.to_owned());
            self.map.insert(s.to_owned(), id);
            id
        }
    }

    #[inline]
    fn get_id(&self, s: &str) -> Option<usize> {
        self.map.get(s).copied()
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct SkillAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
    pub(super) r14d: usize,
    pub(super) sessions: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct SubAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
    pub(super) sessions: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct McpAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
}

pub(super) struct TranscriptAgg {
    pub(super) sessions_total: usize,
    pub(super) sessions_30d: usize,
    pub(super) steps_30d: usize,
    pub(super) sum_in_30d: i64,
    pub(super) sum_cache_30d: i64,
    pub(super) batch_tool_calls_30d: usize,
    pub(super) batch_tool_ops_30d: usize,
    pub(super) batch_tool_cli_30d: usize,
    skill_interner: StringInterner,
    skill_rows: Vec<SkillAggRow>,
    sub_interner: StringInterner,
    sub_rows: Vec<SubAggRow>,
    mcp_interner: StringInterner,
    mcp_rows: Vec<McpAggRow>,
}

impl TranscriptAgg {
    fn new() -> Self {
        Self {
            sessions_total: 0,
            sessions_30d: 0,
            steps_30d: 0,
            sum_in_30d: 0,
            sum_cache_30d: 0,
            batch_tool_calls_30d: 0,
            batch_tool_ops_30d: 0,
            batch_tool_cli_30d: 0,
            skill_interner: StringInterner::default(),
            skill_rows: Vec::new(),
            sub_interner: StringInterner::default(),
            sub_rows: Vec::new(),
            mcp_interner: StringInterner::default(),
            mcp_rows: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn skill_stats(&self, name: &str) -> SkillAggRow {
        self.skill_interner
            .get_id(name)
            .map_or_else(SkillAggRow::default, |id| self.skill_rows[id])
    }

    #[inline]
    pub(super) fn sub_stats(&self, preset: &str) -> SubAggRow {
        self.sub_interner
            .get_id(preset)
            .map_or_else(SubAggRow::default, |id| self.sub_rows[id])
    }

    pub(super) fn sum_mcp_matching(&self, needle_lower: &str) -> (usize, usize) {
        let mut c30 = 0usize;
        let mut call = 0usize;
        for (idx, name) in self.mcp_interner.names.iter().enumerate() {
            if name.to_ascii_lowercase().contains(needle_lower) {
                c30 += self.mcp_rows[idx].r30d;
                call += self.mcp_rows[idx].all;
            }
        }
        (c30, call)
    }
}

pub(super) fn collect_transcript_telemetry(
    home: &Path,
    adapters: &[AgentAdapterSpec],
    cache_path: &Path,
    rolling_days: i64,
    recent_days: i64,
    tracked_batch_tools: &[String],
) -> (TranscriptAgg, usize) {
    let roam_app = std::env::var("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    let mut brain_dirs: Vec<std::path::PathBuf> = Vec::new();
    for ad in adapters {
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
    let cache: FastHashMap<String, TranscriptCacheEntry> = if brain_dirs.is_empty() {
        FastHashMap::default()
    } else {
        maint_core::sync::read_json_no_bom(cache_path).unwrap_or_default()
    };

    let now = now_unix_secs();
    let mut new_cache: BTreeMap<String, TranscriptCacheEntry> = BTreeMap::new();
    let mut agg = TranscriptAgg::new();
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
        crate::pool::run_in_default_bounded_pool(|| {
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
                            parse_one_transcript(&tpath, sz, mt, tracked_batch_tools)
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
            agg.batch_tool_calls_30d += rec.batch_tool_calls;
            agg.batch_tool_ops_30d += rec.batch_tool_logical_ops;
            agg.batch_tool_cli_30d += rec.batch_tool_cli_calls;
        }
        for (sk, cnt) in &rec.skill_reads {
            let id = agg.skill_interner.intern(sk);
            if id >= agg.skill_rows.len() {
                agg.skill_rows.resize_with(id + 1, SkillAggRow::default);
            }
            let row = &mut agg.skill_rows[id];
            row.all += *cnt;
            row.sessions += 1;
            if in_roll {
                row.r30d += *cnt;
            }
            if in_recent {
                row.r14d += *cnt;
            }
        }
        for (sb, cnt) in &rec.subagent_calls {
            let id = agg.sub_interner.intern(sb);
            if id >= agg.sub_rows.len() {
                agg.sub_rows.resize_with(id + 1, SubAggRow::default);
            }
            let row = &mut agg.sub_rows[id];
            row.all += *cnt;
            row.sessions += 1;
            if in_roll {
                row.r30d += *cnt;
            }
        }
        for (mc, cnt) in &rec.mcp_calls {
            let id = agg.mcp_interner.intern(mc);
            if id >= agg.mcp_rows.len() {
                agg.mcp_rows.resize_with(id + 1, McpAggRow::default);
            }
            let row = &mut agg.mcp_rows[id];
            row.all += *cnt;
            if in_roll {
                row.r30d += *cnt;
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
