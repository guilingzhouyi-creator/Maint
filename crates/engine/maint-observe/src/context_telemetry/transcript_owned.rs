use super::transcript_types::{
    ArgumentsHint, OptToolArgs, SeqCount, ToolArgsRef, ToolCallRef, ToolCallsField,
};
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct ToolCallRefOwned {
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
                mut map: M,
            ) -> Result<OptToolArgsOwned, M::Error> {
                let mut out = ToolArgsOwned::default();
                while let Some(k) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match k.as_ref() {
                        "Path" => out.path = map.next_value()?,
                        "AbsolutePath" => out.abs_path = map.next_value()?,
                        "TypeName" => out.type_name = map.next_value()?,
                        "ServerName" => out.server_name = map.next_value()?,
                        "ToolName" => out.tool_name = map.next_value()?,
                        "Arguments" => out.arguments = map.next_value()?,
                        "CommandLine" => out.command_line = map.next_value()?,
                        "queries" => out.queries = map.next_value()?,
                        "edits" => out.edits = map.next_value()?,
                        "commands" => out.commands = map.next_value()?,
                        "paths" => out.paths = map.next_value()?,
                        "outlines" => out.outlines = map.next_value()?,
                        "slices" => out.slices = map.next_value()?,
                        "lineRanges" => out.line_ranges = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(OptToolArgsOwned(Some(out)))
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

#[derive(Default)]
struct ToolArgsOwned {
    path: Option<String>,
    abs_path: Option<String>,
    type_name: Option<String>,
    server_name: Option<String>,
    tool_name: Option<String>,
    arguments: Option<ArgumentsHint>,
    command_line: Option<String>,
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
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
pub(super) struct PlannerLine<'a> {
    pub(super) input_tokens: i64,
    pub(super) cache_read_tokens: i64,
    #[serde(borrow)]
    pub(super) tool_calls: ToolCallsField<'a>,
}

#[doc(hidden)]
pub fn count_batch_tool_logical_ops(tool_name: &str, args: &Value) -> usize {
    let parsed: ArgumentsHint = maint_core::config::parse_json_value(args).unwrap_or_default();
    parsed.0.count_ops(tool_name)
}
