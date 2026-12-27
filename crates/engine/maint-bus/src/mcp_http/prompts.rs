//! Static T0 read-only MCP prompt catalog for Open Telemetry Bus Streamable HTTP `/mcp`.

use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
struct PromptArgSpec {
    name: &'static str,
    description: &'static str,
    required: bool,
}

#[derive(Serialize)]
struct PromptListEntry {
    name: &'static str,
    description: &'static str,
    arguments: &'static [PromptArgSpec],
}

#[derive(Serialize)]
struct PromptTextContent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct PromptMessage<'a> {
    role: &'static str,
    content: PromptTextContent<'a>,
}

#[derive(Serialize)]
struct PromptReply<'a> {
    description: &'static str,
    messages: [PromptMessage<'a>; 1],
}

const TELEMETRY_BRIEF_ARGS: &[PromptArgSpec] = &[PromptArgSpec {
    name: "window",
    description: "Window preset (rolling_24h, rolling_7d)",
    required: false,
}];

const EMPTY_PROMPT_ARGS: &[PromptArgSpec] = &[];

const OPEN_BUS_PROMPTS: &[PromptListEntry] = &[
    PromptListEntry {
        name: "telemetry_health_brief",
        description: "Read-only T0 telemetry digest and log health assessment over Open Bus.",
        arguments: TELEMETRY_BRIEF_ARGS,
    },
    PromptListEntry {
        name: "audit_triage_readonly",
        description: "Inspect latest cached audit verdict, runtime daemons, and warning clusters.",
        arguments: EMPTY_PROMPT_ARGS,
    },
];

pub(super) fn open_bus_prompts_list() -> Value {
    maint_core::to_json_value(OPEN_BUS_PROMPTS).unwrap_or(Value::Null)
}

pub(super) fn open_bus_get_prompt(name: &str, args: &Value) -> Result<Value, (i64, String)> {
    match name {
        "telemetry_health_brief" => {
            let win = args
                .get("window")
                .and_then(Value::as_str)
                .unwrap_or("rolling_7d");
            let text = format!(
                "Query maint_telemetry(kind='digest', section='summary', window='{win}') and maint_observe(action='inspect', target='logs_health'), then summarize anomalies without proposing unapproved mutations."
            );
            maint_core::to_json_value(PromptReply {
                description: "T0 telemetry brief prompt over Open Bus HTTP MCP",
                messages: [PromptMessage {
                    role: "user",
                    content: PromptTextContent {
                        kind: maint_protocol::strings::CONTENT_TYPE_TEXT,
                        text: &text,
                    },
                }],
            })
            .map_err(|e| (-32603, e.to_string()))
        }
        "audit_triage_readonly" => maint_core::to_json_value(PromptReply {
            description: "T0 cached audit triage prompt over Open Bus HTTP MCP",
            messages: [PromptMessage {
                role: "user",
                content: PromptTextContent {
                    kind: maint_protocol::strings::CONTENT_TYPE_TEXT,
                    text: "Call maint_observe(action='audit', cachedOnly=true), maint_observe(action='inspect', target='daemons'), and maint_telemetry(kind='logs', section='summary'), then report concrete constraint status and log clusters.",
                },
            }],
        })
        .map_err(|e| (-32603, e.to_string())),
        other => Err((-32602, format!("unknown prompt `{other}`"))),
    }
}
