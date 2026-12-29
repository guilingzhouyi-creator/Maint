//! MCP 2026-07-28 response formatting, tool projection filtering, cursor pagination,
//! and protocol catalog payloads.

pub use super::rpc_error::{
    McpToolCallErr, McpToolCallResult, build_redacted_error_envelope, build_rpc_protocol_err,
    redact_error_envelope,
};

use super::catalog::{MCP_TOOL_CATALOG, McpToolCatalogEntry};
use super::writer::{LimitedStringWriter, bound_mcp_response_payload};
use super::{
    ALL_MCP_CLUSTERS, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES, SUPPORTED_MCP_VERSIONS,
};
use maint_core::error::MaintErrorEnvelope;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterCatalogItem {
    id: &'static str,
    description: &'static str,
    tool_count: usize,
    tools: Vec<&'static McpToolCatalogEntry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogLimits {
    max_stdio_line_bytes: usize,
    max_response_bytes: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolCatalogPayload<'a> {
    ok: bool,
    schema_version: &'static str,
    protocol_versions: &'static [&'static str],
    active_profile: &'a str,
    expose_mutations: bool,
    limits: CatalogLimits,
    clusters: Vec<ClusterCatalogItem>,
}

#[derive(Serialize)]
struct ResourceLinkAnnotations<'a> {
    audience: [&'static str; 1],
    priority: f64,
    #[serde(rename = "lastModified")]
    last_modified: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLinkItem<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    uri: &'a str,
    name: &'a str,
    mime_type: &'static str,
    annotations: ResourceLinkAnnotations<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceReadEntry<'a> {
    uri: &'a str,
    mime_type: &'a str,
    text: String,
}

#[derive(Serialize)]
struct ResourceReadEnvelope<'a> {
    contents: [ResourceReadEntry<'a>; 1],
}

const MAX_TOOL_SUMMARY_BYTES: usize = 120;

/// Construct the canonical `maint://protocol/catalog` payload describing the 6 MCP clusters & profile matrix.
#[must_use]
pub fn build_mcp_protocol_catalog_payload(exposure_profile: &str, expose_mutations: bool) -> Value {
    let clusters: Vec<ClusterCatalogItem> = ALL_MCP_CLUSTERS
        .iter()
        .map(|c| {
            let tools: Vec<&'static McpToolCatalogEntry> = MCP_TOOL_CATALOG
                .iter()
                .filter(|t| t.cluster == *c)
                .collect();
            ClusterCatalogItem {
                id: c.as_str(),
                description: c.description(),
                tool_count: tools.len(),
                tools,
            }
        })
        .collect();
    maint_core::to_json_value(ProtocolCatalogPayload {
        ok: true,
        schema_version: "2.0",
        protocol_versions: &SUPPORTED_MCP_VERSIONS,
        active_profile: exposure_profile,
        expose_mutations,
        limits: CatalogLimits {
            max_stdio_line_bytes: MAX_MCP_STDIO_LINE_BYTES,
            max_response_bytes: MAX_MCP_RESPONSE_BYTES,
        },
        clusters,
    })
    .unwrap_or(Value::Null)
}

/// Negotiate the highest mutually supported MCP protocol version (`2026-07-28` only).
#[must_use]
pub fn negotiate_mcp_protocol_version(requested: &str) -> &'static str {
    SUPPORTED_MCP_VERSIONS
        .iter()
        .copied()
        .find(|&v| v == requested)
        .unwrap_or(SUPPORTED_MCP_VERSIONS[0])
}

/// Paginate a JSON array using opaque MCP `cursor` (`off:<usize>`) and `page_size`.
pub fn paginate_mcp_array(
    items: Value,
    cursor: Option<&str>,
    page_size: usize,
) -> std::result::Result<(Value, Option<String>), String> {
    let Value::Array(vec) = items else {
        return Ok((items, None));
    };
    let eff_page = page_size.max(1);
    let offset = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
        None => 0usize,
        Some(raw) => raw
            .strip_prefix(crate::strings::MCP_CURSOR_OFFSET_PREFIX)
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(|| format!("invalid pagination cursor `{raw}`"))?,
    };
    if offset == 0 && vec.len() <= eff_page {
        return Ok((Value::Array(vec), None));
    }
    if offset >= vec.len() {
        return Ok((Value::Array(Vec::new()), None));
    }
    let end = offset.saturating_add(eff_page).min(vec.len());
    let next =
        (end < vec.len()).then(|| format!("{}{end}", crate::strings::MCP_CURSOR_OFFSET_PREFIX));
    Ok((Value::Array(vec[offset..end].to_vec()), next))
}

fn validate_cluster_filter(cluster: Option<&str>) -> std::result::Result<(), String> {
    if let Some(c) = cluster
        && !ALL_MCP_CLUSTERS.iter().any(|k| k.as_str() == c)
    {
        return Err(format!(
            "unknown MCP cluster `{c}` (expected: observe, telemetry, remediate, storage_policy, control_plane, extensions)"
        ));
    }
    Ok(())
}

fn compact_tool_in_place(obj: &mut serde_json::Map<String, Value>) {
    let mut empty_schema = Map::with_capacity(1);
    empty_schema.insert("type".to_owned(), Value::String("object".to_owned()));
    obj.insert("inputSchema".to_owned(), Value::Object(empty_schema));
    obj.remove("outputSchema");
    if let Some(meta) = obj
        .entry("_meta".to_owned())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
    {
        meta.insert("compactSchema".to_owned(), Value::Bool(true));
        meta.insert(
            "schemaUri".to_owned(),
            Value::String(crate::strings::URI_MCP_PROTOCOL_CATALOG.to_owned()),
        );
    }
}

/// Filter and optionally compact a borrowed MCP `tools/list` array without cloning excluded tools.
pub fn filter_mcp_tools_ref(
    tools: &Value,
    cluster: Option<&str>,
    compact: bool,
) -> std::result::Result<Value, String> {
    validate_cluster_filter(cluster)?;
    if cluster.is_none() && !compact {
        return Ok(tools.clone());
    }
    let Value::Array(items) = tools else {
        return Ok(tools.clone());
    };
    let mut out = Vec::with_capacity(if cluster.is_some() { 1 } else { items.len() });
    for item in items {
        if let Some(target_cluster) = cluster
            && item.pointer("/_meta/cluster").and_then(Value::as_str) != Some(target_cluster)
        {
            continue;
        }
        let mut owned = item.clone();
        if compact && let Some(obj) = owned.as_object_mut() {
            compact_tool_in_place(obj);
        }
        out.push(owned);
    }
    Ok(Value::Array(out))
}

/// Filter and optionally compact an owned MCP `tools/list` array for progressive token-light discovery.
pub fn filter_mcp_tools(
    tools: Value,
    cluster: Option<&str>,
    compact: bool,
) -> std::result::Result<Value, String> {
    validate_cluster_filter(cluster)?;
    if cluster.is_none() && !compact {
        return Ok(tools);
    }
    let Value::Array(items) = tools else {
        return Ok(tools);
    };
    let mut out = Vec::with_capacity(if cluster.is_some() { 1 } else { items.len() });
    for mut item in items {
        if let Some(target_cluster) = cluster
            && item.pointer("/_meta/cluster").and_then(Value::as_str) != Some(target_cluster)
        {
            continue;
        }
        if compact && let Some(obj) = item.as_object_mut() {
            compact_tool_in_place(obj);
        }
        out.push(item);
    }
    Ok(Value::Array(out))
}

fn cap_one_line_summary(raw: &str) -> String {
    let mut writer = LimitedStringWriter::new(MAX_TOOL_SUMMARY_BYTES);
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !prev_space {
                let mut tmp = [0u8; 4];
                if !writer.push_str_bounded(mapped.encode_utf8(&mut tmp)) {
                    break;
                }
                prev_space = true;
            }
        } else {
            let mut tmp = [0u8; 4];
            if !writer.push_str_bounded(mapped.encode_utf8(&mut tmp)) {
                break;
            }
            prev_space = false;
        }
    }
    writer.into_string().trim_end().to_owned()
}

fn summarize_ok_payload(payload: &Value, truncated: bool) -> String {
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(true);
    let mut parts = String::with_capacity(120);
    parts.push_str(if ok { "ok" } else { "attention" });
    for key in ["action", "kind", "target", "verdict", "scope", "preset"] {
        if let Some(val) = payload.get(key).and_then(Value::as_str)
            && !val.is_empty()
        {
            parts.push(' ');
            parts.push_str(key);
            parts.push('=');
            parts.push_str(val);
        }
    }
    if let Some(wm) = payload.get("watermark").and_then(Value::as_str)
        && !wm.is_empty()
    {
        parts.push_str(" wm=");
        parts.push_str(wm);
    }
    if let (Some(pass), Some(tot)) = (
        payload
            .pointer("/triage/constraintsPass")
            .and_then(Value::as_u64),
        payload
            .pointer("/triage/constraintsTot")
            .and_then(Value::as_u64),
    ) {
        parts.push_str(&format!(" pass={pass}/{tot}"));
    }
    if let Some(anom) = payload
        .pointer("/triage/anomalyCounts")
        .and_then(Value::as_object)
    {
        let cnt: u64 = anom.values().filter_map(Value::as_u64).sum();
        if cnt > 0 {
            parts.push_str(&format!(" anom={cnt}"));
        }
    }
    if let Some(dev_gib) = payload
        .pointer("/drives/devFreeGib")
        .and_then(Value::as_f64)
    {
        parts.push_str(&format!(" dev={dev_gib:.1}G"));
    }
    if let Some(sys_gib) = payload
        .pointer("/drives/systemFreeGib")
        .and_then(Value::as_f64)
    {
        parts.push_str(&format!(" sysFree={sys_gib:.1}G"));
    }
    if let Some(safe_gb) = payload
        .pointer("/triage/safeNowGb")
        .or_else(|| payload.pointer("/preScanSummary/safeImmediateGb"))
        .or_else(|| payload.pointer("/summary/safeImmediateGb"))
        .and_then(Value::as_f64)
    {
        parts.push_str(&format!(" safe={safe_gb:.1}G"));
    }
    if let Some(exec_cnt) = payload.get("executedCount").and_then(Value::as_u64) {
        parts.push_str(&format!(" exec={exec_cnt}"));
    }
    if let Some(items) = payload
        .pointer("/summary/totalItems")
        .and_then(Value::as_u64)
    {
        parts.push_str(&format!(" items={items}"));
    }
    if let Some(steps) = payload.get("stepCount").and_then(Value::as_u64) {
        parts.push_str(&format!(" steps={steps}"));
    }
    if let Some(sys_on) = payload
        .pointer("/sysDaemon/mutexAlive")
        .and_then(Value::as_bool)
        && let Some(usr_on) = payload
            .pointer("/userDaemon/mutexAlive")
            .and_then(Value::as_bool)
    {
        parts.push_str(&format!(
            " sys={} usr={}",
            if sys_on { "on" } else { "off" },
            if usr_on { "on" } else { "off" }
        ));
        if payload.get("binaryStale").and_then(Value::as_bool) == Some(true) {
            parts.push_str(" stale=1");
        }
    }
    if truncated {
        parts.push_str(" [truncated]");
    }
    cap_one_line_summary(&parts)
}

fn wrap_tool_call_result(
    summary: String,
    link: Option<Value>,
    structured: Value,
    is_error: bool,
) -> Value {
    let mut content = Vec::with_capacity(if link.is_some() { 2 } else { 1 });
    let mut text_item = serde_json::Map::with_capacity(2);
    text_item.insert(
        "type".to_owned(),
        Value::String(crate::strings::CONTENT_TYPE_TEXT.to_owned()),
    );
    text_item.insert("text".to_owned(), Value::String(summary));
    content.push(Value::Object(text_item));
    if let Some(l) = link {
        content.push(l);
    }
    let mut root = serde_json::Map::with_capacity(3);
    root.insert("content".to_owned(), Value::Array(content));
    root.insert("structuredContent".to_owned(), structured);
    root.insert("isError".to_owned(), Value::Bool(is_error));
    Value::Object(root)
}

/// Format a successful MCP `tools/call` result with concise 1-line `content[0].text` (`<= 120 B`),
/// optional `resource_link`, and bounded full structured JSON strictly in `structuredContent`.
#[must_use]
pub fn format_mcp_tool_call_ok(
    mut raw_payload: Value,
    link_info: Option<(&str, &str)>,
    timestamp_iso: &str,
) -> Value {
    if let Some(obj) = raw_payload.as_object_mut() {
        if !obj.contains_key("ok") {
            obj.insert("ok".to_owned(), Value::Bool(true));
        }
    } else {
        let mut wrap = serde_json::Map::with_capacity(2);
        wrap.insert("ok".to_owned(), Value::Bool(true));
        wrap.insert("value".to_owned(), raw_payload);
        raw_payload = Value::Object(wrap);
    }
    let (payload, truncated) = bound_mcp_response_payload(
        raw_payload,
        MAX_MCP_RESPONSE_BYTES,
        link_info.map(|(u, _)| u),
    );
    let summary = summarize_ok_payload(&payload, truncated);
    let link = link_info.and_then(|(uri, title)| {
        maint_core::to_json_value(ResourceLinkItem {
            kind: crate::strings::RESOURCE_LINK_TYPE,
            uri,
            name: title,
            mime_type: crate::strings::MIME_APPLICATION_JSON,
            annotations: ResourceLinkAnnotations {
                audience: [crate::strings::AUDIENCE_ASSISTANT],
                priority: 0.7,
                last_modified: timestamp_iso,
            },
        })
        .ok()
    });
    wrap_tool_call_result(summary, link, payload, false)
}

/// Format a secret-redacted MCP `tools/call` application error envelope (`isError: true`) with a
/// concise 1-line `content[0].text` (`<= 120 B`) and full envelope exclusively in `structuredContent`.
#[must_use]
pub fn format_mcp_tool_call_err(env: MaintErrorEnvelope) -> Value {
    let clean_env = redact_error_envelope(env);
    let summary = cap_one_line_summary(&format!("{}: {}", clean_env.error_code, clean_env.message));
    let structured =
        maint_core::to_json_value(&clean_env).unwrap_or_else(|_| Value::Object(Map::new()));
    wrap_tool_call_result(summary, None, structured, true)
}

/// Format a canonical MCP `resources/read` result object.
#[must_use]
pub fn format_mcp_resource_read_ok(uri: &str, mime: &str, text: String) -> Value {
    maint_core::to_json_value(ResourceReadEnvelope {
        contents: [ResourceReadEntry {
            uri,
            mime_type: mime,
            text,
        }],
    })
    .unwrap_or(Value::Null)
}
