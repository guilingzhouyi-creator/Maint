//! Cluster filtering and compact tools/list discovery.
use super::ALL_MCP_CLUSTERS;
use serde_json::{Map, Value};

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
            && item
                .get("_meta")
                .and_then(|meta| meta.get("cluster"))
                .and_then(Value::as_str)
                != Some(target_cluster)
        {
            continue;
        }
        // Avoid cloning full schemas only to discard them in compact discovery.
        let mut owned = if compact && let Some(map) = item.as_object() {
            Value::Object(
                map.iter()
                    .filter(|(k, _)| !matches!(k.as_str(), "inputSchema" | "outputSchema"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        } else {
            item.clone()
        };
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
            && item
                .get("_meta")
                .and_then(|meta| meta.get("cluster"))
                .and_then(Value::as_str)
                != Some(target_cluster)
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
