//! Action-scoped projection and request validation for read-only collection.
use serde_json::Value;
use std::sync::OnceLock;

pub(super) fn schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../assets/mcp/collect.json")).unwrap_or_default()
    })
}

/// Select only from the backend's authorized projection. Do not reconstruct
/// unavailable operations from the global tool catalog.
pub(super) fn project(tools: &Value, compact: bool) -> Result<Value, String> {
    let item = tools
        .as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == "maint_observe"))
        .filter(|item| {
            item.pointer("/inputSchema/properties/action/enum")
                .and_then(Value::as_array)
                .is_some_and(|actions| actions.iter().any(|v| v == "collect"))
        })
        .ok_or_else(|| "collect unavailable in active profile".to_owned())?;
    let mut tool = serde_json::Map::with_capacity(7);
    for key in ["name", "_meta", "annotations", "execution"] {
        if let Some(v) = item.get(key) {
            tool.insert(key.into(), v.clone());
        }
    }
    // The cluster includes core actions. This projection exposes only collect.
    if let Some(meta) = tool.get_mut("_meta").and_then(Value::as_object_mut) {
        meta.insert("minProfile".into(), Value::from("standard"));
    }
    tool.insert(
        "description".into(),
        Value::from("Read probes in request order. Check each status. No writes."),
    );
    let contract = schema();
    let mut input = contract
        .get("input")
        .cloned()
        .ok_or_else(|| "missing collection schema".to_owned())?;
    input["properties"]["probes"] = item
        .pointer("/inputSchema/properties/probes")
        .cloned()
        .ok_or_else(|| "missing probe schema".to_owned())?;
    tool.insert("inputSchema".into(), input);
    if !compact {
        tool.insert("outputSchema".into(), contract["output"].clone());
    }
    Ok(Value::Array(vec![Value::Object(tool)]))
}

/// Validate the entire selection before any probe is executed. No arbitrary
/// operation names, paths or policy overrides are accepted in a collection.
pub fn collect_probes(args: &serde_json::Value) -> Result<Vec<maint_core::probes::Probe>, String> {
    use maint_core::probes::Probe;
    if args.get("action").and_then(serde_json::Value::as_str) != Some("collect")
        || args.as_object().is_none_or(|o| o.len() != 2)
    {
        return Err("collect accepts only action and probes".into());
    }
    let Some(items) = args
        .get("probes")
        .and_then(serde_json::Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= Probe::ALL.len())
    else {
        return Err("expected a nonempty bounded probe array".into());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = Probe::ALL
            .into_iter()
            .find(|id| Some(id.name()) == item.as_str())
        else {
            return Err("unknown probe, see tools/list for allowed names".into());
        };
        if out.contains(&id) {
            return Err("duplicate probe".into());
        }
        out.push(id);
    }
    Ok(out)
}
