//! Focused action schemas and request validation for read-only collection.
use serde_json::Value;
use std::sync::OnceLock;

pub(super) fn schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../assets/mcp/collect.json")).unwrap_or_default()
    })
}

fn contracts() -> &'static Value {
    static ALL: OnceLock<Value> = OnceLock::new();
    ALL.get_or_init(|| {
        serde_json::from_str(include_str!("../../assets/mcp/agent.json")).unwrap_or_default()
    })
}

// Keep common discovery small. Detailed per-action contracts are opt-in.
pub(super) fn extend(root: &mut Value, action: &str) {
    let input = &contracts()[action]["input"];
    if let Some(properties) = input["properties"].as_object() {
        for (key, value) in properties {
            if root["properties"].get(key).is_none() {
                root["properties"][key] = value.clone();
            }
        }
    }
    let mut rule = Value::Object(Default::default());
    rule["if"]["required"] = Value::Array(vec![Value::from("action")]);
    rule["if"]["properties"]["action"] = input["properties"]["action"].clone();
    rule["then"]["required"] = input["required"].clone();
    rule["then"]["maxProperties"] =
        Value::from(input["properties"].as_object().map_or(0, |o| o.len()));
    if action == "workflow" {
        rule["else"]["not"]["required"] = Value::Array(vec![Value::from("steps")]);
    }
    if action == "config.sampling" {
        for key in ["dependentRequired", "if", "then"] {
            rule["then"][key] = input[key].clone();
        }
        if let Some(props) = input["properties"].as_object() {
            rule["then"]["propertyNames"]["enum"] =
                Value::Array(props.keys().map(|s| Value::from(s.as_str())).collect());
        }
        rule["else"]["not"]["anyOf"] = Value::Array(
            ["refreshSeconds", "expectedRevision"]
                .into_iter()
                .map(|s| {
                    let mut r = Value::Object(Default::default());
                    r["required"] = Value::Array(vec![Value::from(s)]);
                    r
                })
                .collect(),
        );
    }
    if !root["allOf"].is_array() {
        root["allOf"] = Value::Array(Vec::new());
    }
    if let Some(list) = root["allOf"].as_array_mut() {
        list.push(rule);
    }
}

/// Only project an action already authorized in the session's tool list.
pub(super) fn project(
    tools: &Value,
    cluster: Option<&str>,
    action: &str,
    compact: bool,
) -> Result<Value, String> {
    let name = match (cluster, action) {
        (Some("observe"), "collect" | "workflow" | "capabilities") => "maint_observe",
        (Some("control_plane"), "config.sampling") => "maint_control_plane",
        _ => return Err("unsupported cluster/action selection".into()),
    };
    let item = tools
        .as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == name))
        .filter(|item| {
            item.pointer("/inputSchema/properties/action/enum")
                .and_then(Value::as_array)
                .is_some_and(|actions| actions.iter().any(|v| v == action))
        })
        .ok_or_else(|| "action unavailable in active profile".to_owned())?;
    let contract = if action == "collect" {
        schema()
    } else {
        &contracts()[action]
    };
    let mut tool = Value::Object(Default::default());
    for key in ["name", "_meta", "annotations", "execution"] {
        if let Some(v) = item.get(key) {
            tool[key] = v.clone();
        }
    }
    tool["_meta"]["minProfile"] = Value::from("standard");
    if matches!(action, "workflow" | "config.sampling") {
        tool["_meta"]["transports"] = Value::Array(vec![Value::from("stdio")]);
    }
    if action == "config.sampling" {
        tool["execution"]["taskSupport"] = Value::from("forbidden");
        tool["_meta"]["tier"] = Value::from("reversible_approval_gated");
    }
    tool["description"] = Value::from(
        contract["description"]
            .as_str()
            .unwrap_or("Read probes in request order. Check each status. No writes."),
    );
    tool["inputSchema"] = contract
        .get("input")
        .cloned()
        .ok_or_else(|| "missing action schema".to_owned())?;
    if !compact {
        tool["outputSchema"] = contract["output"].clone();
        if action == "workflow" {
            tool["outputSchema"]["$defs"]["sample"] = schema()["output"].clone();
            tool["outputSchema"]["$defs"]["capabilities"] =
                contracts()["capabilities"]["output"].clone();
        }
    }
    Ok(Value::Array(vec![tool]))
}

/// Validate the entire selection before any probe is executed. No arbitrary
/// operation names, paths or policy overrides are accepted in a collection.
pub fn collect_probes(args: &serde_json::Value) -> Result<Vec<maint_core::probes::Probe>, String> {
    if args.get("action").and_then(serde_json::Value::as_str) != Some("collect")
        || args.as_object().is_none_or(|o| o.len() != 2)
    {
        return Err("collect accepts only action and probes".into());
    }
    parse_probes(&args["probes"])
}

pub fn parse_probes(value: &Value) -> Result<Vec<maint_core::probes::Probe>, String> {
    use maint_core::probes::Probe;
    let Some(items) = value
        .as_array()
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
