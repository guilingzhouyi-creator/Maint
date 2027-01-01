//! Scoped project-cache MCP parameters. No filesystem or task state.
use maint_core::config::policy::project_cache::{DEFAULT_CACHE_ROWS, MAX_CACHE_ROWS};
use serde_json::Value;
use std::sync::OnceLock;

fn schema() -> &'static Value {
    static CONTRACT: OnceLock<Value> = OnceLock::new();
    CONTRACT.get_or_init(|| {
        serde_json::from_str(include_str!("../../assets/mcp/project-caches.json"))
            .unwrap_or_default()
    })
}

pub(super) fn extend(tool: &mut Value) {
    if let Some(props) = schema()["properties"].as_object() {
        for (name, spec) in props {
            tool["properties"][name] = spec.clone();
        }
    }
    if let Some(cond) = schema().get("condition").filter(|v| v.is_object()) {
        if !tool["allOf"].is_array() {
            tool["allOf"] = Value::Array(Vec::new());
        }
        if let Some(rules) = tool["allOf"].as_array_mut() {
            rules.push(cond.clone());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    Fresh,
    Reuse,
    Stateless,
    Rules,
}

pub struct Request<'a> {
    pub roots: Vec<usize>,
    pub rules: Vec<&'a str>,
    pub mode: CacheMode,
    pub batch: bool,
    pub chunk_size: Option<usize>,
    pub include_caches: bool,
    pub limit: usize,
    pub columnar: bool,
    pub extended: bool,
    pub after: Option<&'a str>,
    pub cursor: Option<(&'a str, usize)>,
}

fn token(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn index(v: &Value) -> Result<usize, String> {
    v.as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "expected nonnegative integer".into())
}

pub(super) fn validate(action: &str, args: &Value) -> Result<(), String> {
    if args["target"] == "project_caches" || args["target"] == "git_repositories" {
        if action != "inspect" {
            return Err("inventory requires inspect".into());
        }
        parse(args)?;
    } else if schema()["properties"]
        .as_object()
        .is_some_and(|props| props.keys().any(|k| args.get(k).is_some()))
    {
        return Err("inventory options require project_caches or git_repositories".into());
    }
    Ok(())
}

pub fn parse(args: &Value) -> Result<Request<'_>, String> {
    let props = &schema()["properties"];
    let obj = args.as_object().ok_or("expected cache arguments")?;
    let git = args["target"] == "git_repositories";
    if args["action"] != "inspect"
        || (!git && args["target"] != "project_caches")
        || obj
            .keys()
            .any(|k| !matches!(k.as_str(), "action" | "target" | "limit") && props.get(k).is_none())
    {
        return Err("unexpected inventory argument".into());
    }
    let has = |name: &str| obj.contains_key(name);
    let batch = has("rootIndices");
    let mut rules = Vec::new();
    if let Some(list) = args.get("ruleIds") {
        let ids = list
            .as_array()
            .filter(|v| {
                !v.is_empty() && v.len() <= maint_core::config::policy::project_cache::MAX_RULES
            })
            .ok_or("ruleIds requires 1..64 names")?;
        for id in ids {
            let name = id
                .as_str()
                .filter(|v| v.trim() == *v && maint_core::rules::is_valid_registry_id(v))
                .ok_or("invalid rule id")?;
            if rules.contains(&name) {
                return Err("duplicate rule id".into());
            }
            rules.push(name);
        }
    }
    let mode = match args.get("cacheMode").map(Value::as_str) {
        None | Some(Some("fresh")) => CacheMode::Fresh,
        Some(Some("reuse")) => CacheMode::Reuse,
        Some(Some("stateless")) => CacheMode::Stateless,
        Some(Some("rules")) => CacheMode::Rules,
        _ => return Err("invalid cacheMode".into()),
    };
    if mode == CacheMode::Rules
        && obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "action" | "target" | "cacheMode" | "chunkSize" | "ruleIds"
            )
        })
    {
        return Err("rules accepts only ruleIds and chunkSize".into());
    }
    if git && !rules.is_empty() {
        return Err("ruleIds requires project_caches".into());
    }
    if git && (batch || has("cacheMode") || has("afterSnapshot")) || !git && has("includeCaches") {
        return Err("option not supported by inventory target".into());
    }
    let include_caches = args
        .get("includeCaches")
        .map(|s| s.as_bool().ok_or("includeCaches must be boolean"))
        .transpose()?
        .unwrap_or_default();
    let chunk_size = args.get("chunkSize").map(index).transpose()?;
    if chunk_size.is_some_and(|n| !(1..=64).contains(&n)) {
        return Err("chunkSize must be 1..64".into());
    }
    let roots = if batch {
        let list = args["rootIndices"]
            .as_array()
            .ok_or("rootIndices requires an array")?;
        if !(1..=4).contains(&list.len())
            || has("rootIndex")
            || has("afterSnapshot")
            || has("pageCursor")
        {
            return Err("rootIndices requires 1..4 indices and no single-root selector".into());
        }
        let mut roots = Vec::with_capacity(list.len());
        for item in list {
            let id = index(item)?;
            if roots.contains(&id) {
                return Err("duplicate root index".into());
            }
            roots.push(id);
        }
        roots
    } else {
        vec![
            args.get("rootIndex")
                .map(index)
                .transpose()?
                .unwrap_or_default(),
        ]
    };
    let limit = args
        .get("limit")
        .map(index)
        .transpose()?
        .unwrap_or(DEFAULT_CACHE_ROWS);
    if !(1..=MAX_CACHE_ROWS).contains(&limit) {
        return Err("limit must be 1..500".into());
    }
    let columnar = args
        .get("columnar")
        .map(|v| v.as_bool().ok_or("columnar must be boolean"))
        .transpose()?
        .unwrap_or(false);
    let mut after = args
        .get("afterSnapshot")
        .map(|v| v.as_str().filter(|s| token(s)).ok_or("invalid snapshot"))
        .transpose()?;
    let mut cursor = None;
    if let Some(v) = args.get("pageCursor") {
        if (has("cacheMode") && mode != CacheMode::Stateless) || after.is_some() {
            return Err(
                "pageCursor requires stateless or omitted cacheMode and no afterSnapshot".into(),
            );
        }
        let s = v
            .as_str()
            .filter(|s| s.len() <= 70)
            .ok_or("invalid pageCursor")?;
        let mut parts = s.split('.');
        let id = parts
            .next()
            .filter(|s| token(s))
            .ok_or("invalid pageCursor")?;
        let offset = parts
            .next()
            .filter(|n| {
                n.len() <= 4 && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|n| n.parse::<usize>().ok())
            .filter(|n| *n > 0)
            .ok_or("invalid pageCursor")?;
        after = parts.next();
        if after.is_some_and(|id| !token(id)) || parts.next().is_some() {
            return Err("invalid pageCursor".into());
        }
        cursor = Some((id, offset));
    }
    let extended = batch
        || !rules.is_empty()
        || has("cacheMode")
        || has("columnar")
        || after.is_some()
        || cursor.is_some();
    if mode == CacheMode::Stateless && after.is_some() {
        return Err("stateless pages have no delta base".into());
    }
    if git && after.is_some() {
        return Err("unexpected delta in Git cursor".into());
    }
    Ok(Request {
        rules,
        mode,
        chunk_size,
        include_caches,
        roots,
        batch,
        limit,
        columnar,
        extended,
        after,
        cursor,
    })
}
