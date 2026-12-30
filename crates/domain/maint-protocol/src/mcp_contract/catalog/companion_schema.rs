//! The same field set drives MCP discovery and rejects unknown registration keys.
use serde_json::Value;
use std::sync::OnceLock;

const REGISTRATION: &str = r##"{
  "type":"object","additionalProperties":false,
  "required":["id","start_command"],
  "anyOf":[
    {"required":["depends_on"],"properties":{"depends_on":{"minItems":1}}},
    {"required":["network_stack_id"],"properties":{"network_stack_id":{"minLength":1}}}
  ],
  "$defs":{"probe":{"type":"object","additionalProperties":false,"properties":{
    "id":{"type":"string"},"role":{"type":"string"},"target":{"type":"object","additionalProperties":true},
    "interval_sec":{"type":"integer"},"unhealthy_threshold":{"type":"integer"},"recovery_cooldown_sec":{"type":"integer"}
  }}},
  "properties":{
    "id":{"type":"string","pattern":"^[A-Za-z0-9_-]+$"},
    "enabled":{"type":"boolean"},
    "probe_mode":{"enum":["auto","listen_socket","tcp_connect"]},
    "spawn_mode":{"enum":["wait","detached"]},
    "start_command":{"type":"string","minLength":1,"description":"Absolute executable path on Linux"},
    "start_arguments":{"type":"string","description":"Linux accepts JSON-encoded string arrays for arguments containing spaces"},
    "stop_command":{"type":"string"},"stop_arguments":{"type":"string"},
    "working_dir":{"type":"string"},"log_component":{"type":"string"},"owner":{"type":"string"},
    "keep_alive":{"type":"boolean"},"optional":{"type":"boolean"},
    "stop_on_dependency_down":{"type":"boolean"},"stop_on_daemon_exit":{"type":"boolean"},
    "network_stack_id":{"type":"string","pattern":"^[A-Za-z0-9_-]+$"},
    "depends_on":{"type":"array","items":{"type":"object","required":["target"],"additionalProperties":false,
      "properties":{"required":{"type":"boolean"},"startup_only":{"type":"boolean"},
        "target":{"type":"object","required":["kind"],"additionalProperties":false,
          "oneOf":[{"properties":{"kind":{"const":"tcp_port_open"}},"required":["host","port"]},
            {"properties":{"kind":{"const":"process_running"}},"required":["image"]},
            {"properties":{"kind":{"const":"http_endpoint_ok"}},"required":["url"]},
            {"properties":{"kind":{"enum":["network_stack_ready","companion_healthy","task_healthy"]}},"required":["id"]}],"properties":{
          "kind":{"enum":["tcp_port_open","process_running","network_stack_ready","companion_healthy","task_healthy","http_endpoint_ok"]},
          "host":{"type":"string"},"port":{"type":"integer","minimum":1,"maximum":65535},
          "image":{"type":"string"},"id":{"type":"string"},"url":{"type":"string"}
        }}}}},
    "readiness_ports":{"type":"array","items":{"type":"integer","minimum":1,"maximum":65535}},
    "readiness_checks":{"type":"array","items":{"type":"object","required":["kind"],"additionalProperties":false,
      "oneOf":[{"properties":{"kind":{"enum":["pid_file","heartbeat_file"]}},"required":["path"]},
        {"properties":{"kind":{"const":"process_match"}},"required":["image"]}],"properties":{
      "kind":{"enum":["pid_file","heartbeat_file","process_match"]},
      "path":{"type":"string"},"expect_image":{"type":"string"},"image":{"type":"string"},
      "cmdline_contains":{"type":"string"},"max_age_sec":{"type":"integer","minimum":5,"maximum":3600}
    }}},
    "liveness_checks":{"type":"array","items":{"type":"object","required":["id","url"],"additionalProperties":false,"properties":{
      "id":{"type":"string"},"url":{"type":"string"},"method":{"enum":["GET","POST"]},
      "bearer_token_env":{"type":"string"},"env_file":{"type":"string"},"interval_sec":{"type":"integer"},
      "unhealthy_threshold":{"type":"integer"},"recovery_cooldown_sec":{"type":"integer"},
      "recover_command":{"type":"string"},"recover_arguments":{"type":"string"},"allow_non_loopback":{"type":"boolean"},
      "json_equals":{"type":"object","additionalProperties":true},"expected_status":{"type":"integer"},"timeout_ms":{"type":"integer"}
    }}},
    "isolation":{"type":"object","additionalProperties":false,"properties":{
      "use_job_object":{"type":"boolean","description":"Windows Job Object. Explicitly set false on Linux."},
      "kill_on_daemon_exit":{"type":"boolean"},"memory_limit_mb":{"type":"integer"},
      "cpu_rate_pct":{"type":"integer"},"execution_timeout_sec":{"type":"integer"}
    }},
    "unhealthy_threshold":{"type":"integer","minimum":0},"probe_interval_sec":{"type":"integer","minimum":0},
    "startup_grace_sec":{"type":"integer","minimum":0},"down_grace_sec":{"type":"integer","minimum":0},
    "restart_cooldown_sec":{"type":"integer","minimum":0},
    "pause_flag_files":{"type":"array","items":{"type":"string"}},
    "app_log_globs":{"type":"array","items":{"type":"string"}},
    "app_log_retention":{"type":"object",
      "additionalProperties":false,
      "properties":{"enabled":{"type":"boolean"},
      "keep_latest_files":{"type":"integer"},
      "max_age_days":{"type":"integer"}}},"watch_reload":{"type":"object",
      "additionalProperties":false,
      "properties":{"enabled":{"type":"boolean"},
      "validate_json":{"type":"boolean"},
      "debounce_sec":{"type":"integer"},
      "poll_interval_sec":{"type":"integer"},
      "auto_pause_ttl_sec":{"type":"integer"},
      "watch_paths":{"type":"array",
      "items":{"type":"string"}},
      "include_extensions":{"type":"array",
      "items":{"type":"string"}},
      "ignore_dirs":{"type":"array",
      "items":{"type":"string"}},
      "preflight_command":{"type":"string"},
      "preflight_arguments":{"type":"string"},
      "reload_command":{"type":"string"},
      "reload_arguments":{"type":"string"}}},
    "startup_probe":{"$ref":"#/$defs/CompanionSpec/$defs/probe"},
    "readiness_probes":{"type":"array","items":{"$ref":"#/$defs/CompanionSpec/$defs/probe"}},
    "circuit_breaker":{"type":"object",
      "additionalProperties":false,
      "properties":{"enabled":{"type":"boolean"},
      "failure_threshold":{"type":"integer"},
      "cooldown_base_sec":{"type":"integer"},
      "cooldown_max_sec":{"type":"integer"},
      "backoff_factor":{"type":"integer"},
      "jitter_pct":{"type":"integer"},
      "half_open_success_threshold":{"type":"integer"},
      "success_reset_sec":{"type":"integer"}}}
  }
}"##;

const WIRE_SUMMARY: &str = r#"{"type":"object","additionalProperties":true,"required":["id","start_command"],"properties":{"id":{"type":"string","minLength":1},"enabled":{"type":"boolean"},"start_command":{"type":"string","minLength":1},"stop_command":{"type":"string"},"network_stack_id":{"type":"string"},"depends_on":{"type":"array"},"readiness_ports":{"type":"array"},"readiness_checks":{"type":"array"},"isolation":{"type":"object","additionalProperties":true}}}"#;

pub(super) fn registration() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        maint_core::from_json_bytes(REGISTRATION.as_bytes()).unwrap_or(Value::Bool(false))
    })
}

/// Compact discovery projection keeping `tools/list` within the 36 KiB v5 budget
/// while `validate` continues enforcing the full closed `REGISTRATION` schema.
pub(super) fn wire_summary() -> &'static Value {
    static SUMMARY: OnceLock<Value> = OnceLock::new();
    SUMMARY.get_or_init(|| {
        maint_core::from_json_bytes(WIRE_SUMMARY.as_bytes()).unwrap_or(Value::Bool(false))
    })
}

// The compact policy decoder intentionally skips unknown keys. At the
// MCP boundary reject typos in closed objects, especially isolation fields.
fn known_fields(value: &Value, schema: &Value) -> bool {
    let schema = if schema.get("$ref").is_some() {
        &registration()["$defs"]["probe"]
    } else {
        schema
    };
    match value {
        Value::Object(fields)
            if schema.get("additionalProperties") == Some(&Value::Bool(false)) =>
        {
            fields.iter().all(|(name, v)| {
                schema["properties"]
                    .get(name)
                    .is_some_and(|child| known_fields(v, child))
            })
        }
        Value::Array(rows) if schema.get("items").is_some() => {
            rows.iter().all(|v| known_fields(v, &schema["items"]))
        }
        _ => true,
    }
}

pub(in crate::mcp_contract) fn validate(action: &str, args: &Value) -> Result<(), String> {
    if args.get("waitSec").is_some_and(|v| {
        v.as_u64()
            .is_none_or(|n| n > maint_core::companion::MAX_WAIT_SECONDS)
    }) {
        return Err("waitSec outside the supported range".into());
    }
    if args
        .get("lines")
        .is_some_and(|v| v.as_u64().is_none_or(|n| !(1..=500).contains(&n)))
    {
        return Err("lines must be 1..500".into());
    }
    if args.get("noLiveness").is_some_and(|v| !v.is_boolean()) {
        return Err("noLiveness must be boolean".into());
    }
    let consumes_top_id = matches!(
        action,
        "list_companions"
            | "pause_companion"
            | "resume_companion"
            | "sync_companion"
            | "stop_companion"
            | "companion_logs"
            | "remove_companion"
            | "circuit_reset"
    );
    if consumes_top_id
        && args.get("id").is_some_and(|v| {
            !v.as_str()
                .is_some_and(maint_core::rules::is_valid_registry_id)
        })
    {
        return Err("invalid companion id".into());
    }
    if action != "upsert_companion" {
        return Ok(());
    }
    let input = &args["companion"];
    if !input.is_object() {
        return Err("companion object required".into());
    }
    if !known_fields(input, registration()) {
        return Err("unknown companion field, use start_command for the executable".into());
    }
    let spec: maint_core::config::CompanionSupervisorSpec =
        maint_core::json_val::from_json_value(input.clone())
            .map_err(|_| "invalid companion field type")?;
    if spec.readiness_ports.contains(&0)
        || spec.depends_on.iter().any(|d| {
            matches!(
                &d.target,
                maint_core::DependencyKind::TcpPortOpen { port: 0, .. }
            )
        })
    {
        return Err("companion ports must be 1..65535".into());
    }
    spec.validate().map_err(|_| {
        "invalid companion configuration, check id, start_command and dependencies".into()
    })
}
