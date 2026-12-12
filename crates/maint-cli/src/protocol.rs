use maint_core::error::{MaintError, MaintErrorEnvelope};
use maint_core::StreamSink;
use serde::Serialize;
use serde_json::{json, Value};

/// Unified machine/human output selector accepted globally via `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliOutputFormat {
    Json,
    Jsonl,
    Md,
    Human,
}

impl CliOutputFormat {
    #[must_use]
    pub(crate) fn parse_cli_str(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "jsonl" => Some(Self::Jsonl),
            "md" => Some(Self::Md),
            "human" => Some(Self::Human),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CliGlobalCtx {
    pub format: Option<CliOutputFormat>,
    pub agent_summary: bool,
    pub quiet: bool,
}

pub(crate) fn effective_output_format(
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> Option<CliOutputFormat> {
    format.or_else(|| agent_summary.then_some(CliOutputFormat::Jsonl))
}

pub(crate) fn render_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
) -> anyhow::Result<String> {
    match format {
        Some(CliOutputFormat::Jsonl) => Ok(serde_json::to_string(val)?),
        Some(CliOutputFormat::Json | CliOutputFormat::Md | CliOutputFormat::Human) | None => {
            Ok(maint_core::to_pretty_json(val)?)
        }
    }
}

pub(crate) fn print_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
) -> anyhow::Result<()> {
    println!("{}", render_value(val, format)?);
    Ok(())
}

/// Stream a slice of items as canonical `maint.stream.v1` NDJSON frames over locked `stdout`.
pub(crate) fn stream_ndjson_batch<T: Serialize>(
    op_prefix: &str,
    meta: &Value,
    items: &[T],
    summary: &Value,
) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    let mut sink =
        maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id(op_prefix));
    sink.emit_frame_value(maint_core::StreamFrameKind::Meta, meta)?;
    for item in items {
        maint_core::emit_typed_frame(&mut sink, maint_core::StreamFrameKind::Item, item)?;
    }
    sink.emit_frame_value(maint_core::StreamFrameKind::Summary, summary)?;
    sink.flush()?;
    Ok(())
}

#[must_use]
pub(crate) fn args_want_stream(args: &[String]) -> bool {
    args.iter().any(|a| a == "--stream")
}

/// Detect before full CLI parsing whether caller requested machine JSON output.
#[must_use]
pub(crate) fn args_want_json(args: &[String]) -> bool {
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        if arg == "--agent-summary" || arg == "--stream" {
            return true;
        }
        if arg == "--format" {
            if let Some(next) = it.peek() {
                if next.eq_ignore_ascii_case("json") || next.eq_ignore_ascii_case("jsonl") {
                    return true;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--format=") {
            if val.eq_ignore_ascii_case("json") || val.eq_ignore_ascii_case("jsonl") {
                return true;
            }
        }
    }
    false
}

/// Emit a typed redacted error (`maint.stream.v1` error frame when `--stream` is active, JSON envelope when machine mode requested, plain text otherwise).
#[must_use]
pub(crate) fn emit_cli_error_with_stream(
    err: &anyhow::Error,
    wants_json: bool,
    wants_stream: bool,
) -> i32 {
    if wants_stream {
        let me_owned;
        let me_ref = if let Some(me) = err.downcast_ref::<MaintError>() {
            me
        } else {
            me_owned = MaintError::InvalidConfig(err.to_string());
            &me_owned
        };
        let stdout = std::io::stdout();
        let mut sink =
            maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id("err"));
        if maint_core::emit_stream_error(&mut sink, me_ref).is_ok() && sink.flush().is_ok() {
            return me_ref.exit_code();
        }
    }
    emit_cli_error(err, wants_json)
}

/// Emit a typed redacted error (JSON envelope when machine mode requested, plain text otherwise) and return semantic exit code.
#[must_use]
pub(crate) fn emit_cli_error(err: &anyhow::Error, wants_json: bool) -> i32 {
    let env = maint_core::build_redacted_error_envelope(
        err.downcast_ref::<MaintError>(),
        || err.to_string(),
        "Inspect runtime logs via `maint report logs --hours 24`",
    );
    if wants_json {
        if let Ok(js) = serde_json::to_string(&env) {
            println!("{js}");
        } else {
            eprintln!("maint error: {}", env.message);
        }
    } else {
        eprintln!("maint error [{}]: {}", env.error_code, env.message);
    }
    env.exit_code
}

/// Emit `MaintErrorEnvelope` for argument/parse errors with exit code `30`.
#[must_use]
pub(crate) fn emit_parse_error(msg: &str, wants_json: bool) -> i32 {
    let env = MaintErrorEnvelope {
        ok: false,
        exit_code: 30,
        error_code: "E_INVALID_ARGS".to_owned(),
        message: msg.trim().to_owned(),
        retryable: false,
        hint: "Run `maint --help` or `maint schema` for command contract".to_owned(),
    };
    if wants_json {
        if let Ok(js) = serde_json::to_string(&env) {
            println!("{js}");
        }
    } else {
        eprintln!("{msg}");
    }
    30
}

fn command_tier(name: &str) -> &'static str {
    match name {
        "audit" | "capabilities" | "schema" | "plan" | "report" | "context" | "net-verify"
        | "tz-probe" | "docs-verify" | "releases" | "verify-prod" | "digest" => "T0_READONLY",
        "apply" | "clean" | "governor" | "autogc" | "init" | "manual" | "rollback" | "distill"
        | "dedup" | "sync-devmem" | "token-ledger" | "mcp-serve" => "T1_USER_AUTO_SAFE",
        "daemon" | "tasks" | "config" | "zones" | "companion" | "net-stacks" => {
            "T1_MIXED_SUBCOMMAND"
        }
        "deploy" | "uac-batch" | "uac-worker" | "doh" | "harden" => "T3_ELEVATED_BATCH",
        #[cfg(feature = "testing")]
        "self-test" => "T0_READONLY",
        _ => "T2_UNKNOWN_VERIFY",
    }
}

pub(crate) fn subcommand_tier(parent: &str, sub: &str) -> &'static str {
    match (parent, sub) {
        ("daemon", "status")
        | ("tasks", "status")
        | ("config", "inventory" | "domains" | "get" | "schema" | "doctor")
        | ("zones", "list" | "probe" | "discover-autogc")
        | ("companion", "status" | "logs" | "topology")
        | ("net-stacks", "status" | "diff" | "env")
        | ("report", _)
        | ("doh", "check" | "status")
        | ("releases", _) => "T0_READONLY",
        #[cfg(feature = "testing")]
        ("doh", "selftest") => "T0_READONLY",
        ("config", "split-local")
        | ("tasks", "register" | "unregister")
        | ("net-stacks", "register" | "remove" | "rollback") => "T2_USER_APPROVAL_GATED",
        ("daemon", "reload")
        | ("config", "patch" | "reset-overlay")
        | ("zones", "register-autogc" | "unregister-autogc")
        | (
            "companion",
            "register" | "remove" | "pause" | "resume" | "sync" | "stop" | "circuit-reset",
        )
        | ("net-stacks", "sync")
        | ("tasks", "run" | "stop" | "enable" | "disable")
        | ("manual", _) => "T1_USER_AUTO_SAFE",
        ("tasks", "install" | "uninstall") | ("doh", "ensure" | "apply" | "restore" | "nudge") => {
            "T3_ELEVATED_BATCH"
        }
        _ => command_tier(parent),
    }
}

/// Return machine-readable schema metadata derived directly from static `CmdSpec` tables (zero drift).
#[must_use]
pub(crate) fn build_cli_schema(cmd_filter: Option<&str>) -> Value {
    let exit_codes = json!({
        "0": "Healthy / succeeded cleanly",
        "1": "Unhandled runtime or Win32/IO failure",
        "10": "Audit or verification constraint breach (`verdict != HEALTHY`)",
        "20": "Missing Administrator privilege or protected path blocked (`E_REQUIRES_ADMIN` / `E_PROTECTED_PATH`)",
        "30": "Invalid CLI argument, expired/tampered plan, or config schema violation (`E_INVALID_CONFIG`)"
    });
    let global_flags: Vec<String> = crate::cli_args::GLOBAL_ARGS
        .iter()
        .map(crate::cli_parser::ArgSpec::schema_spec)
        .collect();
    let all_commands: Vec<Value> = crate::cli_args::ROOT_SUBCOMMANDS
        .iter()
        .map(|sc| {
            let mut args = Vec::new();
            let sub_details: Vec<Value> = sc
                .subcommands
                .iter()
                .map(|sub| {
                    let sub_args: Vec<String> = sub
                        .args
                        .iter()
                        .map(crate::cli_parser::ArgSpec::schema_spec)
                        .collect();
                    json!({
                        "name": sub.name,
                        "tier": subcommand_tier(sc.name, sub.name),
                        "args": sub_args,
                        "summary": sub.about,
                    })
                })
                .collect();
            let sub_names: Vec<&str> = sub_details
                .iter()
                .filter_map(|v| v.get("name").and_then(Value::as_str))
                .collect();
            if !sub_names.is_empty() {
                args.push(format!("<{}>", sub_names.join("|")));
            }
            for a in sc.args {
                args.push(a.schema_spec());
            }
            let mut obj = json!({
                "name": sc.name,
                "tier": command_tier(sc.name),
                "args": args,
                "summary": sc.about,
            });
            if !sub_details.is_empty() {
                if let Some(m) = obj.as_object_mut() {
                    m.insert("subcommands".to_owned(), Value::Array(sub_details));
                }
            }
            obj
        })
        .collect();

    let error_envelope_schema = json!({
        "ok": false,
        "exitCode": "i32 (1|20|30; 10 for CLI verdict/contract failures)",
        "errorCode": "string",
        "message": "string",
        "retryable": "bool",
        "hint": "string"
    });

    let open_bus_routes: Vec<&'static str> =
        maint_core::OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();
    let open_bus = json!({
        "schema": "maint.telemetry.open_bus.v1",
        "httpRoutes": open_bus_routes,
        "namedPipe": maint_core::config::DEFAULT_DIGEST_PIPE_NAME,
        "cloudEventTypes": maint_core::OPEN_BUS_CLOUD_EVENT_TYPES,
    });
    if let Some(needle) = cmd_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = needle.to_ascii_lowercase();
        let matched: Vec<Value> = all_commands
            .into_iter()
            .filter(|c| {
                c.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case(&lower) || n.contains(&lower))
            })
            .collect();
        return json!({
            "schemaVersion": 1,
            "filter": needle,
            "exitCodes": exit_codes,
            "globalFlags": global_flags,
            "errorEnvelopeSchema": error_envelope_schema,
            "openBus": open_bus,
            "commands": matched,
        });
    }

    json!({
        "schemaVersion": 1,
        "exitCodes": exit_codes,
        "globalFlags": global_flags,
        "errorEnvelopeSchema": error_envelope_schema,
        "openBus": open_bus,
        "commands": all_commands,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_envelope_maps_semantic_exit_codes_cleanly() {
        let admin = MaintError::RequiresAdmin { op: "harden" };
        assert_eq!(admin.exit_code(), 20);
        assert_eq!(admin.to_envelope().error_code, "E_REQUIRES_ADMIN");

        let cfg = MaintError::InvalidConfig("bad threshold".to_owned());
        assert_eq!(cfg.exit_code(), 30);
        assert_eq!(cfg.to_envelope().error_code, "E_INVALID_CONFIG");

        let prot = MaintError::ProtectedPath {
            path: r"C:\Windows".to_owned(),
        };
        assert_eq!(prot.exit_code(), 20);
    }

    #[test]
    fn args_want_json_detects_format_and_legacy_flags() {
        assert!(args_want_json(&[
            "maint".into(),
            "--format".into(),
            "jsonl".into()
        ]));
        assert!(args_want_json(&["maint".into(), "--format=json".into()]));
        assert!(args_want_json(&[
            "maint".into(),
            "audit".into(),
            "--agent-summary".into()
        ]));
        assert!(!args_want_json(&[
            "maint".into(),
            "--format".into(),
            "md".into()
        ]));
    }

    #[test]
    fn protocol_build_cli_schema_and_tier_contract() {
        let schema = build_cli_schema(Some("config"));
        assert!(schema.get("openBus").is_some());
        assert_eq!(
            subcommand_tier("config", "split-local"),
            "T2_USER_APPROVAL_GATED"
        );
        assert_eq!(
            subcommand_tier("tasks", "register"),
            "T2_USER_APPROVAL_GATED"
        );
        assert_eq!(subcommand_tier("tasks", "run"), "T1_USER_AUTO_SAFE");
    }
}
