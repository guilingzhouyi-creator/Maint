use clap::{CommandFactory, ValueEnum};
use maint_core::error::{MaintError, MaintErrorEnvelope};
use maint_core::StreamSink;
use serde::Serialize;
use serde_json::{json, Value};

/// Unified machine/human output selector accepted globally via `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliOutputFormat {
    Json,
    Jsonl,
    Md,
    Human,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CliGlobalCtx {
    pub dry_run: bool,
    pub approve: bool,
    pub format: Option<CliOutputFormat>,
    pub agent_summary: bool,
    pub quiet: bool,
}

impl CliGlobalCtx {
    #[must_use]
    pub(crate) fn output_format(self) -> Option<CliOutputFormat> {
        effective_output_format(self.format, self.agent_summary)
    }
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

/// Detect before full `clap` parsing whether caller requested machine JSON output.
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

/// Emit a typed redacted error (JSON envelope when machine mode requested, plain text otherwise) and return semantic exit code.
#[must_use]
pub(crate) fn emit_cli_error(err: &anyhow::Error, wants_json: bool) -> i32 {
    let raw_env: MaintErrorEnvelope = if let Some(me) = err.downcast_ref::<MaintError>() {
        me.to_envelope()
    } else {
        MaintErrorEnvelope {
            ok: false,
            exit_code: 1,
            error_code: "E_RUNTIME".to_owned(),
            message: err.to_string(),
            retryable: false,
            hint: "Inspect runtime logs via `maint report logs --hours 24`".to_owned(),
        }
    };
    let env = maint_core::redact_error_envelope(raw_env);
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
        | "docs-verify" | "releases" | "verify-prod" | "digest" => "T0_READONLY",
        "apply" | "clean" | "governor" | "autogc" | "init" | "manual" | "rollback" | "zones"
        | "distill" | "dedup" | "sync-devmem" | "token-ledger" | "mcp-serve" => "T1_USER_AUTO_SAFE",
        #[cfg(feature = "dev-ops")]
        "bench" | "changelog" => "T1_USER_AUTO_SAFE",
        "daemon" | "tasks" | "config" => "T1_MIXED_SUBCOMMAND",
        "deploy" | "uac-batch" | "uac-worker" | "doh" | "harden" => "T3_ELEVATED_BATCH",
        #[cfg(feature = "dev-ops")]
        "release" | "git" | "compat" => "T3_ELEVATED_BATCH",
        #[cfg(feature = "testing")]
        "self-test" => "T0_READONLY",
        _ => "T2_UNKNOWN_VERIFY",
    }
}

pub(crate) fn subcommand_tier(parent: &str, sub: &str) -> &'static str {
    match (parent, sub) {
        ("daemon", "status")
        | ("tasks", "status")
        | ("config", "inventory" | "domains" | "get" | "schema")
        | ("zones", "list" | "probe" | "discover-autogc")
        | ("report", _)
        | ("doh", "check" | "status")
        | ("releases", _) => "T0_READONLY",
        #[cfg(feature = "testing")]
        ("doh", "selftest") => "T0_READONLY",
        #[cfg(feature = "dev-ops")]
        ("changelog", "preview" | "lint" | "lint-commit" | "notes" | "report")
        | ("git", "preflight") => "T0_READONLY",
        ("config", "split-local" | "migrate") | ("tasks", "register" | "unregister") => {
            "T2_USER_APPROVAL_GATED"
        }
        ("daemon", "reload")
        | ("config", "patch" | "reset-overlay")
        | ("zones", "register-autogc" | "unregister-autogc")
        | ("tasks", "run" | "stop" | "enable" | "disable")
        | ("manual", _) => "T1_USER_AUTO_SAFE",
        #[cfg(feature = "dev-ops")]
        ("changelog", "sync") | ("git", "install-hooks" | "push") => "T1_USER_AUTO_SAFE",
        ("tasks", "install" | "uninstall") | ("doh", "ensure" | "apply" | "restore" | "nudge") => {
            "T3_ELEVATED_BATCH"
        }
        _ => command_tier(parent),
    }
}

fn format_clap_arg_spec(arg: &clap::Arg) -> Option<String> {
    if arg.get_id().as_str() == "help" || arg.get_id().as_str() == "version" {
        return None;
    }
    if let Some(long) = arg.get_long() {
        let pvals: Vec<String> = arg
            .get_possible_values()
            .into_iter()
            .map(|p| p.get_name().to_owned())
            .collect();
        if !pvals.is_empty() {
            return Some(format!("--{long} <{}>", pvals.join("|")));
        }
        if arg.get_action().takes_values() {
            let vhint = arg
                .get_value_names()
                .and_then(|v| v.first())
                .map(|s| s.as_str())
                .unwrap_or("VAL");
            return Some(format!("--{long} <{vhint}>"));
        }
        return Some(format!("--{long}"));
    }
    if arg.is_positional() {
        let nm = arg
            .get_value_names()
            .and_then(|v| v.first())
            .map(|s| s.as_str())
            .unwrap_or_else(|| arg.get_id().as_str());
        return Some(if arg.is_required_set() {
            format!("<{nm}>")
        } else {
            format!("[{nm}]")
        });
    }
    None
}

/// Return machine-readable schema metadata derived directly from `clap::CommandFactory` (zero drift).
#[must_use]
pub(crate) fn build_cli_schema(cmd_filter: Option<&str>) -> Value {
    let exit_codes = json!({
        "0": "Healthy / succeeded cleanly",
        "1": "Unhandled runtime or Win32/IO failure",
        "10": "Audit or verification constraint breach (`verdict != HEALTHY`)",
        "20": "Missing Administrator privilege or protected path blocked (`E_REQUIRES_ADMIN` / `E_PROTECTED_PATH`)",
        "30": "Invalid CLI argument, expired/tampered plan, or config schema violation (`E_INVALID_CONFIG`)"
    });
    let root = crate::cli_args::Cli::command();
    let global_flags: Vec<String> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .filter_map(format_clap_arg_spec)
        .collect();
    let all_commands: Vec<Value> = root
        .get_subcommands()
        .filter(|sc| !sc.is_hide_set() && sc.get_name() != "help")
        .map(|sc| {
            let mut args = Vec::new();
            let sub_details: Vec<Value> = sc
                .get_subcommands()
                .filter(|c| !c.is_hide_set() && c.get_name() != "help")
                .map(|sub| {
                    let sub_args: Vec<String> = sub
                        .get_arguments()
                        .filter(|a| !a.is_global_set())
                        .filter_map(format_clap_arg_spec)
                        .collect();
                    json!({
                        "name": sub.get_name(),
                        "tier": subcommand_tier(sc.get_name(), sub.get_name()),
                        "args": sub_args,
                        "summary": sub.get_about().map(|s| s.to_string()).unwrap_or_default(),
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
            for a in sc.get_arguments().filter(|a| !a.is_global_set()) {
                if let Some(spec) = format_clap_arg_spec(a) {
                    args.push(spec);
                }
            }
            let summary = sc.get_about().map(|s| s.to_string()).unwrap_or_default();
            let mut obj = json!({
                "name": sc.get_name(),
                "tier": command_tier(sc.get_name()),
                "args": args,
                "summary": summary,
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

    let open_bus = json!({
        "schema": "maint.telemetry.open_bus.v1",
        "httpRoutes": [
            "/v1/telemetry/discovery",
            "/v1/telemetry/health",
            "/v1/telemetry/snapshot",
            "/v1/telemetry/series",
            "/v1/telemetry/openmetrics",
            "/v1/telemetry/otlp-metrics",
            "/v1/telemetry/schema",
            "/v1/telemetry/asyncapi",
            "/v1/telemetry/stream",
            "/v1/runtime/daemons",
            "/v1/runtime/capabilities",
            "/v1/config/domains",
            "/v1/reports/audit-latest",
            "/v1/reports/memcache",
            "/v1/reports/gc-trend",
            "/v1/reports/audit-history",
            "/v1/reports/logs",
            "/v1/logs/health",
            "/v1/otlp/logs"
        ],
        "namedPipe": maint_core::config::DEFAULT_DIGEST_PIPE_NAME,
        "cloudEventTypes": [
            "dev.maint.telemetry.connected.v1",
            "dev.maint.telemetry.digest.ready.v1",
            "dev.maint.telemetry.audit.completed.v1",
            "dev.maint.telemetry.gc.completed.v1",
            "dev.maint.telemetry.config.reloaded.v1",
            "dev.maint.telemetry.log.alert.v1"
        ]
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
}
