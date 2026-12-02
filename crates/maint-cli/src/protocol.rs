use clap::ValueEnum;
use maint_core::error::{MaintError, MaintErrorEnvelope};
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

pub(crate) fn render_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
    compact_legacy: bool,
) -> anyhow::Result<String> {
    match format {
        Some(CliOutputFormat::Jsonl) => Ok(serde_json::to_string(val)?),
        Some(CliOutputFormat::Json) => Ok(serde_json::to_string_pretty(val)?),
        Some(CliOutputFormat::Md | CliOutputFormat::Human) => {
            Ok(serde_json::to_string_pretty(val)?)
        }
        None => {
            if compact_legacy {
                Ok(serde_json::to_string(val)?)
            } else {
                Ok(serde_json::to_string_pretty(val)?)
            }
        }
    }
}

pub(crate) fn print_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
    compact_legacy: bool,
) -> anyhow::Result<()> {
    println!("{}", render_value(val, format, compact_legacy)?);
    Ok(())
}

/// Detect before full `clap` parsing whether caller requested machine JSON output.
#[must_use]
pub(crate) fn args_want_json(args: &[String]) -> bool {
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        if arg == "--agent-summary" || arg == "--json-only" {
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

/// Emit a typed error (JSON envelope when machine mode requested, plain text otherwise) and return semantic exit code.
#[must_use]
pub(crate) fn emit_cli_error(err: &anyhow::Error, wants_json: bool) -> i32 {
    let env: MaintErrorEnvelope = if let Some(me) = err.downcast_ref::<MaintError>() {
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

/// Return machine-readable schema metadata for all CLI commands or a targeted command.
#[must_use]
pub(crate) fn build_cli_schema(cmd_filter: Option<&str>) -> Value {
    let exit_codes = json!({
        "0": "Healthy / succeeded cleanly",
        "1": "Unhandled runtime or Win32/IO failure",
        "10": "Audit or verification constraint breach (`verdict != HEALTHY`)",
        "20": "Missing Administrator privilege or protected path blocked (`E_REQUIRES_ADMIN` / `E_PROTECTED_PATH`)",
        "30": "Invalid CLI argument, expired/tampered plan, or config schema violation (`E_INVALID_CONFIG`)"
    });
    let global_flags = json!([
        "--home <DIR>",
        "--out-dir <DIR>",
        "--format <json|jsonl|md|human>",
        "--agent-summary",
        "--dry-run",
        "--approve",
        "--quiet"
    ]);
    let all_commands = vec![
        json!({ "name": "init", "tier": "T1_USER_AUTO_SAFE", "args": ["--discover", "--force"], "summary": "Bootstrap standalone config and discover host capabilities" }),
        json!({ "name": "audit", "tier": "T0_READONLY", "args": ["--scope <Quick|Full|Security|Network|Context>", "--no-wsl", "--json-only", "--include-context"], "summary": "Read-only hardware, memory, port, security, agent, and context audit" }),
        json!({ "name": "governor", "tier": "T1_USER_AUTO_SAFE", "args": ["--once", "--reason <STR>", "--force-memcache-report", "--force-log-distill", "--skip-wsl", "--wsl-only", "--inference-only", "--immediate-if-idle"], "summary": "Single-tick memory/cache/WSL/inference governor" }),
        json!({ "name": "autogc", "tier": "T1_USER_AUTO_SAFE", "args": ["--all-safe", "--auto-safe-tier1", "--include-dormant-scan", "--force-cargo-sweep", "--auto-compact-cold", "--compact-only", "--include-soft-locked", "--include-wsl", "--skip-context-audit", "--ids <CSV>", "--categories <CSV>", "--watermark-mode <gb|pct>", "--yellow-gb <N>", "--red-gb <N>", "--yellow-pct <N>", "--red-pct <N>"], "summary": "DevDrive/toolchain/session GC & NTFS LZX compaction" }),
        json!({ "name": "clean", "tier": "T1_USER_AUTO_SAFE", "args": ["--categories <CSV>", "--paths <PATH>...", "--max-temp-days <N>", "--wsl"], "summary": "Declarative Tier-1 safe cache cleanup (respects protected_prefixes)" }),
        json!({ "name": "manual", "tier": "T1_USER_AUTO_SAFE", "args": ["<log|snapshot|archive>", "--note <STR>", "--keep-latest <N>"], "summary": "Safely append §D logs, refresh §2 snapshot, or archive older manual history (§G/R13)" }),
        json!({ "name": "capabilities", "tier": "T0_READONLY", "args": [], "summary": "Discover volumes, GPU/NVML, WSL distros, proxy stack, agent stores, and rule catalogs" }),
        json!({ "name": "schema", "tier": "T0_READONLY", "args": ["[COMMAND]"], "summary": "Emit machine-readable CLI schema and exit code contract" }),
        json!({ "name": "plan", "tier": "T0_READONLY", "args": ["--target <clean|autogc|dedup|all>", "--categories <CSV>", "--out <FILE>", "--max-temp-days <N>"], "summary": "Generate SHA-256 fingerprinted, short-TTL remediation plan JSON" }),
        json!({ "name": "apply", "tier": "T1_USER_AUTO_SAFE", "args": ["--plan <FILE>"], "summary": "Validate TTL/fingerprint and execute reversible quarantined plan steps (requires --approve)" }),
        json!({ "name": "rollback", "tier": "T1_USER_AUTO_SAFE", "args": ["--plan <FILE>"], "summary": "Restore quarantined items from an applied plan rollback manifest" }),
        json!({ "name": "daemon", "tier": "T1_USER_AUTO_SAFE", "args": ["<status|reload>"], "summary": "Read live mutex status or trigger zero-downtime hot-reload across High/Medium daemons" }),
        json!({ "name": "zones", "tier": "T1_USER_AUTO_SAFE", "args": ["<list|probe|discover-autogc|register-autogc|unregister-autogc>", "--path <DIR>", "--json-file <FILE>", "--id <STR>"], "summary": "Inspect recognition zones, preview dry-run probe accuracy, discover AutoGC candidates, or manage custom AutoGC paths" }),
        json!({ "name": "tasks", "tier": "T1_USER_AUTO_SAFE", "args": ["<status|install|uninstall>", "--include-elevated"], "summary": "Manage windowless Windows Scheduled Tasks via native COM" }),
        json!({ "name": "verify-prod", "tier": "T0_READONLY", "args": ["--expect-daemons", "--expect-network-proxy", "--allow-legacy-shims"], "summary": "Validate stripped PE32+ headers, SSOT purity, and sandbox E2E deployment" }),
        json!({ "name": "deploy", "tier": "T3_ELEVATED_BATCH", "args": ["--source-bin-dir <DIR>", "--target <DIR>", "--cleanup-legacy-shims", "--install-tasks", "--run-bench", "--rollback", "--force-restart-daemons", "--no-auto-rollback"], "summary": "Stage, verify, and atomically deploy (L1 hot-reload / L2 restart) or rollback via shadow single-UAC batch" }),
        json!({ "name": "release", "tier": "T1_USER_AUTO_SAFE", "args": ["--bump-patch", "--bump-minor", "--bump-major --confirm-major", "--set-minor <N>", "--set-major <N> --confirm-major", "--set-version <X.Y.Z>", "--follow-commits", "--allow-empty-changelog", "--keep-version", "--dist-dir <DIR>", "--deploy-target <DIR>", "--run-bench", "--git-commit", "--git-tag"], "summary": "Advance SemVer (auto PATCH or --follow-commits), synthesize CHANGELOG.md, verify/build stripped binaries, and package ZIP + SHA256SUMS + RELEASE-NOTES" }),
        json!({ "name": "changelog", "tier": "T0_READONLY", "args": ["<preview|sync|lint|lint-commit|notes|report>"], "summary": "Parse Conventional Commits, sync [Unreleased], lint CHANGELOG.md, validate commit headers, extract notes, and synthesize objective release dossiers" }),
        json!({ "name": "releases", "tier": "T0_READONLY", "args": ["<list|show>", "--version <X.Y.Z>"], "summary": "Inspect deployed rollout ledger (`deployments.jsonl`) and per-release change & optimization reports" }),
        json!({ "name": "bench", "tier": "T0_READONLY", "args": ["--record", "--sandbox-only", "--include-live-host-readonly", "--skip-micro", "--iterations <N>"], "summary": "Execute 3-layer zero-regression binary, microbench, and CLI SLA verification" }),
        json!({ "name": "uac-batch", "tier": "T3_ELEVATED_BATCH", "args": ["--plan <FILE>", "--sys-temp", "--win-update", "--nvidia-cache", "--vss-check", "--proxy-hardening", "--git-commit-msg <MSG>"], "summary": "Execute allowlisted elevated tasks in a single UAC prompt" }),
        json!({ "name": "dedup", "tier": "T0_READONLY", "args": ["--path <DIR>", "--min-kb <N>", "--refs-clone"], "summary": "Staged 3-tier duplicate file finder with optional ReFS CoW block clone (--approve)" }),
        json!({ "name": "mcp-serve", "tier": "T0_READONLY", "args": ["--profile <core|standard|full>"], "summary": "Cold-start synchronous stdio JSON-RPC 2.0 MCP v2 server (dynamic capability-gated tools, resources/*, prompts/*, structured MaintErrorEnvelope)" }),
    ];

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
            "commands": matched,
        });
    }

    json!({
        "schemaVersion": 1,
        "exitCodes": exit_codes,
        "globalFlags": global_flags,
        "errorEnvelopeSchema": {
            "ok": false,
            "exitCode": "i32 (1|10|20|30)",
            "errorCode": "string",
            "message": "string",
            "retryable": "bool",
            "hint": "string"
        },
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
