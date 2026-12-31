use crate::parser::{ArgSpec, CmdSpec};

pub static GLOBAL_ARGS: &[ArgSpec] = &[
    ArgSpec::val("home", "MAIN_DIR", "Override Maint home directory path"),
    ArgSpec::val(
        "out-dir",
        "OUT_DIR",
        "Override runtime output and state directory path",
    ),
    ArgSpec::enum_val(
        "format",
        &["json", "jsonl", "md", "human"],
        "Select output serialization format",
    ),
    ArgSpec::flag(
        "agent-summary",
        "Emit compact machine-readable JSON summary",
    ),
    ArgSpec::flag("stream", "Stream incremental NDJSON frames to stdout"),
    ArgSpec::flag(
        "dry-run",
        "Preview actions without persisting filesystem changes",
    ),
    ArgSpec::flag("approve", "Explicitly authorize mutating operations"),
    ArgSpec::flag("quiet", "Suppress non-error stdout output"),
];

pub(super) const CMD_INIT: CmdSpec = CmdSpec {
    name: "init",
    about: "Initialize standalone home config and run hardware/toolchain capability discovery",
    args: &[
        ArgSpec::flag(
            "discover",
            "Probe host caches and suggested extensions during init",
        ),
        ArgSpec::flag("force", "Overwrite existing base configuration files"),
        ArgSpec::enum_val(
            "network-mode",
            &["ask", "managed", "skip", "preset"],
            "Select network profile initialization posture",
        ),
        ArgSpec::val(
            "network-preset",
            "NETWORK_PRESET",
            "Named network configuration preset when using preset mode",
        ),
        ArgSpec::flag("with-statistics", "Enable telemetry digest aggregation"),
        ArgSpec::flag("without-statistics", "Disable telemetry digest aggregation"),
    ],
    subcommands: &[],
};

pub(super) const CMD_CAPABILITIES: CmdSpec = CmdSpec {
    name: "capabilities",
    about: "Emit live discovered host capabilities and declarative governance catalogs",
    args: &[],
    subcommands: &[],
};

pub(super) const CMD_SCHEMA: CmdSpec = CmdSpec {
    name: "schema",
    about: "Emit machine-readable CLI schema, flags, and exit code contracts",
    args: &[ArgSpec::pos(
        "command",
        false,
        "Optional command name filter",
    )],
    subcommands: &[],
};

pub(super) const CMD_PLAN: CmdSpec = CmdSpec {
    name: "plan",
    about: "Generate a fingerprinted, short-TTL remediation plan JSON without mutating files (or `plan purge` expired quarantines)",
    args: &[
        ArgSpec::enum_val(
            "target",
            &["clean", "autogc", "dedup", "sessions", "all"],
            "Remediation target scope to plan",
        ),
        ArgSpec::csv("categories", "CATEGORIES", "Filter cleanup rule categories"),
        ArgSpec::csv(
            "reclaim-categories",
            "CATEGORIES",
            "Filter session artifact reclaim categories",
        ),
        ArgSpec::val("out", "OUT", "Output path for generated plan JSON file"),
        ArgSpec::val(
            "max-temp-days",
            "MAX_TEMP_DAYS",
            "Minimum age in days for temporary file cleanup",
        ),
        ArgSpec::val(
            "dedup-root",
            "PATH",
            "Root directory path for deduplication planning",
        ),
        ArgSpec::val(
            "dedup-min-kib",
            "KIB",
            "Minimum file size in KiB for deduplication planning",
        ),
        ArgSpec::enum_val(
            "dedup-mode",
            &[
                "dry_run",
                "auto_by_volume",
                "refs_clone",
                "ntfs_immutable_hardlink",
            ],
            "Deduplication strategy mode included in the plan",
        ),
        ArgSpec::flag(
            "include-cold-seal",
            "Include eligible cold session archive sealing steps",
        ),
        ArgSpec::flag(
            "summary-only",
            "Return compact step count summary instead of full step list",
        ),
        ArgSpec::val("max-steps", "N", "Maximum number of plan steps returned"),
    ],
    subcommands: &[CmdSpec {
        name: "purge",
        about: "Inspect or purge expired `plan-*` quarantine directories older than retention TTL (dry-run unless --approve)",
        args: &[ArgSpec::val(
            "older-than-days",
            "DAYS",
            "Override quarantine retention age threshold in days",
        )],
        subcommands: &[],
    }],
};

pub(super) const CMD_APPLY: CmdSpec = CmdSpec {
    name: "apply",
    about: "Apply a validated remediation plan using reversible quarantine (requires --approve)",
    args: &[ArgSpec::val(
        "plan",
        "PLAN",
        "Path to remediation plan JSON",
    )],
    subcommands: &[],
};

pub(super) const CMD_ROLLBACK: CmdSpec = CmdSpec {
    name: "rollback",
    about: "Restore quarantined items recorded in an applied plan's rollback manifest",
    args: &[ArgSpec::val("plan", "PLAN", "Path to applied plan JSON")],
    subcommands: &[],
};

pub(super) const CMD_DAEMON: CmdSpec = CmdSpec {
    name: "daemon",
    about: "Inspect or reload resident system and user maintenance daemons",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "status",
            about: "Inspect resident system and user daemon mutex liveness and state snapshots",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "reload",
            about: "Trigger zero-downtime hot-reload of configuration across resident daemons",
            args: &[],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_MCP_SERVE: CmdSpec = CmdSpec {
    name: "mcp-serve",
    about: "Start stateless MCP 2026-07-28 stdio or Streamable HTTP JSON-RPC 2.0 server",
    args: &[
        ArgSpec::enum_val(
            "profile",
            &["core", "standard", "full"],
            "Override MCP tool exposure profile",
        ),
        ArgSpec::enum_val(
            "transport",
            &["stdio", "http"],
            "Select MCP server transport",
        ),
        ArgSpec::val(
            "bind",
            "ADDR",
            "Loopback bind IP address for HTTP transport",
        ),
        ArgSpec::val("port", "PORT", "Listening TCP port for HTTP transport"),
        ArgSpec::multi(
            "trusted-host",
            "HOST",
            "Allowed HTTP Host header or peer hostname",
        ),
        ArgSpec::val("audience", "AUD", "Expected bearer token audience claim"),
        ArgSpec::val(
            "token-env",
            "VAR",
            "Environment variable holding bearer auth token",
        ),
        ArgSpec::enum_val(
            "role",
            &["full", "prod_src_only", "tests_verify_only"],
            "Override workspace role scope for tool execution",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_AUDIT: CmdSpec = CmdSpec {
    name: "audit",
    about: "Run hardware, OS, filesystem, security, network, and context health audit",
    args: &[
        ArgSpec::enum_val(
            "scope",
            &["quick", "full", "security", "network", "context"],
            "Audit depth and subsystem scope",
        ),
        ArgSpec::flag("no-wsl", "Skip Linux guest filesystem and memory checks"),
        ArgSpec::flag(
            "include-context",
            "Include workspace context budget telemetry in quick scope",
        ),
        ArgSpec::flag(
            "all-zones",
            "Bypass zone cache and scan all configured zones",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_GOVERNOR: CmdSpec = CmdSpec {
    name: "governor",
    about: "Execute bounded runtime resource guard cycle (RAM/VRAM telemetry, spike capture, deferred tasks)",
    args: &[
        ArgSpec::flag("once", "Execute a single resource guard cycle and exit"),
        ArgSpec::val("reason", "REASON", "Audit log reason label for this run"),
        ArgSpec::flag(
            "force-memory-file-cache-report",
            "Force memory and file-cache diagnostic report computation",
        ),
        ArgSpec::flag(
            "force-log-distill",
            "Force structured diagnostic log distillation run",
        ),
        ArgSpec::flag("skip-wsl", "Skip Linux guest memory governance checks"),
        ArgSpec::flag("wsl-only", "Run only Linux guest memory governance checks"),
        ArgSpec::flag(
            "inference-only",
            "Run only local inference worker idle checks",
        ),
        ArgSpec::flag(
            "immediate-if-idle",
            "Unload idle inference worker immediately when thresholds allow",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_AUTOGC: CmdSpec = CmdSpec {
    name: "autogc",
    about: "Run 4-zone watermark-driven storage reclaim across toolchain caches and dormant projects",
    args: &[
        ArgSpec::flag("all-safe", "Enable all safe tier-1 reclaim actions"),
        ArgSpec::flag(
            "auto-safe-tier1",
            "Apply safe tier-1 rules under configured policy",
        ),
        ArgSpec::flag(
            "include-dormant-scan",
            "Scan dormant repositories for stale build artifacts",
        ),
        ArgSpec::flag(
            "include-git",
            "Run Git maintenance on eligible inactive repositories",
        ),
        ArgSpec::flag(
            "force-cargo-sweep",
            "Bypass Cargo artifact age threshold during sweep",
        ),
        ArgSpec::flag(
            "auto-compact-cold",
            "Transparently compress cold build artifacts with LZX",
        ),
        ArgSpec::flag("compact-only", "Compress eligible files without deleting"),
        ArgSpec::flag(
            "include-soft-locked",
            "Include soft-locked caches during evaluation",
        ),
        ArgSpec::flag(
            "interleaved",
            "Interleave reclaim across configured volumes",
        ),
        ArgSpec::flag("all-zones", "Scan all zones regardless of cache TTL"),
        ArgSpec::flag("ignore-boot-quiet", "Bypass post-boot stabilization guard"),
        ArgSpec::flag(
            "ignore-hw-guard",
            "Bypass active build and thermal hardware guard",
        ),
        ArgSpec::flag("include-wsl", "Include Linux guest cache reclaim"),
        ArgSpec::flag(
            "skip-context-audit",
            "Skip context telemetry audit before reclaim",
        ),
        ArgSpec::csv("ids", "IDS", "Filter rules by comma-separated rule IDs"),
        ArgSpec::csv(
            "rule-id",
            "RULE_IDS",
            "Filter registered storage reclaim path rules by stable rule ID",
        ),
        ArgSpec::csv(
            "categories",
            "CATEGORIES",
            "Filter rules by comma-separated categories",
        ),
        ArgSpec::csv(
            "only-zones",
            "ONLY_ZONES",
            "Restrict scan to comma-separated zone IDs",
        ),
        ArgSpec::enum_val(
            "watermark-mode",
            &["gb", "pct"],
            "Override volume pressure watermark unit",
        ),
        ArgSpec::val(
            "yellow-gb",
            "YELLOW_GB",
            "Override warning free GiB threshold",
        ),
        ArgSpec::val("red-gb", "RED_GB", "Override critical free GiB threshold"),
        ArgSpec::val(
            "yellow-pct",
            "YELLOW_PCT",
            "Override warning free percent threshold",
        ),
        ArgSpec::val(
            "red-pct",
            "RED_PCT",
            "Override critical free percent threshold",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_CLEAN: CmdSpec = CmdSpec {
    name: "clean",
    about: "Execute safe category-filtered cleanup across temporary, shader, and browser cache rules",
    args: &[
        ArgSpec::csv("categories", "CATEGORIES", "Filter cleanup rule categories"),
        ArgSpec::multi(
            "paths",
            "PATHS",
            "Explicit filesystem paths to inspect or clean",
        ),
        ArgSpec::val(
            "max-temp-days",
            "MAX_TEMP_DAYS",
            "Minimum age in days for temporary file deletion",
        ),
        ArgSpec::flag("wsl", "Include Linux guest temporary artifact rules"),
    ],
    subcommands: &[],
};
