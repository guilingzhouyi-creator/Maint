use crate::cli_parser::{parse_cli_tokens, ArgSpec, CliParseError, CmdSpec, ParsedArgs};
use crate::protocol::CliOutputFormat;
use maint_analytics::audit::AuditScope;
use maint_analytics::plan_engine::PlanTarget;
use std::path::PathBuf;

fn parse_plan_target(s: &str) -> Option<PlanTarget> {
    match s.to_ascii_lowercase().as_str() {
        "clean" => Some(PlanTarget::Clean),
        "autogc" => Some(PlanTarget::Autogc),
        "dedup" => Some(PlanTarget::Dedup),
        "sessions" => Some(PlanTarget::Sessions),
        "all" => Some(PlanTarget::All),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliNetworkInitMode {
    Ask,
    Managed,
    Skip,
    Preset,
}

impl CliNetworkInitMode {
    fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ask" => Some(Self::Ask),
            "managed" => Some(Self::Managed),
            "skip" => Some(Self::Skip),
            "preset" => Some(Self::Preset),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliMcpProfile {
    Core,
    Standard,
    Full,
}

impl CliMcpProfile {
    fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "standard" => Some(Self::Standard),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliAuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl CliAuditScope {
    fn parse_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            "security" => Some(Self::Security),
            "network" => Some(Self::Network),
            "context" => Some(Self::Context),
            _ => None,
        }
    }
}

impl From<CliAuditScope> for AuditScope {
    fn from(v: CliAuditScope) -> Self {
        match v {
            CliAuditScope::Quick => Self::Quick,
            CliAuditScope::Full => Self::Full,
            CliAuditScope::Security => Self::Security,
            CliAuditScope::Network => Self::Network,
            CliAuditScope::Context => Self::Context,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Cli {
    pub(crate) main_dir: Option<PathBuf>,
    pub(crate) out_dir: Option<PathBuf>,
    pub(crate) format: Option<CliOutputFormat>,
    pub(crate) agent_summary: bool,
    pub(crate) stream: bool,
    pub(crate) dry_run: bool,
    pub(crate) approve: bool,
    pub(crate) quiet: bool,
    pub(crate) cmd: Cmd,
}

pub(crate) static GLOBAL_ARGS: &[ArgSpec] = &[
    ArgSpec::val("home", "MAIN_DIR"),
    ArgSpec::val("out-dir", "OUT_DIR"),
    ArgSpec::enum_val("format", &["json", "jsonl", "md", "human"]),
    ArgSpec::flag("agent-summary"),
    ArgSpec::flag("stream"),
    ArgSpec::flag("dry-run"),
    ArgSpec::flag("approve"),
    ArgSpec::flag("quiet"),
];

pub(crate) static ROOT_SUBCOMMANDS: &[CmdSpec] = &[
    CmdSpec {
        name: "init",
        about: "Initialize standalone home config and run hardware/toolchain capability discovery",
        args: &[
            ArgSpec::flag("discover"),
            ArgSpec::flag("force"),
            ArgSpec::enum_val("network-mode", &["ask", "managed", "skip", "preset"]),
            ArgSpec::val("network-preset", "NETWORK_PRESET"),
            ArgSpec::flag("with-statistics"),
            ArgSpec::flag("without-statistics"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "capabilities",
        about: "Emit live discovered host capabilities and declarative governance catalogs",
        args: &[],
        subcommands: &[],
    },
    CmdSpec {
        name: "schema",
        about: "Emit machine-readable CLI schema, flags, and exit code contracts",
        args: &[ArgSpec::pos("command", false)],
        subcommands: &[],
    },
    CmdSpec {
        name: "plan",
        about: "Generate a fingerprinted, short-TTL remediation plan JSON without mutating files",
        args: &[
            ArgSpec::enum_val("target", &["clean", "autogc", "dedup", "sessions", "all"]),
            ArgSpec::csv("categories", "CATEGORIES"),
            ArgSpec::val("out", "OUT"),
            ArgSpec::val("max-temp-days", "MAX_TEMP_DAYS"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "apply",
        about: "Apply a validated remediation plan using reversible quarantine (requires --approve)",
        args: &[ArgSpec::val("plan", "PLAN")],
        subcommands: &[],
    },
    CmdSpec {
        name: "rollback",
        about: "Restore quarantined items recorded in an applied plan's rollback manifest",
        args: &[ArgSpec::val("plan", "PLAN")],
        subcommands: &[],
    },
    CmdSpec {
        name: "daemon",
        about: "Read-only inspection of dual-IL resident daemons",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "status",
                about: "Inspect resident High/Medium daemon mutex liveness and state JSON snapshots",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "reload",
                about: "Trigger zero-downtime hot-reload of Policy & PortsConfig across resident High/Medium daemons",
                args: &[],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "mcp-serve",
        about: "Cold-start synchronous stdio JSON-RPC 2.0 MCP server",
        args: &[ArgSpec::enum_val("profile", &["core", "standard", "full"])],
        subcommands: &[],
    },
    CmdSpec {
        name: "audit",
        about: "Run hardware, OS, filesystem, security, network, and context health audit",
        args: &[
            ArgSpec::enum_val(
                "scope",
                &["quick", "full", "security", "network", "context"],
            ),
            ArgSpec::flag("no-wsl"),
            ArgSpec::flag("include-context"),
            ArgSpec::flag("all-zones"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "governor",
        about: "Execute bounded runtime governor cycle (RAM/VRAM telemetry, spike capture, deferred tasks)",
        args: &[
            ArgSpec::flag("once"),
            ArgSpec::val("reason", "REASON"),
            ArgSpec::flag("force-memcache-report"),
            ArgSpec::flag("force-log-distill"),
            ArgSpec::flag("skip-wsl"),
            ArgSpec::flag("wsl-only"),
            ArgSpec::flag("inference-only"),
            ArgSpec::flag("immediate-if-idle"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "autogc",
        about: "Run 4-zone watermark-driven Auto-GC across toolchain caches and dormant projects",
        args: &[
            ArgSpec::flag("all-safe"),
            ArgSpec::flag("auto-safe-tier1"),
            ArgSpec::flag("include-dormant-scan"),
            ArgSpec::flag("include-git"),
            ArgSpec::flag("force-cargo-sweep"),
            ArgSpec::flag("auto-compact-cold"),
            ArgSpec::flag("compact-only"),
            ArgSpec::flag("include-soft-locked"),
            ArgSpec::flag("interleaved"),
            ArgSpec::flag("all-zones"),
            ArgSpec::flag("ignore-boot-quiet"),
            ArgSpec::flag("ignore-hw-guard"),
            ArgSpec::flag("include-wsl"),
            ArgSpec::flag("skip-context-audit"),
            ArgSpec::csv("ids", "IDS"),
            ArgSpec::csv("categories", "CATEGORIES"),
            ArgSpec::csv("only-zones", "ONLY_ZONES"),
            ArgSpec::val("watermark-mode", "WATERMARK_MODE"),
            ArgSpec::val("yellow-gb", "YELLOW_GB"),
            ArgSpec::val("red-gb", "RED_GB"),
            ArgSpec::val("yellow-pct", "YELLOW_PCT"),
            ArgSpec::val("red-pct", "RED_PCT"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "clean",
        about: "Execute safe category-filtered cleanup across temp, shader, and browser cache rules",
        args: &[
            ArgSpec::csv("categories", "CATEGORIES"),
            ArgSpec::multi("paths", "PATHS"),
            ArgSpec::val("max-temp-days", "MAX_TEMP_DAYS"),
            ArgSpec::flag("wsl"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "report",
        about: "Generate or inspect structured maintenance reports (`memcache`, `gc`, `logs`)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "memcache",
                about: "Memory & cache diagnostic telemetry report",
                args: &[ArgSpec::val("hours", "HOURS"), ArgSpec::flag("include-live")],
                subcommands: &[],
            },
            CmdSpec {
                name: "gc",
                about: "Auto-GC & disk reclaim history report",
                args: &[ArgSpec::flag("sync-history")],
                subcommands: &[],
            },
            CmdSpec {
                name: "logs",
                about: "Structured maintenance log analytics report",
                args: &[
                    ArgSpec::val("hours", "HOURS"),
                    ArgSpec::csv("level", "LEVEL"),
                    ArgSpec::csv("component", "COMPONENT"),
                    ArgSpec::csv("domain", "DOMAIN"),
                    ArgSpec::val("op-id", "OP_ID"),
                    ArgSpec::val("trace-id", "TRACE_ID"),
                    ArgSpec::enum_val("scope", &["all", "core", "third_party"]),
                    ArgSpec::flag("no-external"),
                ],
                subcommands: &[],
            },
            #[cfg(feature = "telemetry-digest")]
            CmdSpec {
                name: "digest",
                about: "Cross-domain headless telemetry digest report",
                args: &[
                    ArgSpec::val("window", "WINDOW"),
                    ArgSpec::val("days", "DAYS"),
                    ArgSpec::val("hours", "HOURS"),
                    ArgSpec::val("from", "FROM"),
                    ArgSpec::val("to", "TO"),
                    ArgSpec::val("bucket", "BUCKET"),
                    ArgSpec::val("export-spec", "EXPORT_SPEC"),
                ],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "distill",
        about: "Run unified AI assistant session distillation, catalog FTS5 search/seal/restore/IR export, and cleanup pipeline",
        args: &[
            ArgSpec::val("mode", "MODE"),
            ArgSpec::flag("lifecycle-auto"),
            ArgSpec::flag("force-interval"),
            ArgSpec::csv("reclaim-categories", "RECLAIM_CATEGORIES"),
            ArgSpec::val("include-l1-compact", "INCLUDE_L1_COMPACT"),
            ArgSpec::val("include-l4-seal", "INCLUDE_L4_SEAL"),
            ArgSpec::val("sync-devmem", "SYNC_DEVMEM"),
            ArgSpec::val("subagent-gc-mode", "SUBAGENT_GC_MODE"),
            ArgSpec::val("subagent-min-age-days", "SUBAGENT_MIN_AGE_DAYS"),
            ArgSpec::val("backfill-fts-limit", "BACKFILL_FTS_LIMIT"),
            ArgSpec::flag("skip-magpie"),
            ArgSpec::flag("full-ledger-sync"),
            ArgSpec::val("agent", "AGENT"),
            ArgSpec::val("search", "SEARCH"),
            ArgSpec::flag("export-ir"),
            ArgSpec::val("seal-session", "SEAL_SESSION"),
            ArgSpec::val("restore-archive", "RESTORE_ARCHIVE"),
            ArgSpec::csv("sources", "SOURCES"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "context",
        about: "Collect multi-assistant context telemetry and write `context-audit-latest.{json,md}`",
        args: &[ArgSpec::flag("force-refresh")],
        subcommands: &[],
    },
    CmdSpec {
        name: "sync-devmem",
        about: "Synchronize session highlights with external memory bridge (`devmem_bridge.py`)",
        args: &[
            ArgSpec::flag("apply"),
            ArgSpec::flag("all-repos"),
            ArgSpec::flag("wake-gpu"),
            ArgSpec::val("max-insert", "MAX_INSERT"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "net-verify",
        about: "Verify managed `ports.json`, WinNAT excluded ranges, PortProxy, and loopback bindings",
        args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
        subcommands: &[],
    },
    CmdSpec {
        name: "net-stacks",
        about: "Manage declarative third-party network stacks, `.pbprofile` rule composition, and companion routing env",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "status",
                about: "Inspect merged network stacks, compiled `.pbprofile` hash/diff, rule provenance, and process conflicts",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "register",
                about: "Register or update a declarative `NetworkStackSpec` in `network-stacks.local.json` or `third-party-extensions.json` (`--user-scope`)",
                args: &[
                    ArgSpec::val("spec-json", "SPEC_JSON"),
                    ArgSpec::val("spec-file", "SPEC_FILE"),
                    ArgSpec::flag("user-scope"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "remove",
                about: "Remove a registered `NetworkStackSpec` by ID (use `--approve` to persist)",
                args: &[ArgSpec::val("id", "ID"), ArgSpec::flag("user-scope")],
                subcommands: &[],
            },
            CmdSpec {
                name: "sync",
                about: "Sync (compile `.pbprofile` + process aliases) and trigger daemon hot reload (use `--approve` to persist)",
                args: &[ArgSpec::flag("rollback")],
                subcommands: &[],
            },
            CmdSpec {
                name: "diff",
                about: "Show rule-level diff between active `.pbprofile` and desired compiled stacks plus LKG ring history",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "rollback",
                about: "Roll back active `.pbprofile` to a recorded LKG ring generation (or `.lkg` sidecar if `--gen` is omitted)",
                args: &[ArgSpec::val("gen", "GENERATION")],
                subcommands: &[],
            },
            CmdSpec {
                name: "env",
                about: "Inspect resolved runtime environment mutations (`unsetVars`, `setVars`, `processAliases`) for a network stack ID",
                args: &[ArgSpec::val("id", "ID")],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "tz-probe",
        about: "Probe active proxy runtime and OS/toolchain/WSL timezone drift or conflicts",
        args: &[ArgSpec::flag("deep"), ArgSpec::val("setup-dir", "SETUP_DIR")],
        subcommands: &[],
    },
    CmdSpec {
        name: "docs-verify",
        about: "Verify production home directory layout and `.docs-contract.json` invariants",
        args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
        subcommands: &[],
    },
    CmdSpec {
        name: "doh",
        about: "Inspect, check, apply, or restore Windows DNS-over-HTTPS (DoH) guard settings",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "check",
                about: "Check DoH guard readiness",
                args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
                subcommands: &[],
            },
            CmdSpec {
                name: "ensure",
                about: "Ensure DoH policy is active",
                args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
                subcommands: &[],
            },
            CmdSpec {
                name: "apply",
                about: "Apply DoH resolver profile",
                args: &[
                    ArgSpec::val("server", "SERVER"),
                    ArgSpec::val("secondary", "SECONDARY"),
                    ArgSpec::val("template", "TEMPLATE"),
                    ArgSpec::val("setup-dir", "SETUP_DIR"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "restore",
                about: "Restore baseline DNS settings",
                args: &[ArgSpec::flag("full"), ArgSpec::val("setup-dir", "SETUP_DIR")],
                subcommands: &[],
            },
            CmdSpec {
                name: "nudge",
                about: "Trigger elevated DoH nudge",
                args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
                subcommands: &[],
            },
            CmdSpec {
                name: "status",
                about: "Inspect current DoH status",
                args: &[ArgSpec::val("setup-dir", "SETUP_DIR")],
                subcommands: &[],
            },
            #[cfg(feature = "testing")]
            CmdSpec {
                name: "selftest",
                about: "Run internal DoH guard self-test",
                args: &[],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "harden",
        about: "Apply system-wide Chromium/Edge proxy and DoH hardening policies (requires Admin)",
        args: &[],
        subcommands: &[],
    },
    CmdSpec {
        name: "token-ledger",
        about: "Ingest usage CSV and pull incremental API usage telemetry into SQLite token ledger",
        args: &[ArgSpec::val("csv", "CSV"), ArgSpec::flag("full-sync")],
        subcommands: &[],
    },
    CmdSpec {
        name: "uac-worker",
        about: "Internal elevated UAC batch worker executing a validated elevated plan JSON",
        args: &[ArgSpec::val("plan", "PLAN")],
        subcommands: &[],
    },
    CmdSpec {
        name: "uac-batch",
        about: "Launch single-UAC elevated batch maintenance operations cleanly without console shims",
        args: &[
            ArgSpec::val("plan", "PLAN"),
            ArgSpec::val("timeout-sec", "TIMEOUT_SEC"),
            ArgSpec::flag("sys-temp"),
            ArgSpec::flag("win-update"),
            ArgSpec::flag("nvidia-cache"),
            ArgSpec::flag("vss-check"),
            ArgSpec::multi("vhdx-path", "VHDX_PATH"),
            ArgSpec::csv("remove-tasks", "REMOVE_TASKS"),
            ArgSpec::csv("uninstall-msi-codes", "UNINSTALL_MSI_CODES"),
            ArgSpec::csv("prune-dead-hklm", "PRUNE_DEAD_HKLM"),
            ArgSpec::flag("optimize-dev-drive-defender"),
            ArgSpec::flag("tune-memory-agent"),
            ArgSpec::flag("system-hygiene"),
            ArgSpec::flag("proxy-hardening"),
            ArgSpec::flag("enable-long-paths"),
            ArgSpec::val("git-commit-msg", "GIT_COMMIT_MSG"),
            ArgSpec::val("manual-log-note", "MANUAL_LOG_NOTE"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "verify-prod",
        about: "Verify deployed production home (PE32+ headers, zero debug/PDB/tests, SSOT purity, sandbox E2E)",
        args: &[
            ArgSpec::flag("expect-daemons"),
            ArgSpec::flag("expect-network-proxy"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "deploy",
        about: "Stage, validate, atomically deploy via single-UAC batch, and verify a production home",
        args: &[
            ArgSpec::val("source-bin-dir", "SOURCE_BIN_DIR"),
            ArgSpec::val("from-archive", "FROM_ARCHIVE"),
            ArgSpec::val("from-release", "FROM_RELEASE"),
            ArgSpec::val("target", "TARGET"),
            ArgSpec::val("site-overlay-dir", "SITE_OVERLAY_DIR"),
            ArgSpec::val("git-commit-msg", "GIT_COMMIT_MSG"),
            ArgSpec::flag("include-devmem-bridge"),
            ArgSpec::flag("optimize-dev-drive-defender"),
            ArgSpec::flag("install-tasks"),
            ArgSpec::flag("include-elevated-tasks"),
            ArgSpec::flag("with-statistics"),
            ArgSpec::flag("without-statistics"),
            #[cfg(feature = "dev-ops")]
            ArgSpec::flag("run-bench"),
            ArgSpec::flag("rollback"),
            ArgSpec::val("rollback-gen", "ROLLBACK_GEN"),
            ArgSpec::flag("force-restart-daemons"),
            ArgSpec::flag("no-auto-rollback"),
            ArgSpec::flag("ignore-pending-reboot"),
        ],
        subcommands: &[],
    },
    #[cfg(feature = "dev-ops")]
    CmdSpec {
        name: "release",
        about: "Increment three-part SemVer (auto PATCH or explicit MINOR/MAJOR), verify, build stripped PE32+ bins, and package ZIP + SHA256SUMS",
        args: &[
            ArgSpec::flag("bump-patch"),
            ArgSpec::flag("bump-minor"),
            ArgSpec::flag("bump-major"),
            ArgSpec::val("set-major", "SET_MAJOR"),
            ArgSpec::val("set-minor", "SET_MINOR"),
            ArgSpec::val("set-version", "SET_VERSION"),
            ArgSpec::flag("keep-version"),
            ArgSpec::flag("confirm-major"),
            ArgSpec::flag("follow-commits"),
            ArgSpec::flag("allow-empty-changelog"),
            ArgSpec::flag("reuse-prebuilt-bins"),
            ArgSpec::flag("skip-checks"),
            ArgSpec::flag("run-bench"),
            ArgSpec::val("dist-dir", "DIST_DIR"),
            ArgSpec::val("deploy-target", "DEPLOY_TARGET"),
            ArgSpec::flag("git-commit"),
            ArgSpec::flag("git-tag"),
        ],
        subcommands: &[],
    },
    #[cfg(feature = "dev-ops")]
    CmdSpec {
        name: "bench",
        about: "Run 3-layer zero-regression benchmark and SLA verification gate",
        args: &[
            ArgSpec::flag("record"),
            ArgSpec::flag("ratchet"),
            ArgSpec::flag("check-baseline"),
            ArgSpec::val("base", "BASE"),
            ArgSpec::val("exe-path", "EXE_PATH"),
            ArgSpec::val("baseline", "BASELINE"),
            ArgSpec::flag("sandbox-only"),
            ArgSpec::flag("binaries-only"),
            ArgSpec::flag("include-live-host-readonly"),
            ArgSpec::flag("skip-micro"),
            ArgSpec::flag("strict-baseline"),
            ArgSpec::flag("strict-drift"),
            ArgSpec::val("iterations", "ITERATIONS"),
            ArgSpec::val("out-json", "OUT_JSON"),
            ArgSpec::val("out-md", "OUT_MD"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "tasks",
        about: "Manage native Windows Task Scheduler entries (`maintd-user` / `maintd-sys` windowless tasks)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "status",
                about: "Inspect status of Maint scheduled tasks",
                args: &[
                    ArgSpec::val("target", "TARGET"),
                    ArgSpec::flag("include-elevated"),
                    ArgSpec::flag("include-digest-task"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "install",
                about: "Register or upgrade Maint scheduled tasks natively via COM",
                args: &[
                    ArgSpec::flag("include-elevated"),
                    ArgSpec::flag("include-digest-task"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "uninstall",
                about: "Remove Maint scheduled tasks cleanly via COM",
                args: &[
                    ArgSpec::flag("include-elevated"),
                    ArgSpec::flag("include-digest-task"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "register",
                about: "Register a single scheduled task via COM and persist to `tasks_catalog.custom_specs` or `third-party-extensions.json` (`--user-scope`; use `--approve` to apply)",
                args: &[
                    ArgSpec::val("spec-json", "SPEC_JSON"),
                    ArgSpec::val("spec-file", "SPEC_FILE"),
                    ArgSpec::flag("register-elevation"),
                    ArgSpec::flag("user-scope"),
                    ArgSpec::flag("optional"),
                    ArgSpec::val("owner", "OWNER"),
                    ArgSpec::val("log-component", "LOG_COMPONENT"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "unregister",
                about: "Unregister a single scheduled task via COM (use `--approve` to apply)",
                args: &[
                    ArgSpec::pos("target", true),
                    ArgSpec::flag("keep-config"),
                    ArgSpec::flag("user-scope"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "run",
                about: "Trigger execution of a single scheduled task via COM (`IRegisteredTask::Run`)",
                args: &[ArgSpec::pos("target", true)],
                subcommands: &[],
            },
            CmdSpec {
                name: "stop",
                about: "Stop running instances of a single scheduled task via COM (`IRegisteredTask::Stop`)",
                args: &[ArgSpec::pos("target", true)],
                subcommands: &[],
            },
            CmdSpec {
                name: "enable",
                about: "Enable a single scheduled task via COM (`IRegisteredTask::SetEnabled(true)`)",
                args: &[ArgSpec::pos("target", true)],
                subcommands: &[],
            },
            CmdSpec {
                name: "disable",
                about: "Disable a single scheduled task via COM (`IRegisteredTask::SetEnabled(false)`)",
                args: &[ArgSpec::pos("target", true)],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "dedup",
        about: "Staged 3-tier duplicate file finder (Size -> 4KB Edge Hash -> Full SHA-256) with optional ReFS CoW block clone",
        args: &[
            ArgSpec::val("path", "PATH"),
            ArgSpec::val("min-kb", "MIN_KB"),
            ArgSpec::flag("refs-clone"),
            ArgSpec::flag("ntfs-hardlink"),
            ArgSpec::val("mode", "MODE"),
            ArgSpec::flag("ignore-hw-guard"),
            ArgSpec::val("scan-backend", "SCAN_BACKEND"),
        ],
        subcommands: &[],
    },
    #[cfg(feature = "telemetry-digest")]
    CmdSpec {
        name: "digest",
        about: "Compute cross-domain headless telemetry snapshot & time-series for 7d or custom windows (`json` / `openmetrics` / `otlp-json`; T0 read-only unless `--push`)",
        args: &[
            ArgSpec::val("window", "WINDOW"),
            ArgSpec::val("days", "DAYS"),
            ArgSpec::val("hours", "HOURS"),
            ArgSpec::val("from", "FROM"),
            ArgSpec::val("to", "TO"),
            ArgSpec::val("bucket", "BUCKET"),
            ArgSpec::val("export-spec", "EXPORT_SPEC"),
            ArgSpec::flag("push"),
        ],
        subcommands: &[],
    },
    CmdSpec {
        name: "config",
        about: "Inspect, schema-check, patch (`.local.json`), diagnose, and reset all 5 consolidated Maint config targets (T1 gated)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "inventory",
                about: "List all 5 consolidated configuration targets, paths, overlay presence, and SHA-256 digests",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "domains",
                about: "List all 8 logical configuration domains, generation counters, IL boundaries, and consumer crates",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "get",
                about: "Read effective, base, or local_overlay value from a config target/domain and optional JSON pointer",
                args: &[
                    ArgSpec::val("target", "TARGET"),
                    ArgSpec::val("domain", "DOMAIN"),
                    ArgSpec::val("pointer", "POINTER"),
                    ArgSpec::val("view", "VIEW"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "patch",
                about: "Validate and patch a config target/domain `.local.json` overlay (requires `--approve` to persist)",
                args: &[
                    ArgSpec::val("target", "TARGET"),
                    ArgSpec::val("domain", "DOMAIN"),
                    ArgSpec::val("pointer", "POINTER"),
                    ArgSpec::val("json-value", "JSON_VALUE"),
                    ArgSpec::flag("replace-objects"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "reset-overlay",
                about: "Remove `.local.json` overlay keys or reset entire target/domain overlay (requires `--approve` to persist)",
                args: &[
                    ArgSpec::val("target", "TARGET"),
                    ArgSpec::val("domain", "DOMAIN"),
                    ArgSpec::val("pointer", "POINTER"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "schema",
                about: "Emit field overview and safety guards for one or all consolidated config targets",
                args: &[ArgSpec::val("target", "TARGET"), ArgSpec::val("domain", "DOMAIN")],
                subcommands: &[],
            },
            CmdSpec {
                name: "split-local",
                about: "Split host-bound keys and nested host pointers out of `config\\policy.json` into `config\\policy.local.json` (requires `--approve` to persist)",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "doctor",
                about: "Audit config hygiene (stale `.bak`, dead shadow fields, redundant `.local.json` keys) with optional `--fix --approve`",
                args: &[ArgSpec::flag("fix")],
                subcommands: &[],
            },
        ],
    },
    #[cfg(feature = "dev-ops")]
    CmdSpec {
        name: "changelog",
        about: "Conventional-Commit changelog preview, Unreleased sync, format/version lint, and release dossier report",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "preview",
                about: "Preview categorized changelog notes and recommended SemVer bump since previous tag (T0 read-only)",
                args: &[ArgSpec::val("since", "SINCE"), ArgSpec::val("to", "TO")],
                subcommands: &[],
            },
            CmdSpec {
                name: "sync",
                about: "Sync uncommitted commits since previous tag into `## [Unreleased]` (requires --approve to write)",
                args: &[ArgSpec::val("since", "SINCE")],
                subcommands: &[],
            },
            CmdSpec {
                name: "lint",
                about: "Validate CHANGELOG.md sections, SemVer order, placeholder ban, and optional Cargo.toml parity",
                args: &[ArgSpec::flag("strict-version")],
                subcommands: &[],
            },
            CmdSpec {
                name: "lint-commit",
                about: "Validate a git commit message file against Conventional Commits rules",
                args: &[ArgSpec::val("file", "FILE")],
                subcommands: &[],
            },
            CmdSpec {
                name: "notes",
                about: "Extract a version's release notes section from CHANGELOG.md",
                args: &[ArgSpec::val("version", "VERSION"), ArgSpec::val("out", "OUT")],
                subcommands: &[],
            },
            CmdSpec {
                name: "report",
                about: "Synthesize objective human-readable change & optimization dossier from git diff and release manifest",
                args: &[
                    ArgSpec::val("version", "VERSION"),
                    ArgSpec::val("since", "SINCE"),
                    ArgSpec::val("to", "TO"),
                    ArgSpec::flag("write"),
                ],
                subcommands: &[],
            },
        ],
    },
    #[cfg(feature = "dev-ops")]
    CmdSpec {
        name: "git",
        about: "Webhook-safe Git push, hook installation, and pre-push workspace verification gates",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "install-hooks",
                about: "Activate repository `.githooks` path locally and report dev tool readiness",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "preflight",
                about: "Run shift-left fmt, Clippy, tests, changelog lint, docs-verify, and supply-chain checks",
                args: &[
                    ArgSpec::flag("full"),
                    ArgSpec::flag("skip-tests"),
                    ArgSpec::flag("check-release-size"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "push",
                about: "Verify preflight gates and push branch + optional single release tag safely (avoids GitHub >3 tag throttling)",
                args: &[
                    ArgSpec::val("remote", "REMOTE"),
                    ArgSpec::val("branch", "BRANCH"),
                    ArgSpec::val("tag", "TAG"),
                    ArgSpec::flag("follow-latest-tag"),
                    ArgSpec::flag("skip-preflight"),
                    ArgSpec::flag("full"),
                ],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "releases",
        about: "Inspect deployed production releases, rollout history ledger, and optimization reports (T0 read-only)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "list",
                about: "List deployment provenance ledger rows and workspace release dossiers",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "show",
                about: "Show detailed change & optimization dossier markdown for the deployed or specified version",
                args: &[ArgSpec::val("version", "VERSION")],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "manual",
        about: "Inspect, append, snapshot, or archive the host maintenance manual (§D/§2/§G)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "log",
                about: "Append a formatted §D history line safely inside the manual history code fence",
                args: &[
                    ArgSpec::val("agent", "AGENT"),
                    ArgSpec::val("sections", "SECTIONS"),
                    ArgSpec::val("reclaim", "RECLAIM"),
                    ArgSpec::val("note", "NOTE"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "snapshot",
                about: "Update the `> **最近快照` baseline line in the manual from latest audit metrics",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "archive",
                about: "Move excess history lines beyond `--keep-latest` into `archive_path` via pure append (§G / R13)",
                args: &[ArgSpec::val("keep-latest", "KEEP_LATEST")],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "zones",
        about: "Inspect, probe, discover, or register custom recognition zones, audit rules, and AutoGC paths",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "list",
                about: "List effective recognition zones, audit rules, and user-registered AutoGC paths",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "probe",
                about: "Preview a probe evaluation against any path without modifying disk state (T0 read-only)",
                args: &[
                    ArgSpec::val("path", "PATH"),
                    ArgSpec::val("mode", "MODE"),
                    ArgSpec::val("min-age-days", "MIN_AGE_DAYS"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "discover-autogc",
                about: "Discover unmanaged dormant tool/cache directories eligible for AutoGC registration (T0 read-only)",
                args: &[ArgSpec::val("limit", "LIMIT")],
                subcommands: &[],
            },
            CmdSpec {
                name: "register-autogc",
                about: "Register an AutoGcPathRuleSpec from JSON into policy.local.json (requires --approve)",
                args: &[ArgSpec::val("json-file", "JSON_FILE")],
                subcommands: &[],
            },
            CmdSpec {
                name: "unregister-autogc",
                about: "Remove a user-registered AutoGcPathRuleSpec by id from policy.local.json (requires --approve)",
                args: &[ArgSpec::val("id", "ID")],
                subcommands: &[],
            },
        ],
    },
    CmdSpec {
        name: "companion",
        about: "Probe, synchronize, or stop dependency-coupled companion services (e.g. Magpie -> stack)",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "status",
                about: "Inspect dependency ports, companion listeners, pause state, and semantic HTTP liveness",
                args: &[ArgSpec::val("id", "ID"), ArgSpec::flag("no-liveness")],
                subcommands: &[],
            },
            CmdSpec {
                name: "register",
                about: "Register/update a companion supervisor in `third-party-extensions.json` (`--user-scope`) or `policy.local.json` (use `--approve` to persist)",
                args: &[
                    ArgSpec::val("spec-json", "SPEC_JSON"),
                    ArgSpec::val("spec-file", "SPEC_FILE"),
                    ArgSpec::flag("user-scope"),
                    ArgSpec::flag("optional"),
                    ArgSpec::val("owner", "OWNER"),
                    ArgSpec::val("log-component", "LOG_COMPONENT"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "remove",
                about: "Remove a registered companion supervisor by ID (use `--approve` to persist)",
                args: &[ArgSpec::val("id", "ID"), ArgSpec::flag("user-scope")],
                subcommands: &[],
            },
            CmdSpec {
                name: "logs",
                about: "Tail isolated third-party companion log files under `logs\\companions\\`, cluster errors, or prune stale fragments",
                args: &[
                    ArgSpec::val("id", "ID"),
                    ArgSpec::val("lines", "LINES"),
                    ArgSpec::flag("include-app-logs"),
                    ArgSpec::flag("cluster-errors"),
                    ArgSpec::flag("prune-app-logs"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "pause",
                about: "Set a Maint-managed TTL pause flag (`state\\companion-pause-<id>.json`) to pause supervision safely (use `--approve`)",
                args: &[
                    ArgSpec::val("id", "ID"),
                    ArgSpec::val("ttl-sec", "TTL_SEC"),
                    ArgSpec::val("reason", "REASON"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "resume",
                about: "Clear a Maint-managed pause flag so normal supervision resumes (use `--approve`)",
                args: &[ArgSpec::val("id", "ID")],
                subcommands: &[],
            },
            CmdSpec {
                name: "sync",
                about: "Probe dependency (optionally waiting up to `--wait-sec`) and sync companion start/stop",
                args: &[
                    ArgSpec::val("id", "ID"),
                    ArgSpec::val("wait-sec", "WAIT_SEC"),
                    ArgSpec::flag("stop-if-dep-down"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "stop",
                about: "Stop companion services windowlessly via configured stop command",
                args: &[ArgSpec::val("id", "ID")],
                subcommands: &[],
            },
            CmdSpec {
                name: "topology",
                about: "Inspect unified extension dependency DAG topology and live slot states",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "circuit-reset",
                about: "Reset an open circuit breaker for a companion supervisor or monitored task (use `--approve`)",
                args: &[ArgSpec::val("id", "ID")],
                subcommands: &[],
            },
        ],
    },
    #[cfg(feature = "dev-ops")]
    CmdSpec {
        name: "compat",
        about: "Enforce Compatibility Sunset Gate ceilings, TTL expirations, and unregistered drift audit",
        args: &[],
        subcommands: &[
            CmdSpec {
                name: "inventory",
                about: "Emit all registered compatibility entries, TTL expirations, and current budget metrics (exit 0)",
                args: &[],
                subcommands: &[],
            },
            CmdSpec {
                name: "audit",
                about: "Audit compatibility & architecture drift without failing exit code",
                args: &[
                    ArgSpec::val("base", "BASE"),
                    ArgSpec::val("sarif", "SARIF"),
                    ArgSpec::val("markdown-out", "MARKDOWN_OUT"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "diff",
                about: "Compare compatibility & architecture drift across files modified since `<BASE_REF>`",
                args: &[
                    ArgSpec::val("base", "BASE"),
                    ArgSpec::val("sarif", "SARIF"),
                    ArgSpec::val("markdown-out", "MARKDOWN_OUT"),
                    ArgSpec::flag("advisory"),
                ],
                subcommands: &[],
            },
            CmdSpec {
                name: "gate",
                about: "Fail-closed enforcement gate: exits non-zero if unregistered drift, over-budget, or expired entries exist",
                args: &[
                    ArgSpec::val("base", "BASE"),
                    ArgSpec::val("sarif", "SARIF"),
                    ArgSpec::val("markdown-out", "MARKDOWN_OUT"),
                ],
                subcommands: &[],
            },
        ],
    },
    #[cfg(feature = "testing")]
    CmdSpec {
        name: "self-test",
        about: "Run compiled-in end-to-end verification tests",
        args: &[],
        subcommands: &[],
    },
];

impl Cli {
    pub(crate) fn try_parse_from<I, T>(args: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let tokens: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        let (globals, root, sub, parsed) =
            parse_cli_tokens(&tokens, GLOBAL_ARGS, ROOT_SUBCOMMANDS)?;
        let cmd = build_cmd(root, sub, &parsed)?;
        Ok(Self {
            main_dir: globals.main_dir,
            out_dir: globals.out_dir,
            format: globals.format,
            agent_summary: globals.agent_summary,
            stream: globals.stream,
            dry_run: globals.dry_run,
            approve: globals.approve,
            quiet: globals.quiet,
            cmd,
        })
    }
}

fn build_cmd(root: &str, sub: Option<&str>, a: &ParsedArgs) -> Result<Cmd, CliParseError> {
    match (root, sub) {
        ("init", None) => Ok(Cmd::Init {
            discover: a.flag("discover"),
            force: a.flag("force"),
            network_mode: a.enum_or(
                "network-mode",
                CliNetworkInitMode::Ask,
                CliNetworkInitMode::parse_cli,
            )?,
            network_preset: a.opt_str("network-preset"),
            with_statistics: a.flag("with-statistics"),
            without_statistics: a.flag("without-statistics"),
        }),
        ("capabilities", None) => Ok(Cmd::Capabilities),
        ("schema", None) => Ok(Cmd::Schema {
            command: a.opt_pos(0),
        }),
        ("plan", None) => Ok(Cmd::Plan {
            target: a.enum_or("target", PlanTarget::Clean, parse_plan_target)?,
            categories: a.vec("categories"),
            out: a.opt_path("out"),
            max_temp_days: a.parse_or("max-temp-days", 7)?,
        }),
        ("apply", None) => Ok(Cmd::Apply {
            plan: a.req_path("plan")?,
        }),
        ("rollback", None) => Ok(Cmd::Rollback {
            plan: a.req_path("plan")?,
        }),
        ("daemon", Some("status")) => Ok(Cmd::Daemon {
            action: DaemonCmd::Status,
        }),
        ("daemon", Some("reload")) => Ok(Cmd::Daemon {
            action: DaemonCmd::Reload,
        }),
        ("mcp-serve", None) => Ok(Cmd::McpServe {
            profile: a.opt_enum("profile", CliMcpProfile::parse_cli)?,
        }),
        ("audit", None) => Ok(Cmd::Audit {
            scope: a.enum_or("scope", CliAuditScope::Quick, CliAuditScope::parse_cli)?,
            no_wsl: a.flag("no-wsl"),
            include_context: a.flag("include-context"),
            all_zones: a.flag("all-zones"),
        }),
        ("governor", None) => Ok(Cmd::Governor {
            once: a.flag("once"),
            reason: a.str_or("reason", "manual"),
            force_memcache_report: a.flag("force-memcache-report"),
            force_log_distill: a.flag("force-log-distill"),
            skip_wsl: a.flag("skip-wsl"),
            wsl_only: a.flag("wsl-only"),
            inference_only: a.flag("inference-only"),
            immediate_if_idle: a.flag("immediate-if-idle"),
        }),
        ("autogc", None) => Ok(Cmd::Autogc {
            all_safe: a.flag("all-safe"),
            auto_safe_tier1: a.flag("auto-safe-tier1"),
            include_dormant_scan: a.flag("include-dormant-scan"),
            include_git: a.flag("include-git"),
            force_cargo_sweep: a.flag("force-cargo-sweep"),
            auto_compact_cold: a.flag("auto-compact-cold"),
            compact_only: a.flag("compact-only"),
            include_soft_locked: a.flag("include-soft-locked"),
            interleaved: a.flag("interleaved"),
            all_zones: a.flag("all-zones"),
            ignore_boot_quiet: a.flag("ignore-boot-quiet"),
            ignore_hw_guard: a.flag("ignore-hw-guard"),
            include_wsl: a.flag("include-wsl"),
            skip_context_audit: a.flag("skip-context-audit"),
            ids: a.vec("ids"),
            categories: a.vec("categories"),
            only_zones: a.vec("only-zones"),
            watermark_mode: a.opt_str("watermark-mode"),
            yellow_gb: a.opt_parse("yellow-gb")?,
            red_gb: a.opt_parse("red-gb")?,
            yellow_pct: a.opt_parse("yellow-pct")?,
            red_pct: a.opt_parse("red-pct")?,
        }),
        ("clean", None) => Ok(Cmd::Clean {
            categories: a.vec("categories"),
            paths: a.vec("paths"),
            max_temp_days: a.parse_or("max-temp-days", 7)?,
            wsl: a.flag("wsl"),
        }),
        ("report", Some("memcache")) => Ok(Cmd::Report {
            kind: ReportCmd::Memcache {
                hours: a.parse_or("hours", 48)?,
                include_live: a.flag("include-live"),
            },
        }),
        ("report", Some("gc")) => Ok(Cmd::Report {
            kind: ReportCmd::Gc {
                sync_history: a.flag("sync-history"),
            },
        }),
        ("report", Some("logs")) => Ok(Cmd::Report {
            kind: ReportCmd::Logs {
                hours: a.parse_or("hours", 24)?,
                level: a.vec("level"),
                component: a.vec("component"),
                domain: a.vec("domain"),
                op_id: a.opt_str("op-id"),
                trace_id: a.opt_str("trace-id"),
                scope: a.str_or("scope", "all"),
                no_external: a.flag("no-external"),
            },
        }),
        #[cfg(feature = "telemetry-digest")]
        ("report", Some("digest")) => Ok(Cmd::Report {
            kind: ReportCmd::Digest {
                window: a.opt_str("window"),
                days: a.opt_parse("days")?,
                hours: a.opt_parse("hours")?,
                from: a.opt_str("from"),
                to: a.opt_str("to"),
                bucket: a.opt_str("bucket"),
                export_spec: a.str_or("export-spec", "json"),
            },
        }),
        ("distill", None) => Ok(Cmd::Distill {
            mode: a.str_or("mode", "clean"),
            lifecycle_auto: a.flag("lifecycle-auto"),
            force_interval: a.flag("force-interval"),
            reclaim_categories: a.vec("reclaim-categories"),
            include_l1_compact: a.opt_parse("include-l1-compact")?,
            include_l4_seal: a.opt_parse("include-l4-seal")?,
            sync_devmem: a.opt_parse("sync-devmem")?,
            subagent_gc_mode: a.opt_str("subagent-gc-mode"),
            subagent_min_age_days: a.opt_parse("subagent-min-age-days")?,
            backfill_fts_limit: a.opt_parse("backfill-fts-limit")?,
            skip_magpie: a.flag("skip-magpie"),
            full_ledger_sync: a.flag("full-ledger-sync"),
            agent: a.opt_str("agent"),
            search: a.opt_str("search"),
            export_ir: a.flag("export-ir"),
            seal_session: a.opt_str("seal-session"),
            restore_archive: a.opt_str("restore-archive"),
            sources: a.vec_paths("sources"),
        }),
        ("context", None) => Ok(Cmd::Context {
            force_refresh: a.flag("force-refresh"),
        }),
        ("sync-devmem", None) => Ok(Cmd::SyncDevmem {
            apply: a.flag("apply"),
            all_repos: a.flag("all-repos"),
            wake_gpu: a.flag("wake-gpu"),
            max_insert: a.parse_or("max-insert", 40)?,
        }),
        ("net-verify", None) => Ok(Cmd::NetVerify {
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("net-stacks", Some("status")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Status,
        }),
        ("net-stacks", Some("register")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                user_scope: a.flag("user-scope"),
            },
        }),
        ("net-stacks", Some("remove")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Remove {
                id: a.req_str("id")?,
                user_scope: a.flag("user-scope"),
            },
        }),
        ("net-stacks", Some("sync")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Sync {
                rollback: a.flag("rollback"),
            },
        }),
        ("net-stacks", Some("diff")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Diff,
        }),
        ("net-stacks", Some("rollback")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Rollback {
                generation: a.opt_parse("gen")?,
            },
        }),
        ("net-stacks", Some("env")) => Ok(Cmd::NetStacks {
            action: NetStacksCmd::Env {
                id: a.req_str("id")?,
            },
        }),
        ("tz-probe", None) => Ok(Cmd::TzProbe {
            deep: a.flag("deep"),
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("docs-verify", None) => Ok(Cmd::DocsVerify {
            setup_dir: a.opt_path("setup-dir"),
        }),
        ("doh", Some("check")) => Ok(Cmd::Doh {
            action: DohCmd::Check {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("ensure")) => Ok(Cmd::Doh {
            action: DohCmd::Ensure {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("apply")) => Ok(Cmd::Doh {
            action: DohCmd::Apply {
                server: a.opt_str("server"),
                secondary: a.opt_str("secondary"),
                template: a.opt_str("template"),
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("restore")) => Ok(Cmd::Doh {
            action: DohCmd::Restore {
                full: a.flag("full"),
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("nudge")) => Ok(Cmd::Doh {
            action: DohCmd::Nudge {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        ("doh", Some("status")) => Ok(Cmd::Doh {
            action: DohCmd::Status {
                setup_dir: a.opt_path("setup-dir"),
            },
        }),
        #[cfg(feature = "testing")]
        ("doh", Some("selftest")) => Ok(Cmd::Doh {
            action: DohCmd::Selftest,
        }),
        ("harden", None) => Ok(Cmd::Harden),
        ("token-ledger", None) => Ok(Cmd::TokenLedger {
            csv: a.opt_path("csv"),
            full_sync: a.flag("full-sync"),
        }),
        ("uac-worker", None) => Ok(Cmd::UacWorker {
            plan: a.req_path("plan")?,
        }),
        ("uac-batch", None) => Ok(Cmd::UacBatch {
            plan: a.opt_path("plan"),
            timeout_sec: a.parse_or("timeout-sec", 180)?,
            sys_temp: a.flag("sys-temp"),
            win_update: a.flag("win-update"),
            nvidia_cache: a.flag("nvidia-cache"),
            vss_check: a.flag("vss-check"),
            vhdx_path: a.vec("vhdx-path"),
            remove_tasks: a.vec("remove-tasks"),
            uninstall_msi_codes: a.vec("uninstall-msi-codes"),
            prune_dead_hklm: a.vec("prune-dead-hklm"),
            optimize_dev_drive_defender: a.flag("optimize-dev-drive-defender"),
            tune_memory_agent: a.flag("tune-memory-agent"),
            system_hygiene: a.flag("system-hygiene"),
            proxy_hardening: a.flag("proxy-hardening"),
            enable_long_paths: a.flag("enable-long-paths"),
            git_commit_msg: a.opt_str("git-commit-msg"),
            manual_log_note: a.opt_str("manual-log-note"),
        }),
        ("verify-prod", None) => Ok(Cmd::VerifyProd {
            expect_daemons: a.flag("expect-daemons"),
            expect_network_proxy: a.flag("expect-network-proxy"),
        }),
        ("deploy", None) => Ok(Cmd::Deploy {
            source_bin_dir: a.opt_path("source-bin-dir"),
            from_archive: a.opt_path("from-archive"),
            from_release: a.opt_str("from-release"),
            target: a.opt_path("target"),
            site_overlay_dir: a.opt_path("site-overlay-dir"),
            git_commit_msg: a.opt_str("git-commit-msg"),
            include_devmem_bridge: a.flag("include-devmem-bridge"),
            optimize_dev_drive_defender: a.flag("optimize-dev-drive-defender"),
            install_tasks: a.flag("install-tasks"),
            include_elevated_tasks: a.flag("include-elevated-tasks"),
            with_statistics: a.flag("with-statistics"),
            without_statistics: a.flag("without-statistics"),
            #[cfg(feature = "dev-ops")]
            run_bench: a.flag("run-bench"),
            rollback: a.flag("rollback"),
            rollback_gen: a.opt_str("rollback-gen"),
            force_restart_daemons: a.flag("force-restart-daemons"),
            no_auto_rollback: a.flag("no-auto-rollback"),
            ignore_pending_reboot: a.flag("ignore-pending-reboot"),
        }),
        #[cfg(feature = "dev-ops")]
        ("release", None) => Ok(Cmd::Release {
            bump_patch: a.flag("bump-patch"),
            bump_minor: a.flag("bump-minor"),
            bump_major: a.flag("bump-major"),
            set_major: a.opt_parse("set-major")?,
            set_minor: a.opt_parse("set-minor")?,
            set_version: a.opt_str("set-version"),
            keep_version: a.flag("keep-version"),
            confirm_major: a.flag("confirm-major"),
            follow_commits: a.flag("follow-commits"),
            allow_empty_changelog: a.flag("allow-empty-changelog"),
            reuse_prebuilt_bins: a.flag("reuse-prebuilt-bins"),
            skip_checks: a.flag("skip-checks"),
            run_bench: a.flag("run-bench"),
            dist_dir: a.opt_path("dist-dir"),
            deploy_target: a.opt_path("deploy-target"),
            git_commit: a.flag("git-commit"),
            git_tag: a.flag("git-tag"),
        }),
        #[cfg(feature = "dev-ops")]
        ("bench", None) => Ok(Cmd::Bench {
            record: a.flag("record"),
            ratchet: a.flag("ratchet"),
            check_baseline: a.flag("check-baseline"),
            base: a.opt_str("base"),
            exe_path: a.opt_path("exe-path"),
            baseline: a.opt_path("baseline"),
            sandbox_only: a.flag("sandbox-only"),
            binaries_only: a.flag("binaries-only"),
            include_live_host_readonly: a.flag("include-live-host-readonly"),
            skip_micro: a.flag("skip-micro"),
            strict_baseline: a.flag("strict-baseline"),
            strict_drift: a.flag("strict-drift"),
            iterations: a.parse_or("iterations", 3)?,
            out_json: a.opt_path("out-json"),
            out_md: a.opt_path("out-md"),
        }),
        ("tasks", Some("status")) => Ok(Cmd::Tasks {
            action: TasksCmd::Status {
                target: a.opt_str("target"),
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("install")) => Ok(Cmd::Tasks {
            action: TasksCmd::Install {
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("uninstall")) => Ok(Cmd::Tasks {
            action: TasksCmd::Uninstall {
                include_elevated: a.flag("include-elevated"),
                include_digest_task: a.flag("include-digest-task"),
            },
        }),
        ("tasks", Some("register")) => Ok(Cmd::Tasks {
            action: TasksCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                register_elevation: a.flag("register-elevation"),
                user_scope: a.flag("user-scope"),
                optional: a.flag("optional"),
                owner: a.opt_str("owner"),
                log_component: a.opt_str("log-component"),
            },
        }),
        ("tasks", Some("unregister")) => Ok(Cmd::Tasks {
            action: TasksCmd::Unregister {
                target: a.req_pos(0, "target")?,
                keep_config: a.flag("keep-config"),
                user_scope: a.flag("user-scope"),
            },
        }),
        ("tasks", Some("run")) => Ok(Cmd::Tasks {
            action: TasksCmd::Run {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("stop")) => Ok(Cmd::Tasks {
            action: TasksCmd::Stop {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("enable")) => Ok(Cmd::Tasks {
            action: TasksCmd::Enable {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("tasks", Some("disable")) => Ok(Cmd::Tasks {
            action: TasksCmd::Disable {
                target: a.req_pos(0, "target")?,
            },
        }),
        ("dedup", None) => Ok(Cmd::Dedup {
            path: a.opt_path("path"),
            min_kb: a.parse_or("min-kb", 64)?,
            refs_clone: a.flag("refs-clone"),
            ntfs_hardlink: a.flag("ntfs-hardlink"),
            mode: a.str_or("mode", "auto"),
            ignore_hw_guard: a.flag("ignore-hw-guard"),
            scan_backend: a.str_or("scan-backend", "auto"),
        }),
        #[cfg(feature = "telemetry-digest")]
        ("digest", None) => Ok(Cmd::Digest {
            window: a.opt_str("window"),
            days: a.opt_parse("days")?,
            hours: a.opt_parse("hours")?,
            from: a.opt_str("from"),
            to: a.opt_str("to"),
            bucket: a.opt_str("bucket"),
            export_spec: a.str_or("export-spec", "json"),
            push: a.flag("push"),
        }),
        ("config", Some("inventory")) => Ok(Cmd::Config {
            action: ConfigCmd::Inventory,
        }),
        ("config", Some("domains")) => Ok(Cmd::Config {
            action: ConfigCmd::Domains,
        }),
        ("config", Some("get")) => Ok(Cmd::Config {
            action: ConfigCmd::Get {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
                view: a.str_or("view", "effective"),
            },
        }),
        ("config", Some("patch")) => Ok(Cmd::Config {
            action: ConfigCmd::Patch {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
                json_value: a.req_str("json-value")?,
                replace_objects: a.flag("replace-objects"),
            },
        }),
        ("config", Some("reset-overlay")) => Ok(Cmd::Config {
            action: ConfigCmd::ResetOverlay {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
                pointer: a.opt_str("pointer"),
            },
        }),
        ("config", Some("schema")) => Ok(Cmd::Config {
            action: ConfigCmd::Schema {
                target: a.opt_str("target"),
                domain: a.opt_str("domain"),
            },
        }),
        ("config", Some("split-local")) => Ok(Cmd::Config {
            action: ConfigCmd::SplitLocal {},
        }),
        ("config", Some("doctor")) => Ok(Cmd::Config {
            action: ConfigCmd::Doctor { fix: a.flag("fix") },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("preview")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::Preview {
                since: a.opt_str("since"),
                to: a.str_or("to", "HEAD"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("sync")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::Sync {
                since: a.opt_str("since"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("lint")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::Lint {
                strict_version: a.flag("strict-version"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("lint-commit")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::LintCommit {
                file: a.req_path("file")?,
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("notes")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::Notes {
                version: a.opt_str("version"),
                out: a.opt_path("out"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("changelog", Some("report")) => Ok(Cmd::Changelog {
            action: ChangelogCmd::Report {
                version: a.opt_str("version"),
                since: a.opt_str("since"),
                to: a.opt_str("to"),
                write: a.flag("write"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("git", Some("install-hooks")) => Ok(Cmd::Git {
            action: GitCmd::InstallHooks,
        }),
        #[cfg(feature = "dev-ops")]
        ("git", Some("preflight")) => Ok(Cmd::Git {
            action: GitCmd::Preflight {
                full: a.flag("full"),
                skip_tests: a.flag("skip-tests"),
                check_release_size: a.flag("check-release-size"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("git", Some("push")) => Ok(Cmd::Git {
            action: GitCmd::Push {
                remote: a.str_or("remote", "origin"),
                branch: a.opt_str("branch"),
                tag: a.opt_str("tag"),
                follow_latest_tag: a.flag("follow-latest-tag"),
                skip_preflight: a.flag("skip-preflight"),
                full: a.flag("full"),
            },
        }),
        ("releases", Some("list")) => Ok(Cmd::Releases {
            action: ReleasesCmd::List,
        }),
        ("releases", Some("show")) => Ok(Cmd::Releases {
            action: ReleasesCmd::Show {
                version: a.opt_str("version"),
            },
        }),
        ("manual", Some("log")) => Ok(Cmd::Manual {
            kind: ManualCmd::Log {
                agent: a.str_or("agent", "Antigravity"),
                sections: a.str_or("sections", ""),
                reclaim: a.str_or("reclaim", ""),
                note: a.req_str("note")?,
            },
        }),
        ("manual", Some("snapshot")) => Ok(Cmd::Manual {
            kind: ManualCmd::Snapshot,
        }),
        ("manual", Some("archive")) => Ok(Cmd::Manual {
            kind: ManualCmd::Archive {
                keep_latest: a.parse_or("keep-latest", 3)?,
            },
        }),
        ("zones", Some("list")) => Ok(Cmd::Zones {
            action: ZonesCmd::List,
        }),
        ("zones", Some("probe")) => Ok(Cmd::Zones {
            action: ZonesCmd::Probe {
                path: a.req_str("path")?,
                mode: a.str_or("mode", "audit"),
                min_age_days: a.parse_or("min-age-days", 0)?,
            },
        }),
        ("zones", Some("discover-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::DiscoverAutogc {
                limit: a.parse_or("limit", 15)?,
            },
        }),
        ("zones", Some("register-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::RegisterAutogc {
                json_file: a.req_path("json-file")?,
            },
        }),
        ("zones", Some("unregister-autogc")) => Ok(Cmd::Zones {
            action: ZonesCmd::UnregisterAutogc {
                id: a.req_str("id")?,
            },
        }),
        ("companion", Some("status")) => Ok(Cmd::Companion {
            action: CompanionCmd::Status {
                id: a.opt_str("id"),
                no_liveness: a.flag("no-liveness"),
            },
        }),
        ("companion", Some("register")) => Ok(Cmd::Companion {
            action: CompanionCmd::Register {
                spec_json: a.opt_str("spec-json"),
                spec_file: a.opt_path("spec-file"),
                user_scope: a.flag("user-scope"),
                optional: a.flag("optional"),
                owner: a.opt_str("owner"),
                log_component: a.opt_str("log-component"),
            },
        }),
        ("companion", Some("remove")) => Ok(Cmd::Companion {
            action: CompanionCmd::Remove {
                id: a.req_str("id")?,
                user_scope: a.flag("user-scope"),
            },
        }),
        ("companion", Some("logs")) => Ok(Cmd::Companion {
            action: CompanionCmd::Logs {
                id: a.opt_str("id"),
                lines: a.parse_or("lines", 50)?,
                include_app_logs: a.flag("include-app-logs"),
                cluster_errors: a.flag("cluster-errors"),
                prune_app_logs: a.flag("prune-app-logs"),
            },
        }),
        ("companion", Some("pause")) => Ok(Cmd::Companion {
            action: CompanionCmd::Pause {
                id: a.req_str("id")?,
                ttl_sec: a.parse_or("ttl-sec", 600)?,
                reason: a.opt_str("reason"),
            },
        }),
        ("companion", Some("resume")) => Ok(Cmd::Companion {
            action: CompanionCmd::Resume {
                id: a.req_str("id")?,
            },
        }),
        ("companion", Some("sync")) => Ok(Cmd::Companion {
            action: CompanionCmd::Sync {
                id: a.opt_str("id"),
                wait_sec: a.parse_or("wait-sec", 0)?,
                stop_if_dep_down: a.flag("stop-if-dep-down"),
            },
        }),
        ("companion", Some("stop")) => Ok(Cmd::Companion {
            action: CompanionCmd::Stop {
                id: a.opt_str("id"),
            },
        }),
        ("companion", Some("topology")) => Ok(Cmd::Companion {
            action: CompanionCmd::Topology,
        }),
        ("companion", Some("circuit-reset")) => Ok(Cmd::Companion {
            action: CompanionCmd::CircuitReset {
                id: a.req_str("id")?,
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("compat", Some("inventory")) => Ok(Cmd::Compat {
            action: CompatCmd::Inventory,
        }),
        #[cfg(feature = "dev-ops")]
        ("compat", Some("audit")) => Ok(Cmd::Compat {
            action: CompatCmd::Audit {
                base: a.opt_str("base"),
                sarif: a.opt_path("sarif"),
                markdown_out: a.opt_path("markdown-out"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("compat", Some("diff")) => Ok(Cmd::Compat {
            action: CompatCmd::Diff {
                base: a.str_or("base", "origin/main"),
                sarif: a.opt_path("sarif"),
                markdown_out: a.opt_path("markdown-out"),
                advisory: a.flag("advisory"),
            },
        }),
        #[cfg(feature = "dev-ops")]
        ("compat", Some("gate")) => Ok(Cmd::Compat {
            action: CompatCmd::Gate {
                base: a.opt_str("base"),
                sarif: a.opt_path("sarif"),
                markdown_out: a.opt_path("markdown-out"),
            },
        }),
        #[cfg(feature = "testing")]
        ("self-test", None) => Ok(Cmd::SelfTest),
        _ => Err(CliParseError::error(format!(
            "unrecognized command path '{root}' {:?}",
            sub
        ))),
    }
}

#[derive(Debug)]
pub(crate) enum Cmd {
    Init {
        discover: bool,
        force: bool,
        network_mode: CliNetworkInitMode,
        network_preset: Option<String>,
        with_statistics: bool,
        without_statistics: bool,
    },
    Capabilities,
    Schema {
        command: Option<String>,
    },
    Plan {
        target: PlanTarget,
        categories: Vec<String>,
        out: Option<PathBuf>,
        max_temp_days: i64,
    },
    Apply {
        plan: PathBuf,
    },
    Rollback {
        plan: PathBuf,
    },
    Daemon {
        action: DaemonCmd,
    },
    McpServe {
        profile: Option<CliMcpProfile>,
    },
    Audit {
        scope: CliAuditScope,
        no_wsl: bool,
        include_context: bool,
        all_zones: bool,
    },
    Governor {
        once: bool,
        reason: String,
        force_memcache_report: bool,
        force_log_distill: bool,
        skip_wsl: bool,
        wsl_only: bool,
        inference_only: bool,
        immediate_if_idle: bool,
    },
    Autogc {
        all_safe: bool,
        auto_safe_tier1: bool,
        include_dormant_scan: bool,
        include_git: bool,
        force_cargo_sweep: bool,
        auto_compact_cold: bool,
        compact_only: bool,
        include_soft_locked: bool,
        interleaved: bool,
        all_zones: bool,
        ignore_boot_quiet: bool,
        ignore_hw_guard: bool,
        include_wsl: bool,
        skip_context_audit: bool,
        ids: Vec<String>,
        categories: Vec<String>,
        only_zones: Vec<String>,
        watermark_mode: Option<String>,
        yellow_gb: Option<f64>,
        red_gb: Option<f64>,
        yellow_pct: Option<f64>,
        red_pct: Option<f64>,
    },
    Clean {
        categories: Vec<String>,
        paths: Vec<String>,
        max_temp_days: i64,
        wsl: bool,
    },
    Report {
        kind: ReportCmd,
    },
    Distill {
        mode: String,
        lifecycle_auto: bool,
        force_interval: bool,
        reclaim_categories: Vec<String>,
        include_l1_compact: Option<bool>,
        include_l4_seal: Option<bool>,
        sync_devmem: Option<bool>,
        subagent_gc_mode: Option<String>,
        subagent_min_age_days: Option<u32>,
        backfill_fts_limit: Option<usize>,
        skip_magpie: bool,
        full_ledger_sync: bool,
        agent: Option<String>,
        search: Option<String>,
        export_ir: bool,
        seal_session: Option<String>,
        restore_archive: Option<String>,
        sources: Vec<PathBuf>,
    },
    Context {
        force_refresh: bool,
    },
    SyncDevmem {
        apply: bool,
        all_repos: bool,
        wake_gpu: bool,
        max_insert: u32,
    },
    NetVerify {
        setup_dir: Option<PathBuf>,
    },
    NetStacks {
        action: NetStacksCmd,
    },
    TzProbe {
        deep: bool,
        setup_dir: Option<PathBuf>,
    },
    DocsVerify {
        setup_dir: Option<PathBuf>,
    },
    Doh {
        action: DohCmd,
    },
    Harden,
    TokenLedger {
        csv: Option<PathBuf>,
        full_sync: bool,
    },
    UacWorker {
        plan: PathBuf,
    },
    UacBatch {
        plan: Option<PathBuf>,
        timeout_sec: u32,
        sys_temp: bool,
        win_update: bool,
        nvidia_cache: bool,
        vss_check: bool,
        vhdx_path: Vec<String>,
        remove_tasks: Vec<String>,
        uninstall_msi_codes: Vec<String>,
        prune_dead_hklm: Vec<String>,
        optimize_dev_drive_defender: bool,
        tune_memory_agent: bool,
        system_hygiene: bool,
        proxy_hardening: bool,
        enable_long_paths: bool,
        git_commit_msg: Option<String>,
        manual_log_note: Option<String>,
    },
    VerifyProd {
        expect_daemons: bool,
        expect_network_proxy: bool,
    },
    Deploy {
        source_bin_dir: Option<PathBuf>,
        from_archive: Option<PathBuf>,
        from_release: Option<String>,
        target: Option<PathBuf>,
        site_overlay_dir: Option<PathBuf>,
        git_commit_msg: Option<String>,
        include_devmem_bridge: bool,
        optimize_dev_drive_defender: bool,
        install_tasks: bool,
        include_elevated_tasks: bool,
        with_statistics: bool,
        without_statistics: bool,
        #[cfg(feature = "dev-ops")]
        run_bench: bool,
        rollback: bool,
        rollback_gen: Option<String>,
        force_restart_daemons: bool,
        no_auto_rollback: bool,
        ignore_pending_reboot: bool,
    },
    #[cfg(feature = "dev-ops")]
    Release {
        bump_patch: bool,
        bump_minor: bool,
        bump_major: bool,
        set_major: Option<u64>,
        set_minor: Option<u64>,
        set_version: Option<String>,
        keep_version: bool,
        confirm_major: bool,
        follow_commits: bool,
        allow_empty_changelog: bool,
        reuse_prebuilt_bins: bool,
        skip_checks: bool,
        run_bench: bool,
        dist_dir: Option<PathBuf>,
        deploy_target: Option<PathBuf>,
        git_commit: bool,
        git_tag: bool,
    },
    #[cfg(feature = "dev-ops")]
    Bench {
        record: bool,
        ratchet: bool,
        check_baseline: bool,
        base: Option<String>,
        exe_path: Option<PathBuf>,
        baseline: Option<PathBuf>,
        sandbox_only: bool,
        binaries_only: bool,
        include_live_host_readonly: bool,
        skip_micro: bool,
        strict_baseline: bool,
        strict_drift: bool,
        iterations: usize,
        out_json: Option<PathBuf>,
        out_md: Option<PathBuf>,
    },
    Tasks {
        action: TasksCmd,
    },
    Dedup {
        path: Option<PathBuf>,
        min_kb: u64,
        refs_clone: bool,
        ntfs_hardlink: bool,
        mode: String,
        ignore_hw_guard: bool,
        scan_backend: String,
    },
    #[cfg(feature = "telemetry-digest")]
    Digest {
        window: Option<String>,
        days: Option<f64>,
        hours: Option<i64>,
        from: Option<String>,
        to: Option<String>,
        bucket: Option<String>,
        export_spec: String,
        push: bool,
    },
    Config {
        action: ConfigCmd,
    },
    #[cfg(feature = "dev-ops")]
    Changelog {
        action: ChangelogCmd,
    },
    #[cfg(feature = "dev-ops")]
    Git {
        action: GitCmd,
    },
    Releases {
        action: ReleasesCmd,
    },
    Manual {
        kind: ManualCmd,
    },
    Zones {
        action: ZonesCmd,
    },
    Companion {
        action: CompanionCmd,
    },
    #[cfg(feature = "dev-ops")]
    Compat {
        action: CompatCmd,
    },
    #[cfg(feature = "testing")]
    SelfTest,
}

#[derive(Debug)]
pub(crate) enum NetStacksCmd {
    Status,
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Sync {
        rollback: bool,
    },
    Diff,
    Rollback {
        generation: Option<u64>,
    },
    Env {
        id: String,
    },
}

#[derive(Debug)]
pub(crate) enum CompanionCmd {
    Status {
        id: Option<String>,
        no_liveness: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Logs {
        id: Option<String>,
        lines: usize,
        include_app_logs: bool,
        cluster_errors: bool,
        prune_app_logs: bool,
    },
    Pause {
        id: String,
        ttl_sec: u64,
        reason: Option<String>,
    },
    Resume {
        id: String,
    },
    Sync {
        id: Option<String>,
        wait_sec: u64,
        stop_if_dep_down: bool,
    },
    Stop {
        id: Option<String>,
    },
    Topology,
    CircuitReset {
        id: String,
    },
}

#[derive(Debug)]
pub(crate) enum ReleasesCmd {
    List,
    Show { version: Option<String> },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug)]
pub(crate) enum ChangelogCmd {
    Preview {
        since: Option<String>,
        to: String,
    },
    Sync {
        since: Option<String>,
    },
    Lint {
        strict_version: bool,
    },
    LintCommit {
        file: PathBuf,
    },
    Notes {
        version: Option<String>,
        out: Option<PathBuf>,
    },
    Report {
        version: Option<String>,
        since: Option<String>,
        to: Option<String>,
        write: bool,
    },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug)]
pub(crate) enum GitCmd {
    InstallHooks,
    Preflight {
        full: bool,
        skip_tests: bool,
        check_release_size: bool,
    },
    Push {
        remote: String,
        branch: Option<String>,
        tag: Option<String>,
        follow_latest_tag: bool,
        skip_preflight: bool,
        full: bool,
    },
}

#[cfg(feature = "dev-ops")]
#[derive(Debug)]
pub(crate) enum CompatCmd {
    Inventory,
    Audit {
        base: Option<String>,
        sarif: Option<PathBuf>,
        markdown_out: Option<PathBuf>,
    },
    Diff {
        base: String,
        sarif: Option<PathBuf>,
        markdown_out: Option<PathBuf>,
        advisory: bool,
    },
    Gate {
        base: Option<String>,
        sarif: Option<PathBuf>,
        markdown_out: Option<PathBuf>,
    },
}

#[derive(Debug)]
pub(crate) enum TasksCmd {
    Status {
        target: Option<String>,
        include_elevated: bool,
        include_digest_task: bool,
    },
    Install {
        include_elevated: bool,
        include_digest_task: bool,
    },
    Uninstall {
        include_elevated: bool,
        include_digest_task: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        register_elevation: bool,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Unregister {
        target: String,
        keep_config: bool,
        user_scope: bool,
    },
    Run {
        target: String,
    },
    Stop {
        target: String,
    },
    Enable {
        target: String,
    },
    Disable {
        target: String,
    },
}

#[derive(Debug)]
pub(crate) enum DaemonCmd {
    Status,
    Reload,
}

#[derive(Debug)]
pub(crate) enum ZonesCmd {
    List,
    Probe {
        path: String,
        mode: String,
        min_age_days: u32,
    },
    DiscoverAutogc {
        limit: usize,
    },
    RegisterAutogc {
        json_file: PathBuf,
    },
    UnregisterAutogc {
        id: String,
    },
}

#[derive(Debug)]
pub(crate) enum ReportCmd {
    Memcache {
        hours: i64,
        include_live: bool,
    },
    Gc {
        sync_history: bool,
    },
    Logs {
        hours: i64,
        level: Vec<String>,
        component: Vec<String>,
        domain: Vec<String>,
        op_id: Option<String>,
        trace_id: Option<String>,
        scope: String,
        no_external: bool,
    },
    #[cfg(feature = "telemetry-digest")]
    Digest {
        window: Option<String>,
        days: Option<f64>,
        hours: Option<i64>,
        from: Option<String>,
        to: Option<String>,
        bucket: Option<String>,
        export_spec: String,
    },
}

#[derive(Debug)]
pub(crate) enum DohCmd {
    Check {
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        setup_dir: Option<PathBuf>,
    },
    Apply {
        server: Option<String>,
        secondary: Option<String>,
        template: Option<String>,
        setup_dir: Option<PathBuf>,
    },
    Restore {
        full: bool,
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        setup_dir: Option<PathBuf>,
    },
    Status {
        setup_dir: Option<PathBuf>,
    },
    #[cfg(feature = "testing")]
    Selftest,
}

#[derive(Debug)]
pub(crate) enum ManualCmd {
    Log {
        agent: String,
        sections: String,
        reclaim: String,
        note: String,
    },
    Snapshot,
    Archive {
        keep_latest: usize,
    },
}

#[derive(Debug)]
pub(crate) enum ConfigCmd {
    Inventory,
    Domains,
    Get {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
        view: String,
    },
    Patch {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
        json_value: String,
        replace_objects: bool,
    },
    ResetOverlay {
        target: Option<String>,
        domain: Option<String>,
        pointer: Option<String>,
    },
    Schema {
        target: Option<String>,
        domain: Option<String>,
    },
    SplitLocal {},
    Doctor {
        fix: bool,
    },
}
