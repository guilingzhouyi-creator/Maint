use crate::parser::{ArgSpec, CmdSpec};

pub(super) const CMD_COMPANION: CmdSpec = CmdSpec {
    name: "companion",
    about: "Probe, synchronize, or stop dependency-coupled companion services",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "status",
            about: "Inspect dependency ports, listeners, pause state, and semantic HTTP liveness",
            args: &[
                ArgSpec::val("id", "ID", "Optional companion service ID filter"),
                ArgSpec::flag("no-liveness", "Skip active HTTP semantic liveness probes"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "register",
            about: "Register or update a companion service spec (requires --approve)",
            args: &[
                ArgSpec::val(
                    "spec-json",
                    "SPEC_JSON",
                    "Inline JSON CompanionSupervisorSpec",
                ),
                ArgSpec::val(
                    "spec-file",
                    "SPEC_FILE",
                    "Path to CompanionSupervisorSpec JSON file",
                ),
                ArgSpec::flag("user-scope", "Persist into user-scoped extensions store"),
                ArgSpec::flag("optional", "Mark companion as optional"),
                ArgSpec::val("owner", "OWNER", "Owning component label"),
                ArgSpec::val(
                    "log-component",
                    "LOG_COMPONENT",
                    "Structured log component name",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "remove",
            about: "Remove a registered companion service by ID (requires --approve)",
            args: &[
                ArgSpec::val("id", "ID", "Companion service identifier to remove"),
                ArgSpec::flag("user-scope", "Remove from user-scoped extensions store"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "logs",
            about: "Tail isolated third-party companion log files, cluster errors, or prune stale fragments",
            args: &[
                ArgSpec::val("id", "ID", "Optional companion service ID filter"),
                ArgSpec::val("lines", "LINES", "Maximum trailing lines per log file"),
                ArgSpec::flag("include-app-logs", "Include application stderr/stdout logs"),
                ArgSpec::flag("cluster-errors", "Cluster repeated error messages"),
                ArgSpec::flag(
                    "prune-app-logs",
                    "Prune stale rotated companion log fragments",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "pause",
            about: "Set a TTL pause flag for a companion service (requires --approve)",
            args: &[
                ArgSpec::val("id", "ID", "Companion service identifier"),
                ArgSpec::val("ttl-sec", "TTL_SEC", "Pause expiration duration in seconds"),
                ArgSpec::val("reason", "REASON", "Audit log reason annotation"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "resume",
            about: "Clear a pause flag so normal supervision resumes (requires --approve)",
            args: &[ArgSpec::val("id", "ID", "Companion service identifier")],
            subcommands: &[],
        },
        CmdSpec {
            name: "sync",
            about: "Probe dependency and synchronize companion start/stop state",
            args: &[
                ArgSpec::val("id", "ID", "Optional companion service ID filter"),
                ArgSpec::val(
                    "wait-sec",
                    "WAIT_SEC",
                    "Seconds to wait for dependency readiness",
                ),
                ArgSpec::flag(
                    "stop-if-dep-down",
                    "Stop companion if dependency probe fails",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "stop",
            about: "Stop managed companion service processes cleanly",
            args: &[ArgSpec::val(
                "id",
                "ID",
                "Optional companion service ID filter",
            )],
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
            about: "Reset an open circuit breaker for a companion service or monitored task",
            args: &[ArgSpec::val("id", "ID", "Target companion or task ID")],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_GOV: CmdSpec = CmdSpec {
    name: "gov",
    about: "Inspect, validate, atomically apply, or roll back host security governance profiles",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "presets",
            about: "List built-in verified governance presets and JSON Schema",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "inspect",
            about: "Inspect active compiled governance profile, epoch, and precondition ETag",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "plan-apply",
            about: "Dry-run validate and fingerprint-check a candidate governance preset or profile JSON",
            args: &[
                ArgSpec::enum_val(
                    "preset",
                    &[
                        "strict_noninteractive",
                        "agent_sandbox",
                        "headless_server",
                        "microkernel_minimal",
                    ],
                    "Built-in governance preset identifier",
                ),
                ArgSpec::val(
                    "profile-file",
                    "PROFILE_FILE",
                    "Path to candidate profile JSON file",
                ),
                ArgSpec::val(
                    "profile-json",
                    "PROFILE_JSON",
                    "Inline JSON SecurityGovernanceProfile",
                ),
                ArgSpec::val(
                    "precondition-etag",
                    "ETAG",
                    "Expected active profile ETag lock token",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "apply",
            about: "Atomically apply a validated governance preset or profile JSON (requires --approve)",
            args: &[
                ArgSpec::enum_val(
                    "preset",
                    &[
                        "strict_noninteractive",
                        "agent_sandbox",
                        "headless_server",
                        "microkernel_minimal",
                    ],
                    "Built-in governance preset identifier",
                ),
                ArgSpec::val(
                    "profile-file",
                    "PROFILE_FILE",
                    "Path to candidate profile JSON file",
                ),
                ArgSpec::val(
                    "profile-json",
                    "PROFILE_JSON",
                    "Inline JSON SecurityGovernanceProfile",
                ),
                ArgSpec::val(
                    "precondition-etag",
                    "ETAG",
                    "Expected active profile ETag lock token",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "rollback",
            about: "Atomically roll back to a prior Last-Known-Good governance profile generation (requires --approve)",
            args: &[ArgSpec::val(
                "snapshot-generation",
                "GEN",
                "Recorded governance profile snapshot generation index",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "repair-ledger",
            about: "Quarantine a corrupt governance-decisions.jsonl with SHA-256 manifest and start a clean hash chain (dry-run unless --approve)",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "export-cedar",
            about: "Export the active SecurityGovernanceProfile as read-only Cedar policy text",
            args: &[],
            subcommands: &[],
        },
    ],
};
