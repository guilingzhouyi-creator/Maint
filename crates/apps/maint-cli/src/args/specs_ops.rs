use crate::parser::{ArgSpec, CmdSpec};

pub(super) const CMD_NET_VERIFY: CmdSpec = CmdSpec {
    name: "net-verify",
    about: "Verify managed port roles, WinNAT excluded ranges, PortProxy, and loopback bindings",
    args: &[ArgSpec::val(
        "setup-dir",
        "SETUP_DIR",
        "Override network setup directory path",
    )],
    subcommands: &[],
};

pub(super) const CMD_NET_STACKS: CmdSpec = CmdSpec {
    name: "net-stacks",
    about: "Manage declarative network stacks, compiled bridge profile rules, and routing env",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "status",
            about: "Inspect merged network stacks, compiled profile digest, and process conflicts",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "register",
            about: "Register or update a declarative NetworkStackSpec in network.local.json or third-party-extensions.json",
            args: &[
                ArgSpec::val(
                    "spec-json",
                    "SPEC_JSON",
                    "Inline JSON specification for the network stack",
                ),
                ArgSpec::val(
                    "spec-file",
                    "SPEC_FILE",
                    "Path to JSON file containing NetworkStackSpec",
                ),
                ArgSpec::flag("user-scope", "Persist into user-scoped extensions store"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "remove",
            about: "Remove a registered NetworkStackSpec by ID (requires --approve)",
            args: &[
                ArgSpec::val("id", "ID", "Network stack identifier to remove"),
                ArgSpec::flag("user-scope", "Remove from user-scoped extensions store"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "sync",
            about: "Compile bridge rules and process aliases, then trigger daemon reload (requires --approve)",
            args: &[ArgSpec::flag(
                "rollback",
                "Restore prior profile generation if verification fails",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "diff",
            about: "Show rule-level diff between active and compiled stack rules plus rollback ring history",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "rollback",
            about: "Roll back active bridge profile to a recorded last-known-good generation",
            args: &[ArgSpec::val(
                "snapshot-generation",
                "GENERATION",
                "Last-known-good generation index to restore",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "env",
            about: "Inspect resolved environment variables and process aliases for a network stack ID",
            args: &[ArgSpec::val("id", "ID", "Network stack identifier")],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_TZ_PROBE: CmdSpec = CmdSpec {
    name: "tz-probe",
    about: "Probe active proxy runtime and OS/toolchain/WSL timezone drift or conflicts",
    args: &[
        ArgSpec::flag(
            "deep",
            "Run deep toolchain timezone probe including external CLI binaries",
        ),
        ArgSpec::val("setup-dir", "SETUP_DIR", "Override setup directory path"),
    ],
    subcommands: &[],
};

pub(super) const CMD_DOCS_VERIFY: CmdSpec = CmdSpec {
    name: "docs-verify",
    about: "Verify production home directory layout and `.docs-contract.json` invariants",
    args: &[ArgSpec::val(
        "setup-dir",
        "SETUP_DIR",
        "Override repository setup directory path",
    )],
    subcommands: &[],
};

pub(super) const CMD_DOH: CmdSpec = CmdSpec {
    name: "doh",
    about: "Inspect, check, apply, or restore Windows DNS-over-HTTPS (DoH) guard settings",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "check",
            about: "Check DoH guard readiness",
            args: &[ArgSpec::val(
                "setup-dir",
                "SETUP_DIR",
                "Override setup directory path",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "ensure",
            about: "Ensure DoH policy is active",
            args: &[ArgSpec::val(
                "setup-dir",
                "SETUP_DIR",
                "Override setup directory path",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "apply",
            about: "Apply DoH resolver profile",
            args: &[
                ArgSpec::val("server", "SERVER", "Primary DNS resolver IP address"),
                ArgSpec::val(
                    "secondary",
                    "SECONDARY",
                    "Secondary DNS resolver IP address",
                ),
                ArgSpec::val("template", "TEMPLATE", "HTTPS DoH URI template"),
                ArgSpec::val("setup-dir", "SETUP_DIR", "Override setup directory path"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "restore",
            about: "Restore baseline DNS settings",
            args: &[
                ArgSpec::flag("full", "Reset all managed interface DNS overrides"),
                ArgSpec::val("setup-dir", "SETUP_DIR", "Override setup directory path"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "nudge",
            about: "Trigger elevated DoH health check reconciliation",
            args: &[ArgSpec::val(
                "setup-dir",
                "SETUP_DIR",
                "Override setup directory path",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "status",
            about: "Inspect current DoH configuration status",
            args: &[ArgSpec::val(
                "setup-dir",
                "SETUP_DIR",
                "Override setup directory path",
            )],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_HARDEN: CmdSpec = CmdSpec {
    name: "harden",
    about: "Apply system-wide browser proxy and DoH hardening policies (requires elevation)",
    args: &[],
    subcommands: &[],
};

pub(super) const CMD_TOKEN_LEDGER: CmdSpec = CmdSpec {
    name: "token-ledger",
    about: "Ingest usage CSV and pull incremental API usage telemetry into SQLite token ledger",
    args: &[
        ArgSpec::val("csv", "CSV", "Path to usage telemetry CSV file to ingest"),
        ArgSpec::flag("full-sync", "Re-ingest full usage history instead of delta"),
    ],
    subcommands: &[],
};

pub(super) const CMD_DEDUP: CmdSpec = CmdSpec {
    name: "dedup",
    about: "Staged 3-tier duplicate file finder (Size -> 4KB Edge Hash -> full BLAKE3) with optional ReFS clone",
    args: &[
        ArgSpec::val("path", "PATH", "Root directory to scan for duplicate files"),
        ArgSpec::val("min-kb", "MIN_KB", "Minimum file size in KiB to consider"),
        ArgSpec::flag(
            "refs-clone",
            "Deduplicate via ReFS block clone (requires --approve)",
        ),
        ArgSpec::flag(
            "ntfs-hardlink",
            "Deduplicate via NTFS hardlink (requires --approve)",
        ),
        ArgSpec::enum_val(
            "mode",
            &[
                "auto",
                "auto_by_volume",
                "dry_run",
                "refs_clone",
                "ntfs_immutable_hardlink",
            ],
            "Deduplication execution strategy mode",
        ),
        ArgSpec::flag("ignore-hw-guard", "Bypass thermal and active-build guard"),
        ArgSpec::enum_val(
            "scan-backend",
            &["auto", "mft", "worksteal"],
            "Filesystem enumeration backend strategy",
        ),
    ],
    subcommands: &[],
};

#[cfg(feature = "telemetry-digest")]
pub(super) const CMD_DIGEST: CmdSpec = CmdSpec {
    name: "digest",
    about: "Compute cross-domain headless telemetry snapshot and time-series (json / openmetrics / otlp)",
    args: &[
        ArgSpec::enum_val(
            "window",
            &["24h", "7d", "14d", "30d", "calendar_week", "custom"],
            "Named aggregation time window preset",
        ),
        ArgSpec::val("days", "DAYS", "Custom lookback duration in days"),
        ArgSpec::val("hours", "HOURS", "Custom lookback duration in hours"),
        ArgSpec::val("from", "FROM", "Custom window start timestamp (RFC 3339)"),
        ArgSpec::val("to", "TO", "Custom window end timestamp (RFC 3339)"),
        ArgSpec::enum_val(
            "bucket",
            &["auto", "hour", "day"],
            "Time-series bucket size",
        ),
        ArgSpec::enum_val(
            "export-spec",
            &["json", "openmetrics", "otlp"],
            "Select digest export wire format",
        ),
        ArgSpec::flag(
            "push",
            "Dispatch CloudEvents push notification after computing digest",
        ),
    ],
    subcommands: &[],
};
