use crate::parser::{ArgSpec, CmdSpec};

pub(super) const CMD_CONFIG: CmdSpec = CmdSpec {
    name: "config",
    about: "Inspect, validate, diff, migrate, set, and patch consolidated Maint configuration targets",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "inventory",
            about: "List all 5 consolidated configuration targets, paths, overlay status, and SHA-256 digests",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "domains",
            about: "List all 8 logical configuration domains, generation counters, IL boundaries, and consumers",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "get",
            about: "Read effective, base, or local_overlay value from a config target/domain and optional JSON pointer",
            args: &[
                ArgSpec::val("target", "TARGET", "Configuration target name"),
                ArgSpec::val("domain", "DOMAIN", "Logical configuration domain ID"),
                ArgSpec::val("pointer", "POINTER", "RFC 6901 JSON pointer path"),
                ArgSpec::enum_val(
                    "view",
                    &["effective", "base", "local_overlay"],
                    "Configuration layer to read",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "patch",
            about: "Validate and patch a config target/domain `.local.json` overlay (requires --approve)",
            args: &[
                ArgSpec::val("target", "TARGET", "Configuration target name"),
                ArgSpec::val("domain", "DOMAIN", "Logical configuration domain ID"),
                ArgSpec::val("pointer", "POINTER", "RFC 6901 JSON pointer path"),
                ArgSpec::val(
                    "json-value",
                    "JSON_VALUE",
                    "Valid JSON literal or object value to write",
                ),
                ArgSpec::flag(
                    "merge-objects",
                    "Deep-merge JSON objects instead of replacing them",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "set",
            about: "Validate and set an exact JSON value at a pointer in `.local.json` without object merging (requires --approve)",
            args: &[
                ArgSpec::val("target", "TARGET", "Configuration target name"),
                ArgSpec::val("domain", "DOMAIN", "Logical configuration domain ID"),
                ArgSpec::val("pointer", "POINTER", "RFC 6901 JSON pointer path"),
                ArgSpec::val(
                    "json-value",
                    "JSON_VALUE",
                    "Valid JSON value to store at pointer",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "reset-overlay",
            about: "Remove `.local.json` overlay keys or reset entire target overlay (requires --approve)",
            args: &[
                ArgSpec::val("target", "TARGET", "Configuration target name"),
                ArgSpec::val("domain", "DOMAIN", "Logical configuration domain ID"),
                ArgSpec::val(
                    "pointer",
                    "POINTER",
                    "Optional RFC 6901 JSON pointer path to remove",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "validate",
            about: "Validate configuration files against Draft 2020-12 schemas and cross-domain invariants",
            args: &[
                ArgSpec::val("target", "TARGET", "Optional configuration target filter"),
                ArgSpec::val("domain", "DOMAIN", "Optional logical domain filter"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "diff",
            about: "Show RFC 6902 diff between base config and effective merged configuration",
            args: &[
                ArgSpec::val("target", "TARGET", "Optional configuration target filter"),
                ArgSpec::val("domain", "DOMAIN", "Optional logical domain filter"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "schema",
            about: "Emit JSON Schema and safety guards for consolidated configuration targets",
            args: &[
                ArgSpec::val("target", "TARGET", "Optional configuration target filter"),
                ArgSpec::val("domain", "DOMAIN", "Optional logical domain filter"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "split-local",
            about: "Split host-bound keys out of `config/policy.json` into `config/policy.local.json` (requires --approve)",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "doctor",
            about: "Audit config hygiene (stale backups, dead fields, redundant overlay keys)",
            args: &[ArgSpec::flag(
                "fix",
                "Apply safe automatic config hygiene repairs",
            )],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_RELEASES: CmdSpec = CmdSpec {
    name: "releases",
    about: "Inspect deployed production releases, rollout ledger, and optimization dossiers",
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
            about: "Show detailed release optimization dossier for deployed or specified version",
            args: &[ArgSpec::val(
                "version",
                "VERSION",
                "Release semver tag to inspect",
            )],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_MANUAL: CmdSpec = CmdSpec {
    name: "manual",
    about: "Inspect, append, snapshot, or archive the host maintenance manual",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "log",
            about: "Append a structured history entry inside the manual history code fence",
            args: &[
                ArgSpec::val("agent", "AGENT", "Agent name recorded on the log entry"),
                ArgSpec::val(
                    "sections",
                    "SECTIONS",
                    "Comma-separated maintenance sections executed",
                ),
                ArgSpec::val(
                    "reclaim",
                    "RECLAIM",
                    "Summary of reclaimed disk or memory footprint",
                ),
                ArgSpec::val("note", "NOTE", "Concise outcome note appended to history"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "snapshot",
            about: "Update the baseline snapshot summary line in the manual from latest audit metrics",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "archive",
            about: "Move excess history entries beyond `--keep-latest` into archive file via append-only transfer",
            args: &[ArgSpec::val(
                "keep-latest",
                "KEEP_LATEST",
                "Number of recent manual entries to retain",
            )],
            subcommands: &[],
        },
    ],
};

pub(super) const CMD_ZONES: CmdSpec = CmdSpec {
    name: "zones",
    about: "Inspect, probe, discover, or register custom recognition zones, audit rules, and reclaim paths",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "list",
            about: "List effective recognition zones, audit rules, and user-registered reclaim paths",
            args: &[],
            subcommands: &[],
        },
        CmdSpec {
            name: "probe",
            about: "Preview a probe evaluation against a filesystem path without mutating disk state",
            args: &[
                ArgSpec::val("path", "PATH", "Filesystem path to probe"),
                ArgSpec::enum_val("mode", &["audit", "storage_reclaim"], "Evaluation mode"),
                ArgSpec::val("min-age-days", "MIN_AGE_DAYS", "Minimum age in days filter"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "discover-autogc",
            about: "Discover unmanaged dormant tool or cache directories eligible for reclaim registration",
            args: &[ArgSpec::val(
                "limit",
                "LIMIT",
                "Maximum number of candidates returned",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "register-autogc",
            about: "Register an AutoGcPathRuleSpec from JSON into policy.local.json (requires --approve)",
            args: &[ArgSpec::val(
                "json-file",
                "JSON_FILE",
                "Path to reclaim rule JSON specification",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "unregister-autogc",
            about: "Remove a user-registered AutoGcPathRuleSpec by ID from policy.local.json (requires --approve)",
            args: &[ArgSpec::val(
                "id",
                "ID",
                "Reclaim rule identifier to remove",
            )],
            subcommands: &[],
        },
    ],
};
