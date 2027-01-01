use crate::parser::{ArgSpec, CmdSpec};

pub(super) const CMD_UAC_WORKER: CmdSpec = CmdSpec {
    name: "uac-worker",
    about: "Internal elevated UAC batch worker executing a validated elevated plan JSON",
    args: &[ArgSpec::val(
        "plan",
        "PLAN",
        "Path to validated elevated UAC batch plan JSON",
    )],
    subcommands: &[],
};

pub(super) const CMD_UAC_BATCH: CmdSpec = CmdSpec {
    name: "uac-batch",
    about: "Launch single-UAC elevated batch maintenance operations cleanly without console windows",
    args: &[
        ArgSpec::val("plan", "PLAN", "Path to prebuilt UAC batch plan JSON"),
        ArgSpec::val(
            "timeout-sec",
            "TIMEOUT_SEC",
            "Timeout in seconds waiting for worker completion",
        ),
        ArgSpec::flag("sys-temp", "Clean expired system temporary files"),
        ArgSpec::flag("win-update", "Clean staged Windows Update delivery cache"),
        ArgSpec::flag("nvidia-cache", "Clean stale NVIDIA shader/installer caches"),
        ArgSpec::flag("vss-check", "Inspect Volume Shadow Copy storage usage"),
        ArgSpec::multi(
            "vhdx-path",
            "VHDX_PATH",
            "VHDX virtual disk paths eligible for offline compaction",
        ),
        ArgSpec::csv(
            "remove-tasks",
            "REMOVE_TASKS",
            "Comma-separated scheduled task names to remove",
        ),
        ArgSpec::csv(
            "uninstall-msi-codes",
            "UNINSTALL_MSI_CODES",
            "Comma-separated MSI product GUIDs to uninstall",
        ),
        ArgSpec::csv(
            "prune-dead-hklm",
            "PRUNE_DEAD_HKLM",
            "Comma-separated HKLM uninstall keys to prune",
        ),
        ArgSpec::flag(
            "optimize-dev-drive-defender",
            "Configure Dev Drive Defender exclusions",
        ),
        ArgSpec::flag("tune-memory-agent", "Apply system memory management tuning"),
        ArgSpec::flag(
            "system-hygiene",
            "Run elevated system hygiene maintenance items",
        ),
        ArgSpec::flag("proxy-hardening", "Apply elevated network proxy hardening"),
        ArgSpec::flag(
            "enable-long-paths",
            "Enable Win32 LongPathsEnabled registry key",
        ),
        ArgSpec::val(
            "git-commit-msg",
            "GIT_COMMIT_MSG",
            "Optional commit message for elevated config sync",
        ),
        ArgSpec::val(
            "manual-log-note",
            "MANUAL_LOG_NOTE",
            "Optional note recorded into host maintenance manual",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_VERIFY_PROD: CmdSpec = CmdSpec {
    name: "verify-prod",
    about: "Verify deployed production home (PE32+ headers, zero debug/PDB/tests, SSOT purity, sandbox E2E)",
    args: &[
        ArgSpec::flag(
            "expect-daemons",
            "Fail if resident system/user daemons are not running",
        ),
        ArgSpec::flag(
            "expect-network-proxy",
            "Fail if managed network proxy bindings are inactive",
        ),
        ArgSpec::flag(
            "verify-signatures",
            "Require valid offline Authenticode/catalog signatures on deployed binaries",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_DEPLOY: CmdSpec = CmdSpec {
    name: "deploy",
    about: "Stage, validate, atomically deploy via single-UAC batch, and verify a production home",
    args: &[
        ArgSpec::val(
            "source-bin-dir",
            "SOURCE_BIN_DIR",
            "Directory containing release binaries to deploy",
        ),
        ArgSpec::val(
            "from-archive",
            "FROM_ARCHIVE",
            "Local release archive ZIP file to stage and deploy",
        ),
        ArgSpec::val(
            "from-release",
            "FROM_RELEASE",
            "Release tag version to stage and deploy",
        ),
        ArgSpec::val("target", "TARGET", "Target production Maint home directory"),
        ArgSpec::val(
            "site-overlay-dir",
            "SITE_OVERLAY_DIR",
            "Directory containing site-local `.local.json` overrides",
        ),
        ArgSpec::val(
            "git-commit-msg",
            "GIT_COMMIT_MSG",
            "Optional commit message after deploying to production home",
        ),
        ArgSpec::flag(
            "include-memory-bridge",
            "Deploy optional external memory bridge helper assets",
        ),
        ArgSpec::flag(
            "optimize-dev-drive-defender",
            "Ensure Dev Drive Defender exclusions during deploy",
        ),
        ArgSpec::flag("install-tasks", "Install or update user scheduled tasks"),
        ArgSpec::flag(
            "include-elevated-tasks",
            "Include elevated system scheduled tasks",
        ),
        ArgSpec::flag(
            "with-statistics",
            "Enable telemetry digest in deployed config",
        ),
        ArgSpec::flag(
            "without-statistics",
            "Disable telemetry digest in deployed config",
        ),
        ArgSpec::flag(
            "rollback",
            "Roll back target production home to prior generation",
        ),
        ArgSpec::val(
            "rollback-gen",
            "ROLLBACK_GEN",
            "Specific deployment generation to restore during rollback",
        ),
        ArgSpec::flag(
            "force-restart-daemons",
            "Force restart resident daemons even if binaries match",
        ),
        ArgSpec::flag(
            "no-auto-rollback",
            "Disable automatic rollback if post-deploy verification fails",
        ),
        ArgSpec::flag(
            "ignore-pending-reboot",
            "Proceed despite pending OS reboot markers",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_TASKS: CmdSpec = CmdSpec {
    name: "tasks",
    about: "Manage native Windows Task Scheduler entries cleanly via COM",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "status",
            about: "Inspect status of Maint and monitored scheduled tasks",
            args: &[
                ArgSpec::val("target", "TARGET", "Optional single task name or ID filter"),
                ArgSpec::flag("include-elevated", "Include elevated system tasks"),
                ArgSpec::flag(
                    "include-digest-task",
                    "Include weekly telemetry digest task",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "install",
            about: "Register or upgrade Maint scheduled tasks natively via COM",
            args: &[
                ArgSpec::flag("include-elevated", "Include elevated system tasks"),
                ArgSpec::flag(
                    "include-digest-task",
                    "Include weekly telemetry digest task",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "uninstall",
            about: "Remove Maint scheduled tasks cleanly via COM",
            args: &[
                ArgSpec::flag("include-elevated", "Include elevated system tasks"),
                ArgSpec::flag(
                    "include-digest-task",
                    "Include weekly telemetry digest task",
                ),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "register",
            about: "Register a scheduled task and persist specification into extensions or policy overlay",
            args: &[
                ArgSpec::val(
                    "spec-json",
                    "SPEC_JSON",
                    "Inline JSON ScheduledTaskTemplateSpec",
                ),
                ArgSpec::val(
                    "spec-file",
                    "SPEC_FILE",
                    "Path to ScheduledTaskTemplateSpec JSON file",
                ),
                ArgSpec::flag(
                    "register-elevation",
                    "Register task with elevated run level",
                ),
                ArgSpec::flag(
                    "user-scope",
                    "Persist into user-scoped third-party-extensions.json",
                ),
                ArgSpec::flag("optional", "Mark task as optional if disabled or missing"),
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
            name: "unregister",
            about: "Unregister a single scheduled task via COM (requires --approve)",
            args: &[
                ArgSpec::pos("target", true, "Task ID or Windows task path to unregister"),
                ArgSpec::flag("remove-config", "Also remove task spec from configuration"),
                ArgSpec::flag("user-scope", "Target user-scoped extensions configuration"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "run",
            about: "Trigger immediate execution of a scheduled task via COM",
            args: &[ArgSpec::pos("target", true, "Task ID or Windows task path")],
            subcommands: &[],
        },
        CmdSpec {
            name: "stop",
            about: "Stop running instances of a scheduled task via COM",
            args: &[ArgSpec::pos("target", true, "Task ID or Windows task path")],
            subcommands: &[],
        },
        CmdSpec {
            name: "enable",
            about: "Enable a scheduled task via COM",
            args: &[ArgSpec::pos("target", true, "Task ID or Windows task path")],
            subcommands: &[],
        },
        CmdSpec {
            name: "disable",
            about: "Disable a scheduled task via COM",
            args: &[ArgSpec::pos("target", true, "Task ID or Windows task path")],
            subcommands: &[],
        },
    ],
};
