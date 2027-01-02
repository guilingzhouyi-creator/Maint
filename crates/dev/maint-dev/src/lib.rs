//! Non-deployed developer engineering, compatibility sunset gate, release dossier,
//! git preflight, changelog generator, and 3-layer benchmark suite (`maint-dev.exe`).

#![forbid(unsafe_code)]

pub mod audit_ledger;
pub mod bench;
pub mod bench_baseline;
pub mod bench_stats;
pub mod changelog;
pub mod changelog_core;
pub mod changelog_gen;
pub mod cli;
pub mod commit_spec;
pub mod compat;
pub mod compat_ops;
pub mod dev_domain_purity;
pub mod git;
pub mod git_integrate;
pub mod git_merge_pr;
pub mod git_merge_pr_policy;
pub mod git_util;
pub mod hotspot;
pub mod pr_digest;
pub mod release;
pub mod release_report;
pub mod release_tag;
pub mod release_verify;
pub mod review;
pub mod review_antigaming;
pub mod review_harm;
pub mod sarif;
pub mod version_bump;
pub mod zip_bundle;

pub use cli::run_dev_cli_entrypoint;

/// File extensions governed by the repository's strict LF line-ending contract (`.gitattributes`).
pub const LF_ENFORCED_EXTS: &[&str] = &["rs", "toml", "yml", "yaml", "md", "json", "sarif", "sh"];

/// Root/special filenames governed by strict LF line endings.
pub const LF_ENFORCED_ROOT_NAMES: &[&str] = &[
    "justfile",
    ".editorconfig",
    ".gitattributes",
    ".gitignore",
    ".antigravityignore",
];

/// Shared directory-name filter for repo/gate walkers (`compat` & LF checks), aligned with `.gitignore`.
#[must_use]
pub fn should_skip_repo_scan_dir(name: &str) -> bool {
    matches!(
        name,
        "target"
            | ".git"
            | "dist"
            | "corpus"
            | "artifacts"
            | "coverage"
            | ".coverage"
            | "llvm-cov-target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "logs"
            | "reports"
            | "quarantine"
            | "parity-tmp"
            | ".sandbox"
            | "test-sandbox"
            | ".vscode"
            | ".idea"
            | ".vs"
            | ".agents"
            | ".antigravity"
            | ".claude"
            | ".codex"
            | ".cursor"
            | ".gemini"
            | ".kiro"
            | ".opencode"
            | ".trae"
            | ".windsurf"
    ) || name.starts_with("mutants.out")
        || name.starts_with("target-")
}

/// Platform-neutral hidden subprocess command routed through [`maint_core::ProcessSpawnPort`].
#[must_use]
pub(crate) fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let program = program.as_ref();
    #[cfg(unix)]
    let program = {
        use maint_core::config::catalog::{EXE_GIT, EXE_RUSTC};
        match program.to_str() {
            Some(tool @ (EXE_GIT | EXE_RUSTC)) => {
                std::ffi::OsStr::new(tool.trim_end_matches(".exe"))
            }
            _ => program,
        }
    };
    maint_core::platform_ports()
        .process_spawn
        .command_hidden(program)
}
