//! Non-deployed developer engineering, compatibility sunset gate, release dossier,
//! git preflight, changelog generator, and 3-layer benchmark suite (`maint-dev.exe`).

pub mod audit_ledger;
pub mod bench;
pub mod bench_baseline;
pub mod changelog;
pub mod changelog_gen;
pub mod cli;
pub mod compat;
pub mod compat_ops;
pub mod git;
pub mod git_util;
pub mod release;
pub mod release_report;
pub mod review;
pub mod sarif;
pub mod version_bump;
pub mod zip_bundle;

pub use cli::run_dev_cli_entrypoint;
