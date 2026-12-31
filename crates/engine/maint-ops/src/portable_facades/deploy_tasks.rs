pub mod deploy {
    use super::super::uac_worker::{UacDoneReport, UacPlan};
    use super::super::unsupported_err;
    use super::super::verify::VerifyProdReport;
    pub use crate::repo_root::resolve_repo_root;
    use maint_core::sync::{read_json_no_bom, read_utf8_no_bom};
    use maint_core::{HomePaths, SemVer3, parse_deployment_ledger};
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, Default)]
    pub struct DeployOpts {
        pub source_bin_dir: Option<PathBuf>,
        pub from_archive: Option<PathBuf>,
        pub from_release: Option<String>,
        pub target_home: PathBuf,
        pub out_dir_override: Option<PathBuf>,
        pub site_overlay_dir: Option<PathBuf>,
        pub git_commit_msg: Option<String>,
        pub include_memory_bridge: bool,
        pub optimize_dev_drive_defender: bool,
        pub install_tasks: bool,
        pub include_elevated_tasks: bool,
        pub with_statistics: bool,
        pub without_statistics: bool,
        pub rollback: bool,
        pub rollback_gen: Option<String>,
        pub force_restart_daemons: bool,
        pub no_auto_rollback: bool,
        pub ignore_pending_reboot: bool,
        pub dry_run: bool,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct DeployReport {
        pub ok: bool,
        #[serde(rename = "dryRun")]
        pub dry_run: bool,
        #[serde(rename = "targetHome")]
        pub target_home: String,
        #[serde(rename = "sourceBinDir")]
        pub source_bin_dir: String,
        #[serde(rename = "hotReloaded")]
        pub hot_reloaded: bool,
        #[serde(rename = "rolledBack")]
        pub rolled_back: bool,
        pub plan: UacPlan,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub uac: Option<UacDoneReport>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub verify: Option<VerifyProdReport>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub warnings: Vec<String>,
    }

    pub fn run_deploy(_opts: &DeployOpts) -> anyhow::Result<DeployReport> {
        Err(unsupported_err("deploy").into())
    }

    pub fn run_releases_list(main_dir: &Path, _out_dir: &Path) -> anyhow::Result<Value> {
        let ledger_p = HomePaths::new(main_dir)
            .releases_dir()
            .join(maint_core::config::catalog::FILE_DEPLOYMENTS_JSONL);
        let entries = if ledger_p.is_file() {
            let raw = read_utf8_no_bom(&ledger_p)?;
            parse_deployment_ledger(&raw)?
        } else {
            Vec::new()
        };
        Ok(json!({
            "ok": true,
            "count": entries.len(),
            "deployments": entries,
            "platform": maint_core::platform_ports().identity.id,
        }))
    }

    pub fn run_releases_show(main_dir: &Path, version_opt: Option<&str>) -> anyhow::Result<Value> {
        let ver = match version_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => SemVer3::parse_cli(v)?,
            None => SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))?,
        };
        let hp_rel = HomePaths::new(main_dir).releases_dir();
        let prod_md = hp_rel.join(format!("v{ver}.md"));
        let prod_js = hp_rel.join(format!("v{ver}.manifest.json"));
        if prod_md.is_file() {
            let md = read_utf8_no_bom(&prod_md)?;
            let mf = read_json_no_bom::<Value>(&prod_js).ok();
            return Ok(json!({
                "ok": true,
                "version": ver.to_string(),
                "source": "deployed_home",
                "path": prod_md.display().to_string(),
                "markdown": md,
                "manifest": mf,
            }));
        }
        Err(maint_core::MaintError::InvalidConfig(format!(
            "release dossier for v{ver} not found under {}",
            hp_rel.display()
        ))
        .into())
    }
}

pub mod tasks {
    use super::super::unsupported_err;
    use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
    use serde::Serialize;
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskControlOp {
        Run,
        Stop,
        Enable,
        Disable,
    }

    impl TaskControlOp {
        #[must_use]
        pub fn as_action(self) -> &'static str {
            match self {
                Self::Run => "run",
                Self::Stop => "stop",
                Self::Enable => "enable",
                Self::Disable => "disable",
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct MaintTasksReport {
        pub ok: bool,
        pub action: String,
        #[serde(rename = "dryRun")]
        pub dry_run: bool,
        pub errors: Vec<String>,
    }

    pub fn run_tasks_status_filtered(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _target_filter: Option<&str>,
    ) -> anyhow::Result<MaintTasksReport> {
        Ok(MaintTasksReport {
            ok: false,
            action: "status".to_owned(),
            dry_run: true,
            errors: vec![unsupported_err("tasks.status").to_string()],
        })
    }

    pub fn run_tasks_install_with_opts(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.install").into())
    }

    pub fn run_tasks_uninstall_with_opts(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.uninstall").into())
    }

    pub fn run_task_register_scoped(
        _main_dir: &Path,
        _out_dir_override: Option<&Path>,
        _policy: &Policy,
        _spec: ScheduledTaskTemplateSpec,
        _register_elevation: bool,
        _user_scope: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.register").into())
    }

    pub fn run_task_unregister_scoped(
        _main_dir: &Path,
        _out_dir_override: Option<&Path>,
        _policy: &Policy,
        _target: &str,
        _remove_config: bool,
        _user_scope: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.unregister").into())
    }

    pub fn run_task_control(
        _main_dir: &Path,
        _policy: &Policy,
        _target: &str,
        op: TaskControlOp,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err(op.as_action()).into())
    }
}
