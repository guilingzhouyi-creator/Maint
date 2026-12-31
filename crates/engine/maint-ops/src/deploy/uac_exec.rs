use crate::uac_worker::{
    UacDoneReport, UacPlan, execute_uac_plan_inner, launch_uac_batch_with_worker,
};
use crate::verify::{VerifyProdOpts, VerifyProdReport, run_verify_prod};
use maint_core::config::catalog;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeployAuditRecord {
    pub schema: u8,
    pub ts: String,
    pub op_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_deployed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_home: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reloaded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_asserts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_errors: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<String>,
}

pub(super) fn is_dir_writable_probe(dir: &Path) -> bool {
    let probe_dir = if dir.join(catalog::REL_BIN_DIR).is_dir() {
        dir.join(catalog::REL_BIN_DIR)
    } else if dir.join(catalog::REL_CONFIG_DIR).is_dir() {
        dir.join(catalog::REL_CONFIG_DIR)
    } else if dir.is_dir() {
        dir.to_path_buf()
    } else {
        return true;
    };
    let probe = probe_dir.join(format!(".maint_write_probe_{}.tmp", std::process::id()));
    let ok = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)
        .is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

pub(super) fn execute_staged_uac_plan(
    plan: &UacPlan,
    plan_prefix: &str,
    stamp: &str,
    needs_uac: bool,
    timeout_sec: u32,
    shadow_hint: Option<&Path>,
) -> anyhow::Result<UacDoneReport> {
    let plan_path = std::env::temp_dir().join(format!("{plan_prefix}_{stamp}.json"));
    write_atomic_utf8(
        &plan_path,
        &format!("{}\n", maint_core::to_pretty_json(plan)?),
    )?;
    let uac_res = if needs_uac {
        launch_uac_batch_with_worker(&plan_path, timeout_sec, shadow_hint)
    } else {
        execute_uac_plan_inner(&plan_path)
    };
    let _ = fs::remove_file(&plan_path);
    let _ = fs::remove_file(plan_path.with_extension("done"));
    Ok(uac_res?)
}

pub(super) fn run_verify_prod_out_of_process(
    deployed_maint: &Path,
    target_home: &Path,
    out_dir_override: Option<&Path>,
    expect_daemons: bool,
    expect_network_proxy: bool,
) -> anyhow::Result<VerifyProdReport> {
    if deployed_maint.is_file() {
        let mut cmd = maint_core::platform_ports()
            .process_spawn
            .command_hidden(deployed_maint.as_os_str());
        cmd.arg("--home").arg(target_home);
        if let Some(od) = out_dir_override {
            cmd.arg("--out-dir").arg(od);
        }
        cmd.arg("verify-prod");
        if expect_daemons {
            cmd.arg("--expect-daemons");
        }
        if expect_network_proxy {
            cmd.arg("--expect-network-proxy");
        }
        cmd.args(["--format", "json"]);
        if let Ok(out) = cmd.output() {
            if let Ok(rep) = maint_core::from_json_bytes::<VerifyProdReport>(&out.stdout)
                && !rep.home.trim().is_empty()
            {
                return Ok(rep);
            }
            let mut fallback = run_verify_prod(&VerifyProdOpts {
                main_dir: target_home.to_path_buf(),
                out_dir_override: out_dir_override.map(Path::to_path_buf),
                expect_daemons,
                expect_network_proxy,
                verify_signatures: false,
            })?;
            if fallback.ok && !out.status.success() {
                fallback.ok = false;
                fallback.errors.push(format!(
                    "deployed verify-prod exited {:?} without valid JSON report",
                    out.status.code()
                ));
            }
            return Ok(fallback);
        }
    }
    run_verify_prod(&VerifyProdOpts {
        main_dir: target_home.to_path_buf(),
        out_dir_override: out_dir_override.map(Path::to_path_buf),
        expect_daemons,
        expect_network_proxy,
        verify_signatures: false,
    })
}

pub(super) fn record_deploy_audit(
    target_home: &Path,
    out_dir_override: Option<&Path>,
    row: &DeployAuditRecord,
) {
    let eff_out_dir = resolve_out_dir_from_home(target_home, out_dir_override);
    let audit_path = eff_out_dir.join(catalog::REL_DEPLOY_AUDIT_LOG);
    let _ = maint_core::RollingStore::<DeployAuditRecord>::new(
        &audit_path,
        catalog::DEFAULT_DEPLOY_AUDIT_MAX_ROWS,
    )
    .with_compaction_slack(catalog::DEFAULT_DEPLOY_AUDIT_COMPACTION_SLACK)
    .with_durable_sync(true)
    .append_capped(row);
}
