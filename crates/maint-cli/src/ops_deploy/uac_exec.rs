use crate::ops_verify::{run_verify_prod, VerifyProdOpts, VerifyProdReport};
use crate::uac_worker::{
    execute_uac_plan_inner, launch_uac_batch_with_worker, UacDoneReport, UacPlan,
};
use maint_core::config::catalog;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::write_atomic_utf8;
use maint_win32::hidden_command;
use serde_json::Value;
use std::fs;
use std::path::Path;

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
        &format!("{}\n", serde_json::to_string_pretty(plan)?),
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
        let mut cmd = hidden_command(deployed_maint);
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
            if let Ok(rep) = serde_json::from_slice::<VerifyProdReport>(&out.stdout) {
                if !rep.home.trim().is_empty() {
                    return Ok(rep);
                }
            }
            let mut fallback = run_verify_prod(&VerifyProdOpts {
                main_dir: target_home.to_path_buf(),
                out_dir_override: out_dir_override.map(Path::to_path_buf),
                expect_daemons,
                expect_network_proxy,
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
    })
}

pub(super) fn record_deploy_audit(
    target_home: &Path,
    out_dir_override: Option<&Path>,
    row: &Value,
) {
    let eff_out_dir = resolve_out_dir_from_home(target_home, out_dir_override);
    let audit_path = eff_out_dir.join(catalog::REL_DEPLOY_AUDIT_LOG);
    let _ = maint_core::RollingStore::<Value>::new(&audit_path, 500)
        .with_compaction_slack(64)
        .append_capped(row);
}
