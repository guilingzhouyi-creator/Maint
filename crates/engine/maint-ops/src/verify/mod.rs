mod checks;
mod runtime;

use maint_win32::hidden_command;
use maint_win32::network_win::query_best_ipv4_interface_index;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug, Clone)]
pub struct VerifyProdOpts {
    pub main_dir: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub expect_daemons: bool,
    pub expect_network_proxy: bool,
    pub verify_signatures: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VerifyProdReport {
    pub ok: bool,
    pub home: String,
    pub asserts: usize,
    #[serde(rename = "logsBytes")]
    pub logs_bytes: usize,
    pub errors: Vec<String>,
}

pub(super) fn contains_dev_path_leak(raw: &str, extra_substrings: &[String]) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains(r"\target\release\")
        || low.contains("/target/release/")
        || low.contains(r"\.cargo\registry\")
        || low.contains("/.cargo/registry/")
        || extra_substrings.iter().any(|s| {
            let k = s.trim().to_ascii_lowercase();
            !k.is_empty() && low.contains(&k)
        })
}

pub fn contains_self_test(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    let flag = maint_win32::self_test_marker_needle();
    let needle_dash = &flag[2..];
    let needle_flat = [&flag[2..6], &flag[7..11]].concat();
    low.contains(needle_dash) || low.contains(&needle_flat)
}

pub(super) fn run_cmd_capture(exe: &Path, args: &[&str]) -> std::io::Result<(i32, String)> {
    let out = hidden_command(exe).args(args).output()?;
    let code = out.status.code().unwrap_or(1);
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((code, txt))
}

pub(super) fn run_cmd_with_stdin(
    exe: &Path,
    args: &[&str],
    stdin_text: &str,
) -> std::io::Result<(i32, String)> {
    let mut child = hidden_command(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_text.as_bytes());
    }
    let out = child.wait_with_output()?;
    let code = out.status.code().unwrap_or(1);
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((code, txt))
}

/// Native Rust replacement for `Test-ProdDeployment.ps1`: validates stripped PE32+ headers,
/// zero tests/PDBs/shims, SSOT purity, and sandbox E2E health.
pub fn run_verify_prod(opts: &VerifyProdOpts) -> anyhow::Result<VerifyProdReport> {
    let home = &opts.main_dir;
    let home_str = home.display().to_string();
    let mut asserts = 0usize;
    let mut errors = Vec::new();
    let mut check = |cond: bool, msg: String| {
        asserts += 1;
        if !cond {
            errors.push(format!("ASSERT_FAIL (#{asserts}): {msg}"));
        }
    };

    let (manifest_version, manifest_git_commit, manifest_shas) =
        checks::verify_layout_pe_and_configs(home, &mut check);
    checks::verify_manifest_binaries_and_releases(
        home,
        manifest_version,
        manifest_git_commit.as_deref(),
        &manifest_shas,
        &mut check,
    );
    let logs_bytes =
        runtime::verify_cli_sandbox_daemons_and_mcp(opts, manifest_version, &mut check)?;

    if opts.verify_signatures {
        verify_deployed_signatures(opts, &mut check);
    }

    let _ = query_best_ipv4_interface_index();
    Ok(VerifyProdReport {
        ok: errors.is_empty(),
        home: home_str,
        asserts,
        logs_bytes,
        errors,
    })
}

fn verify_deployed_signatures(opts: &VerifyProdOpts, check: &mut impl FnMut(bool, String)) {
    let hp = maint_core::HomePaths::new(&opts.main_dir);
    let out_dir = opts
        .out_dir_override
        .clone()
        .unwrap_or_else(|| opts.main_dir.join("out"));
    let policy = maint_core::Policy::load_from_main_dir(&opts.main_dir)
        .map(|p| p.signature_audit.to_primitives_policy())
        .unwrap_or_default();
    let cache_path = maint_core::OutPaths::new(&out_dir)
        .analytics_dir()
        .join("signature-cache.json");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let mut cache = maint_observe::signature_cache::SignatureCacheStore::load_from_path(
        &cache_path,
        policy,
        now_ms,
    );
    let era = cache.era();
    for (label, bin) in [
        (maint_core::config::catalog::BIN_MAINT_EXE, hp.maint_exe()),
        (
            maint_core::config::catalog::BIN_MAINTD_USER_EXE,
            hp.user_daemon_exe(),
        ),
        (
            maint_core::config::catalog::BIN_MAINTD_SYS_EXE,
            hp.sys_daemon_exe(),
        ),
    ] {
        let res = maint_win32::verify_file_signature_offline(&bin, &policy);
        let key = maint_core::config::normalize_win_path(&bin);
        cache.insert(era, &key, res.clone());
        let valid = matches!(
            res.state,
            maint_core::SignatureState::Embedded | maint_core::SignatureState::Catalog
        );
        check(
            valid,
            format!(
                "{label} offline Authenticode signature check failed: state={:?} signer={:?}",
                res.state, res.signer_cn
            ),
        );
    }
    let _ = cache.save_to_path(&cache_path);
}
