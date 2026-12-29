use super::env_sync::{read_env_tz_baseline, read_hkcu_env_tz};
use super::icu_bridge::{
    query_current_tz_utc_bias_minutes, query_current_windows_tz, resolve_iana_to_windows_tz,
    windows_tz_to_iana,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeTzCheckItem {
    pub runtime: String,
    pub ok: bool,
    pub observed: String,
}

/// Structured toolchain & OS timezone probe report detecting drift/conflict between exit network and local probes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainTzProbeReport {
    pub ok: bool,
    pub conflict_detected: bool,
    pub expected_exit_iana: Option<String>,
    pub expected_win_tz: Option<String>,
    pub os_win_tz: String,
    pub os_inferred_iana: Option<String>,
    pub os_utc_bias_minutes: Option<i32>,
    pub hkcu_env_tz: Option<String>,
    pub process_env_tz: Option<String>,
    pub intl_locale_name: String,
    pub geo_nation: Option<String>,
    pub wsl_tz: Option<String>,
    pub baseline_override_active: bool,
    pub conflict_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runtime_checks: Vec<RuntimeTzCheckItem>,
}

/// Input snapshot for [`evaluate_tz_conflicts_for_mode`].
pub struct TzConflictInput<'a> {
    pub expected_exit_iana: Option<&'a str>,
    pub expected_win_tz: Option<&'a str>,
    pub os_win_tz: &'a str,
    pub os_inferred_iana: Option<&'a str>,
    pub hkcu_env_tz: Option<&'a str>,
    pub process_env_tz: Option<&'a str>,
    pub wsl_tz: Option<&'a str>,
    pub require_hkcu_tz: bool,
    pub include_process_env: bool,
}

/// Mode-aware conflict classifier comparing expected exit zone against OS, HKCU env, process env, and WSL zones.
///
/// Allows background daemon repair checks to pass `require_hkcu_tz` and `include_process_env = false`
/// so inherited parent-shell `TZ` variables do not trigger endless repair loops.
#[must_use]
pub fn evaluate_tz_conflicts_for_mode(input: &TzConflictInput<'_>) -> Vec<String> {
    let mut reasons = Vec::new();
    let Some(exp_iana) = input
        .expected_exit_iana
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        // Without an active expected exit IANA, check OS vs user `HKCU\TZ` divergence.
        if let (Some(os_iana), Some(env_tz)) = (
            input
                .os_inferred_iana
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            input.hkcu_env_tz.map(str::trim).filter(|s| !s.is_empty()),
        ) && !os_iana.eq_ignore_ascii_case(env_tz)
        {
            reasons.push(format!("hkcu_env_tz_mismatch({env_tz} != {os_iana})"));
        }
        return reasons;
    };

    if let Some(exp_w) = input
        .expected_win_tz
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !input.os_win_tz.eq_ignore_ascii_case(exp_w)
    {
        reasons.push(format!(
            "os_win_tz_mismatch({} != {exp_w})",
            input.os_win_tz
        ));
    }
    if input.require_hkcu_tz {
        match input.hkcu_env_tz.map(str::trim).filter(|s| !s.is_empty()) {
            Some(env_tz) if !env_tz.eq_ignore_ascii_case(exp_iana) => {
                reasons.push(format!("hkcu_env_tz_conflict({env_tz} != {exp_iana})"));
            }
            None => {
                reasons.push("hkcu_env_tz_unset".to_owned());
            }
            _ => {}
        }
    }
    if input.include_process_env
        && let Some(ptz) = input
            .process_env_tz
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && !ptz.eq_ignore_ascii_case(exp_iana)
    {
        reasons.push(format!("process_env_tz_conflict({ptz} != {exp_iana})"));
    }
    if let Some(wtz) = input.wsl_tz.map(str::trim).filter(|s| !s.is_empty())
        && !wtz.eq_ignore_ascii_case(exp_iana)
    {
        reasons.push(format!("wsl_tz_conflict({wtz} != {exp_iana})"));
    }
    reasons
}

/// Pure conflict classifier comparing expected exit zone against OS, HKCU env, process env, and WSL zones.
#[must_use]
pub fn evaluate_tz_conflicts(
    expected_exit_iana: Option<&str>,
    expected_win_tz: Option<&str>,
    os_win_tz: &str,
    os_inferred_iana: Option<&str>,
    hkcu_env_tz: Option<&str>,
    process_env_tz: Option<&str>,
    wsl_tz: Option<&str>,
) -> Vec<String> {
    evaluate_tz_conflicts_for_mode(&TzConflictInput {
        expected_exit_iana,
        expected_win_tz,
        os_win_tz,
        os_inferred_iana,
        hkcu_env_tz,
        process_env_tz,
        wsl_tz,
        require_hkcu_tz: true,
        include_process_env: true,
    })
}

/// Tier-1 zero-subprocess probe inspecting OS, HKCU Environment, Process Env, International/Geo, and optional baseline.
#[must_use]
pub fn probe_toolchain_timezone(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
) -> ToolchainTzProbeReport {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

    let baseline = baseline_path.and_then(read_env_tz_baseline);
    let eff_exit_iana = expected_exit_iana
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            baseline
                .as_ref()
                .filter(|b| b.override_active)
                .and_then(|b| b.managed_exit_iana.clone())
        });
    let expected_win_tz = eff_exit_iana
        .as_deref()
        .and_then(resolve_iana_to_windows_tz);
    let os_win_tz = query_current_windows_tz();
    let os_inferred_iana = windows_tz_to_iana(&os_win_tz);
    let os_utc_bias_minutes = query_current_tz_utc_bias_minutes();
    let hkcu_env_tz = read_hkcu_env_tz();
    let process_env_tz = std::env::var("TZ")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let intl_locale_name = hkcu
        .open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<String, _>("LocaleName").ok())
        .unwrap_or_default();
    let geo_nation = hkcu
        .open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_GEO_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<String, _>("Nation").ok());
    let wsl_tz = wsl_tz_file_path.and_then(|p| {
        type Cache = std::sync::Mutex<Option<(std::path::PathBuf, (u64, u128), Option<String>)>>;
        static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
        let meta = std::fs::metadata(p).ok()?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let sig = (meta.len(), mtime_ns);
        let mtx = CACHE.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(guard) = mtx.lock()
            && let Some((ref cp, csig, ref val)) = *guard
            && csig == sig
            && cp == p
        {
            return val.clone();
        }
        let val = std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Ok(mut guard) = mtx.lock() {
            *guard = Some((p.to_path_buf(), sig, val.clone()));
        }
        val
    });

    let conflict_reasons = evaluate_tz_conflicts(
        eff_exit_iana.as_deref(),
        expected_win_tz.as_deref(),
        &os_win_tz,
        os_inferred_iana.as_deref(),
        hkcu_env_tz.as_deref(),
        process_env_tz.as_deref(),
        wsl_tz.as_deref(),
    );
    let conflict_detected = !conflict_reasons.is_empty();

    ToolchainTzProbeReport {
        ok: !conflict_detected,
        conflict_detected,
        expected_exit_iana: eff_exit_iana,
        expected_win_tz,
        os_win_tz,
        os_inferred_iana,
        os_utc_bias_minutes,
        hkcu_env_tz,
        process_env_tz,
        intl_locale_name,
        geo_nation,
        wsl_tz,
        baseline_override_active: baseline.is_some_and(|b| b.override_active),
        conflict_reasons,
        runtime_checks: Vec::new(),
    }
}

/// Tier-2 deep probe (used on explicit `maint tz-probe --deep`): additionally inspects external CLI runtimes (`node` / `python` / configured probes).
#[must_use]
pub fn probe_toolchain_timezone_with_runtimes(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
    deep: bool,
) -> ToolchainTzProbeReport {
    probe_toolchain_timezone_with_specs(
        expected_exit_iana,
        baseline_path,
        wsl_tz_file_path,
        deep,
        &[],
    )
}

/// Tier-2 deep probe accepting custom [`maint_core::config::ToolchainProbeSpec`] commands alongside built-in runtimes.
#[must_use]
pub fn probe_toolchain_timezone_with_specs(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
    deep: bool,
    custom_probes: &[maint_core::config::ToolchainProbeSpec],
) -> ToolchainTzProbeReport {
    let mut rep = probe_toolchain_timezone(expected_exit_iana, baseline_path, wsl_tz_file_path);
    if !deep {
        return rep;
    }
    let env_tz = rep.hkcu_env_tz.clone();
    let run_probe = |prog: &str, args: &[&str]| -> Option<String> {
        let env_pair = env_tz.as_deref().map(|tz| [("TZ", tz)]);
        let (ok, stdout) = crate::os_env::run_command_capture_with_env_bounded(
            prog,
            args,
            env_pair.as_ref().map(|a| &a[..]),
            None,
            None,
            std::time::Duration::from_secs(
                maint_core::config::catalog::DEFAULT_SUBPROCESS_TIMEOUT_SEC,
            ),
        )?;
        if !ok {
            return None;
        }
        let s = crate::os_env::decode_win_cli_bytes(&stdout)
            .trim()
            .to_owned();
        (!s.is_empty()).then_some(s)
    };
    if let Some(node_tz) = run_probe(
        maint_core::config::catalog::EXE_NODE,
        &[
            "-e",
            "console.log(Intl.DateTimeFormat().resolvedOptions().timeZone)",
        ],
    ) {
        let ok = rep
            .expected_exit_iana
            .as_deref()
            .or(rep.os_inferred_iana.as_deref())
            .is_none_or(|exp| node_tz.eq_ignore_ascii_case(exp));
        if !ok {
            rep.conflict_detected = true;
            rep.ok = false;
            rep.conflict_reasons
                .push(format!("node_intl_tz_conflict({node_tz})"));
        }
        rep.runtime_checks.push(RuntimeTzCheckItem {
            runtime: "node".to_owned(),
            ok,
            observed: node_tz,
        });
    }
    if let Some(py_tz) = run_probe(
        maint_core::config::catalog::EXE_PYTHON,
        &[
            "-c",
            "import datetime; dt=datetime.datetime.now().astimezone(); print(f'{dt.tzname()}|{int(dt.utcoffset().total_seconds()//60)}')",
        ],
    ) {
        let mut ok = true;
        if let (Some(exp_bias), Some((_, obs_bias_s))) =
            (rep.os_utc_bias_minutes, py_tz.split_once('|'))
            && let Ok(obs_bias) = obs_bias_s.trim().parse::<i32>()
        {
            ok = obs_bias == exp_bias;
        }
        if !ok {
            rep.conflict_detected = true;
            rep.ok = false;
            rep.conflict_reasons
                .push(format!("python_offset_conflict({py_tz})"));
        }
        rep.runtime_checks.push(RuntimeTzCheckItem {
            runtime: "python".to_owned(),
            ok,
            observed: py_tz,
        });
    }
    for spec in custom_probes {
        let exe = spec.executable.trim();
        let id = spec.id.trim();
        if exe.is_empty() || id.is_empty() {
            continue;
        }
        let arg_refs: Vec<&str> = spec.tz_args.iter().map(String::as_str).collect();
        if let Some(obs) = run_probe(exe, &arg_refs) {
            let ok = rep
                .expected_exit_iana
                .as_deref()
                .or(rep.os_inferred_iana.as_deref())
                .is_none_or(|exp| obs.eq_ignore_ascii_case(exp));
            if !ok {
                rep.conflict_detected = true;
                rep.ok = false;
                rep.conflict_reasons
                    .push(format!("{id}_tz_conflict({obs})"));
            }
            rep.runtime_checks.push(RuntimeTzCheckItem {
                runtime: id.to_owned(),
                ok,
                observed: obs,
            });
        }
    }
    rep
}
