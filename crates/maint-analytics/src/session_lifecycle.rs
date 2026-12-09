use maint_core::config::{expand_env_vars, OutPaths, Policy, SessionLifecyclePreset};
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_win32::hidden_command;
use maint_win32::os_env::decode_win_cli_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifecycleState {
    pub schema: u32,
    pub last_run_utc: Option<String>,
    pub last_mode: String,
    pub last_preset: String,
    pub last_status: String,
    pub last_duration_ms: u64,
    pub last_distilled_new: usize,
    pub last_distilled_total: usize,
    pub last_l1_compressed_files: u64,
    pub last_l1_saved_mb: f64,
    pub last_l2_reclaimed_count: usize,
    pub last_l2_reclaimed_mb: f64,
    pub last_l4_sealed_count: usize,
    pub last_l4_saved_mb: f64,
    pub last_subagent_reclaimed_count: usize,
    pub last_subagent_reclaimed_mb: f64,
    pub last_fts_backfilled: usize,
    pub last_devmem_sync_utc: Option<String>,
    pub last_devmem_ok: Option<bool>,
    pub next_eligible_utc: Option<String>,
    pub last_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifecycleDueStatus {
    pub enabled: bool,
    pub due: bool,
    pub devmem_due: bool,
    pub subagent_gc_enabled: bool,
    pub subagent_gc_mode: String,
    pub preset: String,
    pub mode: String,
    pub interval_hours: f64,
    pub hours_since_last_run: Option<f64>,
    pub hours_until_next_run: f64,
    pub last_run_utc: Option<String>,
    pub next_eligible_utc: Option<String>,
    pub state_path: String,
    pub state: SessionLifecycleState,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevmemSyncOutcome {
    pub ok: bool,
    pub skipped: bool,
    pub status: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub report: Option<Value>,
}

struct CachedLifecycleState {
    path: std::path::PathBuf,
    mtime_ns: u128,
    len: u64,
    state: SessionLifecycleState,
}

fn lifecycle_state_cache() -> &'static std::sync::Mutex<Option<CachedLifecycleState>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<CachedLifecycleState>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

#[must_use]
pub fn load_session_lifecycle_state(out_dir: &Path) -> SessionLifecycleState {
    let p = OutPaths::new(out_dir).session_lifecycle_state();
    if let Ok(meta) = std::fs::metadata(&p) {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let len = meta.len();
        if let Some(hit) = lifecycle_state_cache().lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|c| c.path == p && c.mtime_ns == mtime_ns && c.len == len)
                .map(|c| c.state.clone())
        }) {
            return hit;
        }
        let parsed =
            read_json_no_bom::<SessionLifecycleState>(&p).unwrap_or(SessionLifecycleState {
                schema: 1,
                ..Default::default()
            });
        if let Ok(mut w) = lifecycle_state_cache().lock() {
            *w = Some(CachedLifecycleState {
                path: p,
                mtime_ns,
                len,
                state: parsed.clone(),
            });
        }
        return parsed;
    }
    SessionLifecycleState {
        schema: 1,
        ..Default::default()
    }
}

pub fn save_session_lifecycle_state(out_dir: &Path, state: &SessionLifecycleState) -> Result<()> {
    let p = OutPaths::new(out_dir).session_lifecycle_state();
    let mut rec = state.clone();
    rec.schema = 1;
    let mut raw = serde_json::to_string_pretty(&rec)?;
    raw.push('\n');
    write_atomic_utf8(&p, &raw)?;
    if let Ok(mut w) = lifecycle_state_cache().lock() {
        *w = None;
    }
    Ok(())
}

fn hours_since_iso(ts: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> Option<f64> {
    let raw = ts?.trim();
    if raw.is_empty() {
        return None;
    }
    let dt = parse_utc_flex(raw)?;
    Some((now - dt).num_seconds().max(0) as f64 / 3600.0)
}

/// Evaluate whether periodic background session lifecycle & devmem sync are due under `Policy`.
/// Zero SQLite/Zstd dependencies so minimal `maintd-user` daemon can inspect schedule without linking `sqlite-sessions`.
#[must_use]
pub fn evaluate_session_lifecycle_due(
    out_dir: &Path,
    policy: &Policy,
) -> SessionLifecycleDueStatus {
    let lc = &policy.session_governance.auto_lifecycle;
    let sg = &policy.session_governance.subagent_gc;
    let any_enabled = lc.enabled || sg.enabled;
    let iv_h = lc.resolved_interval_hours();
    let dev_iv_h = lc.resolved_devmem_sync_interval_hours();
    let state_path = OutPaths::new(out_dir).session_lifecycle_state();
    let state = load_session_lifecycle_state(out_dir);
    let now = chrono::Utc::now();
    let hours_since = hours_since_iso(state.last_run_utc.as_deref(), now);
    let due = any_enabled && hours_since.is_none_or(|h| h >= iv_h);
    let hours_until = if !any_enabled {
        0.0
    } else {
        match hours_since {
            Some(h) if h < iv_h => round_n(iv_h - h, 2),
            _ => 0.0,
        }
    };
    let devmem_since = hours_since_iso(state.last_devmem_sync_utc.as_deref(), now);
    let devmem_due = lc.enabled
        && lc.auto_sync_devmem
        && policy.memory_bridge_active()
        && devmem_since.is_none_or(|h| h >= dev_iv_h);
    let next_utc = if !any_enabled {
        None
    } else {
        match state
            .last_run_utc
            .as_deref()
            .and_then(parse_utc_flex)
            .map(|dt| dt + chrono::Duration::seconds((iv_h * 3600.0).round() as i64))
        {
            Some(t) => Some(t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            None => Some(now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        }
    };
    let preset = if policy.session_governance.auto_lifecycle.enabled {
        policy.session_governance.detected_lifecycle_preset()
    } else {
        SessionLifecyclePreset::DisabledReadOnly.as_str()
    };
    SessionLifecycleDueStatus {
        enabled: any_enabled,
        due,
        devmem_due,
        subagent_gc_enabled: sg.enabled,
        subagent_gc_mode: sg.resolved_mode().to_owned(),
        preset: preset.to_owned(),
        mode: lc.resolved_mode().to_owned(),
        interval_hours: iv_h,
        hours_since_last_run: hours_since.map(|h| round_n(h, 2)),
        hours_until_next_run: hours_until,
        last_run_utc: state.last_run_utc.clone(),
        next_eligible_utc: next_utc,
        state_path: state_path.display().to_string(),
        state,
    }
}

/// Invoke `devmem_bridge.py` (`sync-devmem`) with neutral path resolution & bounded insertion limits.
pub fn run_devmem_sync_bridge(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    apply: bool,
    all_repos: bool,
    wake_gpu: bool,
    max_insert: usize,
) -> Result<DevmemSyncOutcome> {
    let local_script = main_dir.join(maint_core::config::catalog::REL_DEVMEM_BRIDGE);
    let script_opt = policy
        .resolved_memory_bridge_script(main_dir)
        .or_else(|| local_script.is_file().then_some(local_script));
    let Some(script) = script_opt else {
        return Ok(DevmemSyncOutcome {
            ok: true,
            skipped: true,
            status: "SKIPPED".to_owned(),
            exit_code: 0,
            stdout: json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge disabled or script missing"}).to_string(),
            stderr: String::new(),
            report: None,
        });
    };
    let py_raw = expand_env_vars(&policy.memory_bridge.python_bin);
    let py_trimmed = py_raw.trim();
    let venv_py = policy
        .resolved_dev_drive()
        .map(|d| d.join(r"dev-memory\.venv\Scripts\python.exe"))
        .filter(|p| p.is_file());
    let py_cmd = if py_trimmed.is_empty() || py_trimmed.eq_ignore_ascii_case("python") {
        venv_py.map_or_else(|| "python".to_owned(), |p| p.display().to_string())
    } else {
        py_trimmed.to_owned()
    };
    let py_is_path = py_cmd.contains('\\') || py_cmd.contains('/');
    if py_is_path && !Path::new(&py_cmd).is_file() {
        return Ok(DevmemSyncOutcome {
            ok: true,
            skipped: true,
            status: "SKIPPED".to_owned(),
            exit_code: 0,
            stdout:
                json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge python_bin missing"})
                    .to_string(),
            stderr: String::new(),
            report: None,
        });
    }
    let pol_p = maint_core::HomePaths::new(main_dir).policy();
    let mut cmd = hidden_command(&py_cmd);
    cmd.env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .arg(&script)
        .arg("--out-dir")
        .arg(out_dir)
        .arg("--policy-json")
        .arg(&pol_p)
        .arg("--max-insert")
        .arg(max_insert.max(1).to_string());
    if apply {
        cmd.arg("--apply");
    }
    if all_repos {
        cmd.arg("--all-repos");
    }
    if wake_gpu {
        cmd.arg("--wake-gpu");
    }
    let out = cmd.output()?;
    let stdout_s = decode_win_cli_bytes(&out.stdout);
    let stderr_s = decode_win_cli_bytes(&out.stderr);
    let combined = if stderr_s.trim().is_empty() {
        stdout_s.clone()
    } else {
        format!("{stdout_s}\n[stderr]\n{stderr_s}")
    };
    let _ = write_atomic_utf8(
        &out_dir.join(maint_core::config::catalog::REL_DEVMEM_SYNC_LAST_LOG),
        &combined,
    );
    let rep_p = out_dir.join(maint_core::config::catalog::REL_DEVMEM_SYNC_LATEST_JSON);
    let rep = if out.status.success() && rep_p.is_file() {
        read_json_no_bom::<Value>(&rep_p).ok()
    } else {
        None
    };
    let code = out.status.code().unwrap_or(1);
    Ok(DevmemSyncOutcome {
        ok: out.status.success(),
        skipped: false,
        status: if out.status.success() {
            "OK".to_owned()
        } else {
            "FAILED".to_owned()
        },
        exit_code: code,
        stdout: stdout_s,
        stderr: stderr_s,
        report: rep,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::SessionLifecyclePreset;
    use tempfile::tempdir;

    #[test]
    fn lifecycle_due_evaluation_respects_disabled_default_and_cooldown() {
        let Ok(td) = tempdir() else { return };
        let out_dir = td.path();
        let def_pol = Policy::default();
        let st_off = evaluate_session_lifecycle_due(out_dir, &def_pol);
        assert!(!st_off.enabled);
        assert!(!st_off.due);
        assert_eq!(st_off.preset, "disabled_readonly");

        let mut on_pol = Policy::default();
        on_pol.session_governance = maint_core::config::SessionGovernanceCfg::preset(
            &on_pol.session_governance,
            SessionLifecyclePreset::BalancedHygiene,
        );
        let st_first = evaluate_session_lifecycle_due(out_dir, &on_pol);
        assert!(st_first.enabled);
        assert!(st_first.due);
        assert_eq!(st_first.preset, "balanced_hygiene");

        let now_str = maint_core::now_iso_utc();
        assert!(save_session_lifecycle_state(
            out_dir,
            &SessionLifecycleState {
                schema: 1,
                last_run_utc: Some(now_str),
                last_mode: "clean".to_owned(),
                last_preset: "balanced_hygiene".to_owned(),
                last_status: "OK".to_owned(),
                ..Default::default()
            }
        )
        .is_ok());
        let st_cool = evaluate_session_lifecycle_due(out_dir, &on_pol);
        assert!(!st_cool.due);
        assert!(st_cool.hours_until_next_run > 11.0);
    }
}
