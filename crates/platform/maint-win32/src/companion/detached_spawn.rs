use super::watch_spawn::split_cli_args;
use crate::job_supervisor::{CompanionExecOpts, JobObjectConfig, Win32JobGuard};
use crate::os_env::{CREATE_NO_WINDOW_FLAG, hidden_command};
use maint_core::config::expand_env_vars;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Stdio;

/// Win32 `CREATE_NEW_PROCESS_GROUP` (`0x0000_0200`) flag allowing safe group isolation for detached companions.
pub const CREATE_NEW_PROCESS_GROUP_FLAG: u32 = 0x0000_0200;

/// Handle returned by [`spawn_companion_detached`]; retains any kill-on-close Job guard for daemon lifetime.
pub struct DetachedSpawnHandle {
    pub pid: u32,
    pub job_guard: Option<Win32JobGuard>,
}

/// Spawn a companion executable completely windowless and detached (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`)
/// without blocking on `cmd.status()`. When `use_job_object && kill_on_daemon_exit && stop_on_daemon_exit`,
/// the returned `job_guard` keeps the child contained until dropped by the owning supervisor.
pub fn spawn_companion_detached(
    opts: &CompanionExecOpts<'_>,
    bind_to_caller_lifetime: bool,
) -> std::io::Result<DetachedSpawnHandle> {
    let cmd_str = expand_env_vars(opts.raw_cmd.trim());
    if cmd_str.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty companion command",
        ));
    }
    let expanded_args = expand_env_vars(opts.raw_args.trim());
    let arg_vec = split_cli_args(&expanded_args);
    let mut cmd = hidden_command(&cmd_str);
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG | CREATE_NEW_PROCESS_GROUP_FLAG);
    for k in &opts.env_cfg.unset_vars {
        cmd.env_remove(k);
    }
    for (k, v) in &opts.env_cfg.set_vars {
        cmd.env(k, v);
    }
    if !opts.raw_work_dir.trim().is_empty() {
        let wd = expand_env_vars(opts.raw_work_dir.trim());
        if Path::new(&wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    cmd.args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd.spawn()?;
    let pid = child.id();
    let kill_on_close =
        bind_to_caller_lifetime && opts.isolation.kill_on_daemon_exit && opts.stop_on_daemon_exit;
    let job_guard = if opts.isolation.use_job_object
        && (kill_on_close
            || opts.isolation.memory_limit_mb.is_some()
            || opts.isolation.cpu_rate_pct.is_some())
    {
        let jcfg = JobObjectConfig {
            name: opts.job_name.map(ToOwned::to_owned),
            kill_on_job_close: kill_on_close,
            allow_silent_breakaway: !kill_on_close,
            memory_limit_bytes: opts
                .isolation
                .memory_limit_mb
                .and_then(|mb| usize::try_from(mb.saturating_mul(1_048_576)).ok()),
            cpu_rate_percent: opts.isolation.cpu_rate_pct,
        };
        match Win32JobGuard::create(&jcfg) {
            Ok(jg) => {
                let _ = jg.assign_process_raw(child.as_raw_handle());
                Some(jg)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    Ok(DetachedSpawnHandle { pid, job_guard })
}
