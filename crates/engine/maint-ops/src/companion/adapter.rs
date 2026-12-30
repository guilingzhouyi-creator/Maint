//! The only OS selection boundary for the companion orchestration service.
use maint_core::{config::CompanionSupervisorSpec, network_stacks::ResolvedCompanionNetwork};
use std::path::Path;

pub(super) struct Exit {
    pub code: i32,
    pub diagnostic: Option<String>,
}

#[cfg(unix)]
mod native {
    use super::*;
    pub(crate) use maint_posix::companion::{
        CompanionProbeContext, probe_companion_health_in, probe_companion_health_with_liveness_in,
    };
    pub(crate) fn prunable_location(path: &Path) -> bool {
        path.canonicalize().is_ok_and(|p| p == path)
    }
    pub(crate) fn warnings(spec: &CompanionSupervisorSpec) -> Vec<String> {
        if !maint_posix::companion::supports_isolation(spec) {
            vec!["Host cannot enforce requested job isolation. Execution is blocked.".into()]
        } else {
            Vec::new()
        }
    }
    pub(crate) fn supported(ctx: &CompanionProbeContext, spec: &CompanionSupervisorSpec) -> bool {
        ctx.supports(spec)
    }
    pub(crate) fn lock(out: &Path, id: &str) -> anyhow::Result<std::fs::File> {
        Ok(maint_posix::companion::lock_service(out, id)?)
    }
    pub(crate) fn command(
        spec: &CompanionSupervisorSpec,
        network: Option<&ResolvedCompanionNetwork>,
        start: bool,
    ) -> anyhow::Result<Exit> {
        let exit = maint_posix::companion::execute(spec, network, start)?;
        Ok(Exit {
            code: exit.code,
            diagnostic: exit.diagnostic,
        })
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    pub(crate) fn prunable_location(_: &Path) -> bool {
        true
    }
    use maint_win32::{CompanionExecOpts, CompanionSpawnEnv, NamedMutex};
    pub(crate) use maint_win32::{
        CompanionProbeContext, probe_companion_health_in, probe_companion_health_with_liveness_in,
    };
    pub(crate) fn warnings(spec: &CompanionSupervisorSpec) -> Vec<String> {
        maint_win32::format_excluded_port_warnings(&maint_win32::check_readiness_ports_excluded(
            &spec.readiness_ports,
        ))
    }
    pub(crate) fn supported(_: &CompanionProbeContext, spec: &CompanionSupervisorSpec) -> bool {
        spec.depends_on.iter().filter(|d| d.required).all(|d| {
            matches!(
                d.target,
                maint_core::DependencyKind::ProcessRunning { .. }
                    | maint_core::DependencyKind::TcpPortOpen { .. }
            )
        })
    }
    pub(crate) fn lock(_: &Path, id: &str) -> anyhow::Result<NamedMutex> {
        let name = format!(
            "{}{}",
            maint_core::platform_ports()
                .profile
                .ipc_companion_sync_prefix(),
            id
        );
        NamedMutex::acquire(
            &name,
            maint_core::config::catalog::DEFAULT_COMPANION_SYNC_MUTEX_WAIT_MS,
        )?
        .ok_or_else(|| anyhow::anyhow!("service operation in progress"))
    }
    pub(crate) fn command(
        spec: &CompanionSupervisorSpec,
        network: Option<&ResolvedCompanionNetwork>,
        start: bool,
    ) -> anyhow::Result<Exit> {
        if start
            && let Some(net) = network
            && !net.process_aliases.is_empty()
            && maint_win32::ensure_process_aliases(&net.process_aliases, false)
                .iter()
                .any(|item| item.error.is_some())
        {
            anyhow::bail!("service process alias setup failed");
        }
        let env = CompanionSpawnEnv::from_resolved_network(network);
        if !start {
            let code = maint_win32::exec_companion_command_with_env(
                &spec.stop_command,
                &spec.stop_arguments,
                &spec.working_dir,
                &env,
            )?;
            return Ok(Exit {
                code,
                diagnostic: None,
            });
        }
        let opts = CompanionExecOpts {
            raw_cmd: &spec.start_command,
            raw_args: &spec.start_arguments,
            raw_work_dir: &spec.working_dir,
            env_cfg: &env,
            isolation: &spec.isolation,
            stop_on_daemon_exit: spec.stop_on_daemon_exit,
            job_name: None,
            cancel_flag: None,
        };
        if spec.resolved_spawn_mode() == "detached" {
            let _handle = maint_win32::spawn_companion_detached(&opts, false)?;
            Ok(Exit {
                code: 0,
                diagnostic: None,
            })
        } else {
            let exit = maint_win32::exec_companion_command_isolated_with_stderr(&opts)?;
            Ok(Exit {
                code: exit.exit_code,
                diagnostic: exit.stderr_tail,
            })
        }
    }
}
pub(super) use native::*;
