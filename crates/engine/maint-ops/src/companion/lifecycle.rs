//! Plan once per request and serialize mutations per service. A snapshot
//! used for planning cannot authorize starting a second instance.
use super::{
    CompanionReport, CompanionSyncRow, adapter, effective_companions, select_specs,
    write_component_log,
};
use crate::net_stacks::resolve_policy_upstream_port;
use maint_core::{
    companion::CompanionLiveProbe,
    config::{CompanionSupervisorSpec, Policy},
    network_stacks::{
        ResolvedCompanionNetwork, resolve_companion_network_env, resolve_companion_network_envs_for,
    },
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

use maint_core::companion::MAX_WAIT_SECONDS;
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const MAX_START_GRACE: u64 = 15;
#[derive(Clone, Copy)]
pub(super) enum Intent {
    Sync {
        wait_sec: u64,
        stop_if_dep_down: bool,
    },
    Stop,
}

struct Batch<'a> {
    main: &'a Path,
    out: &'a Path,
    intent: Intent,
    dry_run: bool,
    deadline: Instant,
    snapshot: adapter::CompanionProbeContext,
}

impl Batch<'_> {
    fn run(
        &self,
        spec: &CompanionSupervisorSpec,
        network: Option<&ResolvedCompanionNetwork>,
    ) -> CompanionSyncRow {
        let mut row = CompanionSyncRow {
            id: spec.id.clone(),
            outcome: String::new(),
            exit_code: None,
            error: None,
            probe: adapter::probe_companion_health_in(Some(&self.snapshot), spec, Some(self.out)),
        };
        match self.reconcile(spec, network, &mut row) {
            Ok(outcome) => row.outcome = outcome.into(),
            Err(error) => {
                row.outcome = "blocked".into();
                row.error = Some(maint_core::redact_text_cow(&error.to_string()).into_owned());
            }
        }
        if !self.dry_run && (row.exit_code.is_some() || row.error.is_some()) {
            write_component_log(
                self.main,
                self.out,
                &spec.resolved_log_file_stem(),
                &spec.resolved_log_component(),
                if row.error.is_some() { "WARN" } else { "INFO" },
                &format!(
                    "companion={} outcome={} exit_code={:?}",
                    spec.id, row.outcome, row.exit_code
                ),
            );
        }
        row
    }

    fn probe(&self, spec: &CompanionSupervisorSpec) -> CompanionLiveProbe {
        adapter::probe_companion_health_in(None, spec, Some(self.out))
    }

    fn reconcile(
        &self,
        spec: &CompanionSupervisorSpec,
        network: Option<&ResolvedCompanionNetwork>,
        row: &mut CompanionSyncRow,
    ) -> anyhow::Result<&'static str> {
        if matches!(self.intent, Intent::Sync { .. }) && !spec.enabled {
            return Ok("disabled");
        }
        if matches!(self.intent, Intent::Stop) && spec.stop_command.trim().is_empty() {
            return Ok("no_stop_command");
        }
        spec.validate()?;
        if spec
            .network_stack_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && network.is_none()
        {
            anyhow::bail!("configured network stack missing or disabled");
        }
        if matches!(self.intent, Intent::Sync { .. }) {
            if spec.startup_probe.is_some() || !spec.readiness_probes.is_empty() {
                anyhow::bail!(
                    "manual sync requires readiness_checks or readiness_ports, not daemon probes"
                );
            }
            if spec.readiness_ports.is_empty() && spec.readiness_checks.is_empty() {
                anyhow::bail!(
                    "manual sync requires a readiness signal to prevent duplicate starts"
                );
            }
            if !adapter::supported(&self.snapshot, spec) {
                anyhow::bail!("required probe unavailable on this host");
            }
        }
        let _guard = if self.dry_run {
            None
        } else {
            let guard = adapter::lock(self.out, &spec.id)?;
            row.probe = self.probe(spec);
            Some(guard)
        };
        let start = match self.intent {
            Intent::Stop => false,
            Intent::Sync {
                stop_if_dep_down, ..
            } => {
                while !row.probe.dependency_up
                    && !row.probe.paused
                    && Instant::now() < self.deadline
                {
                    std::thread::sleep(
                        PROBE_INTERVAL.min(self.deadline.saturating_duration_since(Instant::now())),
                    );
                    row.probe = self.probe(spec);
                }
                if row.probe.paused {
                    return Ok("paused");
                }
                if row.probe.dependency_up {
                    if row.probe.all_companions_up {
                        return Ok("already_running");
                    }
                    if row.probe.any_companion_up {
                        anyhow::bail!("partial readiness, refusing duplicate start");
                    }
                    true
                } else {
                    let startup_only = spec.depends_on.iter().any(|d| d.required && d.startup_only);
                    if !stop_if_dep_down
                        || !spec.stop_on_dependency_down
                        || startup_only
                        || !row.probe.any_companion_up
                    {
                        return Ok("dependency_absent");
                    }
                    false
                }
            }
        };
        if !start && spec.stop_command.trim().is_empty() {
            return Ok("no_stop_command");
        }
        if self.dry_run {
            return Ok(if start {
                "would_start"
            } else if matches!(self.intent, Intent::Stop) {
                "would_stop"
            } else {
                "would_stop_dep_down"
            });
        }
        let exit = adapter::command(spec, network, start)?;
        row.exit_code = Some(exit.code);
        row.probe = self.probe(spec);
        if exit.code != 0 {
            let op = if start { "start" } else { "stop" };
            let mut error = format!("{op} command exited with code {}", exit.code);
            if let Some(detail) = exit.diagnostic {
                let cleaned = maint_core::logging::clean_log_message(&detail, true);
                error.push_str(" stderr=");
                error.push_str(&cleaned);
            }
            let warnings = adapter::warnings(spec);
            if !warnings.is_empty() {
                error.push(' ');
                error.push_str(&warnings.join(", "));
            }
            row.error = Some(error);
            return Ok(if start { "start_failed" } else { "stop_failed" });
        }
        if !start {
            return Ok(if matches!(self.intent, Intent::Stop) {
                "stopped"
            } else {
                "stopped_dep_down"
            });
        }
        if spec.resolved_spawn_mode() == "detached" {
            let until =
                Instant::now() + Duration::from_secs(spec.startup_grace_sec.min(MAX_START_GRACE));
            while !row.probe.all_companions_up && Instant::now() < until {
                std::thread::sleep(
                    PROBE_INTERVAL.min(until.saturating_duration_since(Instant::now())),
                );
                row.probe = self.probe(spec);
            }
            if !row.probe.all_companions_up {
                row.error = Some("service did not become ready before startup deadline".into());
                return Ok("started_unready");
            }
        }
        Ok("started")
    }
}

pub(super) fn execute(
    main: &Path,
    out: &Path,
    policy: &Policy,
    id: Option<&str>,
    intent: Intent,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let (action, wait) = match intent {
        Intent::Stop => ("stop", 0),
        Intent::Sync { wait_sec, .. } => ("sync", wait_sec),
    };
    if wait > MAX_WAIT_SECONDS {
        anyhow::bail!("waitSec exceeds {MAX_WAIT_SECONDS}");
    }
    let specs = effective_companions(out, policy);
    let selected = select_specs(&specs, id);
    if id.is_some() && selected.is_empty() {
        anyhow::bail!("unknown companion id");
    }
    let wanted_stacks: Vec<&str> = selected
        .iter()
        .filter(|s| match intent {
            Intent::Sync { .. } => s.enabled,
            Intent::Stop => !s.stop_command.trim().is_empty(),
        })
        .filter_map(|s| {
            s.network_stack_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
        })
        .collect();
    let environments = if !wanted_stacks.is_empty() {
        let snap = maint_core::config_plane::global_config_plane_pool().snapshot_for(main)?;
        if snap.loaded_from_lkg {
            anyhow::bail!("current network policy unavailable");
        }
        let merged;
        let doc = if maint_core::platform_ports().privilege.is_elevated() {
            &snap.network.stacks
        } else {
            let user = maint_core::third_party::load_third_party_extensions(out);
            merged = maint_core::network_stacks::merge_network_stacks(
                &snap.network.stacks,
                &user.network_stacks,
            )
            .0;
            &merged
        };
        let upstream = resolve_policy_upstream_port(&snap.network);
        if wanted_stacks.len() == 1 {
            let key = wanted_stacks[0].to_ascii_lowercase();
            resolve_companion_network_env(&key, upstream, doc)
                .map(|env| (key, env))
                .into_iter()
                .collect()
        } else {
            resolve_companion_network_envs_for(wanted_stacks, upstream, doc)
        }
    } else {
        Default::default()
    };
    let batch = Batch {
        main,
        out,
        intent,
        dry_run,
        deadline: Instant::now() + Duration::from_secs(wait),
        snapshot: adapter::CompanionProbeContext::capture_selected(selected.iter().copied()),
    };
    let items: Vec<_> = selected
        .into_iter()
        .map(|spec| {
            let network = spec
                .network_stack_id
                .as_ref()
                .and_then(|name| environments.get(&name.trim().to_ascii_lowercase()));
            batch.run(spec, network)
        })
        .collect();
    Ok(CompanionReport::base(
        items.iter().all(|row| row.error.is_none()),
        action,
        dry_run,
        items,
    ))
}
