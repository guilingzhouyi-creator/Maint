use super::liveness::{CompanionLiveProbe, CompanionLivenessLive, probe_companion_liveness_check};
use super::watch_spawn::exec_companion_command;
use crate::memory_pdh::{ProcessTableSoA, any_process_matches_ci, snapshot_processes_soa};
use crate::network_win::{query_listening_port_set, tcp_connect_probe};
use maint_core::config::{CompanionLivenessProbeSpec, CompanionSupervisorSpec};
use maint_core::lifecycle::{ProbePhaseRole, ProbeRunner, ProbeTargetKind, ProbeVerdict};
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

/// Single-pass OS snapshot reused across multiple companion probes in one daemon/CLI tick.
#[derive(Debug, Default)]
pub struct CompanionProbeContext {
    pub listen_ports: Option<HashSet<u16>>,
    pub proc_names_soa: Option<ProcessTableSoA>,
}

impl CompanionProbeContext {
    /// Capture only the kernel tables actually referenced by enabled `specs`.
    #[must_use]
    pub fn capture_for(specs: &[CompanionSupervisorSpec]) -> Self {
        Self::capture_selected(specs.iter())
    }

    pub fn capture_selected<'a>(
        specs: impl IntoIterator<Item = &'a CompanionSupervisorSpec>,
    ) -> Self {
        let plan = maint_core::companion::ProbePlan::for_specs(specs);
        let need_ports = plan.ports;
        let need_procs = plan.processes;
        let listen_ports = need_ports.then(query_listening_port_set);
        let proc_names_soa = need_procs.then(snapshot_processes_soa);
        Self {
            listen_ports,
            proc_names_soa,
        }
    }

    pub fn process_alive(&self, dep_proc: &str) -> Option<bool> {
        let procs = self.proc_names_soa.as_ref()?;
        let target = dep_proc.trim();
        if target.is_empty() {
            return Some(false);
        }
        let target_stem = maint_core::strip_exe_suffix(target);
        Some(procs.names_lower.iter().any(|cn| {
            let n = cn.as_str();
            let n_stem = maint_core::strip_exe_suffix(n);
            n.eq_ignore_ascii_case(target) || n_stem.eq_ignore_ascii_case(target_stem)
        }))
    }
}

/// Win32 implementation of [`maint_core::ProbeRunner`] reusing a shared [`CompanionProbeContext`].
pub struct Win32ProbeRunner<'a> {
    pub ctx: Option<&'a CompanionProbeContext>,
}

impl ProbeRunner for Win32ProbeRunner<'_> {
    fn run_probe(&self, id: &str, role: ProbePhaseRole, target: &ProbeTargetKind) -> ProbeVerdict {
        let t0 = Instant::now();
        let (ok, status_code, detail) = match target {
            ProbeTargetKind::ListenSocket { port } => {
                let open = if let Some(set) = self.ctx.and_then(|c| c.listen_ports.as_ref()) {
                    set.contains(port)
                } else {
                    tcp_connect_probe(maint_core::config::catalog::LOOPBACK_IPV4, *port, 250).0
                };
                (
                    open,
                    None,
                    if open {
                        format!("listen_port={port} up")
                    } else {
                        format!("listen_port={port} closed")
                    },
                )
            }
            ProbeTargetKind::TcpConnect {
                host,
                port,
                timeout_ms,
            } => {
                let (open, ms) = tcp_connect_probe(host, *port, (*timeout_ms).clamp(100, 10_000));
                (
                    open,
                    None,
                    if open {
                        format!("tcp={host}:{port} ok ({ms}ms)")
                    } else {
                        format!("tcp={host}:{port} unreachable")
                    },
                )
            }
            ProbeTargetKind::ProcessAlive { image } => {
                let alive = self
                    .ctx
                    .and_then(|c| c.process_alive(image))
                    .unwrap_or_else(|| any_process_matches_ci(&[image.trim().to_owned()], &[]));
                (
                    alive,
                    None,
                    if alive {
                        format!("proc={image} alive")
                    } else {
                        format!("proc={image} absent")
                    },
                )
            }
            ProbeTargetKind::HttpJson {
                url,
                method,
                bearer_token_env,
                env_file,
                expected_status,
                json_equals,
                timeout_ms,
                allow_non_loopback,
            } => {
                let spec = CompanionLivenessProbeSpec {
                    id: id.to_owned(),
                    url: url.clone(),
                    method: method.clone(),
                    bearer_token_env: bearer_token_env.clone(),
                    env_file: env_file.clone(),
                    timeout_ms: *timeout_ms,
                    expected_status: *expected_status,
                    json_equals: json_equals.clone(),
                    allow_non_loopback: *allow_non_loopback,
                    ..Default::default()
                };
                let res = probe_companion_liveness_check(&spec);
                (res.ok, res.status, res.detail)
            }
            ProbeTargetKind::CommandExit {
                command,
                arguments,
                working_dir,
                expected_codes,
            } => match exec_companion_command(command, arguments, working_dir) {
                Ok(code) => {
                    let ok = if expected_codes.is_empty() {
                        code == 0
                    } else {
                        expected_codes.contains(&code)
                    };
                    (ok, None, format!("exit_code={code}"))
                }
                Err(e) => (false, None, format!("exec_error={e}")),
            },
        };
        ProbeVerdict {
            id: id.to_owned(),
            role,
            ok,
            detail,
            status_code,
            elapsed_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// Probe dependency reachability, companion readiness ports, and pause flags reusing [`CompanionProbeContext`] under `out_dir`.
#[must_use]
pub fn probe_companion_health_in(
    ctx: Option<&CompanionProbeContext>,
    spec: &CompanionSupervisorSpec,
    out_dir: Option<&Path>,
) -> CompanionLiveProbe {
    let now_unix = maint_core::UtcTimestamp::now().timestamp();
    let paused_by = maint_core::companion::pause_sources(spec, out_dir, now_unix);
    if !spec.enabled {
        return CompanionLiveProbe {
            id: spec.id.clone(),
            enabled: false,
            dependency_up: false,
            dependency_port_open: false,
            dependency_proc_alive: false,
            all_companions_up: false,
            any_companion_up: false,
            semantic_healthy: true,
            listening_ports: Vec::new(),
            paused: !paused_by.is_empty(),
            paused_by,
            liveness: Vec::new(),
        };
    }
    let timeout_ms = 400_u64;
    let probe_mode = spec.resolved_probe_mode();
    let use_listen_table = maint_core::companion::ProbePlan::for_specs([spec]).ports;
    let owned_ports;
    let listen_ports = if use_listen_table {
        if let Some(c) = ctx.and_then(|c| c.listen_ports.as_ref()) {
            Some(c)
        } else {
            owned_ports = query_listening_port_set();
            Some(&owned_ports)
        }
    } else {
        None
    };

    let mut has_tcp_dep = false;
    let mut all_tcp_ok = true;
    let mut has_proc_dep = false;
    let mut all_proc_ok = true;
    for dep in &spec.depends_on {
        if !dep.required {
            continue;
        }
        match &dep.target {
            maint_core::DependencyKind::TcpPortOpen { host, port } if *port > 0 => {
                has_tcp_dep = true;
                let h = if host.trim().is_empty() {
                    maint_core::config::catalog::LOOPBACK_IPV4
                } else {
                    host.trim()
                };
                let ok = if let Some(set) = listen_ports {
                    if probe_mode == "listen_socket" || maint_core::net_url::is_loopback_host(h) {
                        set.contains(port)
                    } else {
                        tcp_connect_probe(h, *port, timeout_ms).0
                    }
                } else if probe_mode == "listen_socket" {
                    false
                } else {
                    tcp_connect_probe(h, *port, timeout_ms).0
                };
                if !ok {
                    all_tcp_ok = false;
                }
            }
            maint_core::DependencyKind::ProcessRunning { image } if !image.trim().is_empty() => {
                has_proc_dep = true;
                let ok = if let Some(hit) = ctx.and_then(|c| c.process_alive(image)) {
                    hit
                } else {
                    any_process_matches_ci(&[image.trim().to_owned()], &[])
                };
                if !ok {
                    all_proc_ok = false;
                }
            }
            _ => {}
        }
    }
    let dep_up = if has_tcp_dep || has_proc_dep {
        all_tcp_ok && all_proc_ok
    } else {
        !spec.depends_on.is_empty()
            || spec
                .network_stack_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty())
    };

    let mut listening_ports = Vec::new();
    for &p in &spec.readiness_ports {
        if p == 0 {
            continue;
        }
        let open = match listen_ports {
            Some(set) => set.contains(&p),
            None if probe_mode == "listen_socket" => false,
            None => tcp_connect_probe(maint_core::config::catalog::LOOPBACK_IPV4, p, 250).0,
        };
        if open {
            listening_ports.push(p);
        }
    }
    let configured_ports: usize = spec.readiness_ports.iter().filter(|&&p| p > 0).count();
    let ports_all_up = configured_ports == 0 || listening_ports.len() == configured_ports;
    let now_unix = maint_core::UtcTimestamp::now().timestamp();
    let portless =
        super::portless_probe::evaluate_portless_readiness(&spec.readiness_checks, ctx, now_unix);
    let portless_all_up = portless.configured == 0 || portless.all_up;
    let any_companion_up = !listening_ports.is_empty() || portless.any_up;
    let all_companions_up =
        (configured_ports > 0 || portless.configured > 0) && ports_all_up && portless_all_up;

    CompanionLiveProbe {
        id: spec.id.clone(),
        enabled: spec.enabled,
        dependency_up: dep_up,
        dependency_port_open: has_tcp_dep && all_tcp_ok,
        dependency_proc_alive: has_proc_dep && all_proc_ok,
        all_companions_up,
        any_companion_up,
        semantic_healthy: true,
        listening_ports,
        paused: !paused_by.is_empty(),
        paused_by,
        liveness: Vec::new(),
    }
}

/// Probe ports/processes/pause flags plus configured HTTP JSON semantic [`CompanionLivenessProbeSpec`] checks under `out_dir`.
#[must_use]
pub fn probe_companion_health_with_liveness_in(
    ctx: Option<&CompanionProbeContext>,
    spec: &CompanionSupervisorSpec,
    out_dir: Option<&Path>,
) -> CompanionLiveProbe {
    let mut base = probe_companion_health_in(ctx, spec, out_dir);
    let has_readiness = !spec.readiness_ports.is_empty() || !spec.readiness_checks.is_empty();
    if !spec.enabled
        || base.paused
        || !base.dependency_up
        || spec.liveness_checks.is_empty()
        || (has_readiness && !base.any_companion_up)
    {
        return base;
    }
    let checks: Vec<CompanionLivenessLive> = spec
        .liveness_checks
        .iter()
        .map(probe_companion_liveness_check)
        .collect();
    base.semantic_healthy = checks.iter().all(|c| c.ok);
    base.liveness = checks;
    base
}

pub(super) const MAX_WATCH_FILES: usize = 4096;
