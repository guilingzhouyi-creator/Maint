//! Linux companion I/O. No daemon mutation or command execution from probes.
mod http;
mod process;
use maint_core::{
    DependencyKind,
    companion::{CompanionLiveProbe, ProbePlan, check_heartbeat_file_at, pause_sources},
    config::{CompanionReadinessCheckSpec as Check, CompanionSupervisorSpec, expand_env_vars},
};
pub use process::{execute, lock_service, supports_isolation};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{ErrorKind, Read},
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

const MAX_PID_BYTES: u64 = 4096;
const MAX_COMMAND_BYTES: u64 = 64 * 1024;
const TCP_TIMEOUT: Duration = Duration::from_millis(400);

/// Indexed by exact executable basename. Command lines are fetched only
/// for matching candidates that request additional filtering.
#[derive(Default)]
pub struct CompanionProbeContext {
    listeners: HashSet<SocketAddr>,
    processes: HashMap<String, Vec<u32>>,
    ports_available: bool,
    processes_available: bool,
}

fn strip_deleted_suffix(name: &str) -> &str {
    name.strip_suffix(" (deleted)").unwrap_or(name)
}

fn image_name(pid: u32) -> Option<String> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let raw = path.file_name()?.to_str()?;
    Some(strip_deleted_suffix(raw).to_owned())
}

fn small_text(path: &Path, max: u64) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(max + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= max).then_some(text)
}

impl CompanionProbeContext {
    pub fn capture_selected<'a>(
        specs: impl IntoIterator<Item = &'a CompanionSupervisorSpec>,
    ) -> Self {
        let plan = ProbePlan::for_specs(specs);
        let mut ctx = Self::default();
        if plan.ports {
            ctx.ports_available = true;
            for (file, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
                match fs::read_to_string(file) {
                    Ok(raw) => ctx.listeners.extend(
                        crate::proc_probes::parse_proc_net_tcp(&raw, ipv6)
                            .into_iter()
                            .filter_map(|row| {
                                Some(SocketAddr::new(
                                    row.local_addr.parse().ok()?,
                                    row.local_port,
                                ))
                            }),
                    ),
                    Err(e) if ipv6 && e.kind() == ErrorKind::NotFound => {}
                    Err(_) => ctx.ports_available = false,
                }
            }
        }
        if plan.processes
            && let Ok(entries) = fs::read_dir("/proc")
        {
            ctx.processes_available = true;
            for entry in entries.flatten() {
                if let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                    && let Some(name) = image_name(pid)
                {
                    ctx.processes.entry(name).or_default().push(pid);
                }
            }
        }
        ctx
    }
    fn process(&self, image: &str, command: Option<&str>) -> bool {
        self.processes.get(image.trim()).is_some_and(|pids| {
            let Some(pattern) = command.map(str::trim).filter(|v| !v.is_empty()) else {
                return true;
            };
            pids.iter().any(|pid| {
                small_text(
                    Path::new(&format!("/proc/{pid}/cmdline")),
                    MAX_COMMAND_BYTES,
                )
                .is_some_and(|text| text.replace('\0', " ").contains(pattern))
            })
        })
    }
    fn readiness(&self, check: &Check, now: i64) -> bool {
        match check {
            Check::HeartbeatFile { path, max_age_sec } => {
                check_heartbeat_file_at(Path::new(&expand_env_vars(path)), *max_age_sec, now)
            }
            Check::PidFile { path, expect_image } => {
                let path = expand_env_vars(path);
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    return false;
                };
                if !meta.is_file() {
                    return false;
                }
                let Some(text) = small_text(Path::new(&path), MAX_PID_BYTES) else {
                    return false;
                };
                let Some(pid) = text
                    .lines()
                    .map(str::trim)
                    .find(|s| !s.is_empty() && !s.starts_with('#'))
                    .and_then(|v| v.parse::<u32>().ok())
                else {
                    return false;
                };
                image_name(pid).is_some_and(|img| {
                    expect_image
                        .as_ref()
                        .is_none_or(|wanted| wanted.trim() == img)
                })
            }
            Check::ProcessMatch {
                image,
                cmdline_contains,
            } => self.process(image, cmdline_contains.as_deref()),
        }
    }
    fn port_listening(&self, addr: IpAddr, port: u16) -> bool {
        let any = if addr.is_ipv4() {
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        };
        if self.listeners.contains(&SocketAddr::new(addr, port))
            || self.listeners.contains(&SocketAddr::new(any, port))
        {
            return true;
        }
        if let IpAddr::V4(v4) = addr {
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            let any6 = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
            return self.listeners.contains(&SocketAddr::new(mapped, port))
                || self.listeners.contains(&SocketAddr::new(any6, port));
        }
        false
    }
    fn port(&self, host: &str, port: u16, mode: &str) -> bool {
        if port == 0 {
            return false;
        }
        let host = if host.trim().is_empty() || host.eq_ignore_ascii_case("localhost") {
            "127.0.0.1"
        } else {
            host.trim()
        };
        let Ok(addr) = host.trim_matches(['[', ']']).parse::<IpAddr>() else {
            return false;
        };
        if !addr.is_loopback() {
            return false;
        }
        if mode != "tcp_connect" && self.ports_available {
            return self.port_listening(addr, port);
        }
        mode != "listen_socket"
            && TcpStream::connect_timeout(&SocketAddr::new(addr, port), TCP_TIMEOUT).is_ok()
    }
    pub fn supports(&self, spec: &CompanionSupervisorSpec) -> bool {
        let plan = ProbePlan::for_specs([spec]);
        (!plan.processes || self.processes_available)
            && (!plan.ports || self.ports_available || spec.resolved_probe_mode() == "auto")
            && spec
                .depends_on
                .iter()
                .filter(|d| d.required)
                .all(|d| match &d.target {
                    DependencyKind::ProcessRunning { image } => !image.trim().is_empty(),
                    DependencyKind::TcpPortOpen { host, port } => {
                        *port != 0
                            && (host.trim().is_empty()
                                || maint_core::net_url::is_loopback_host(host))
                    }
                    _ => false,
                })
    }
}

pub fn probe_companion_health_in(
    ctx: Option<&CompanionProbeContext>,
    spec: &CompanionSupervisorSpec,
    out: Option<&Path>,
) -> CompanionLiveProbe {
    let owned;
    let ctx = if let Some(ctx) = ctx {
        ctx
    } else {
        owned = CompanionProbeContext::capture_selected([spec]);
        &owned
    };
    let now = maint_core::UtcTimestamp::now().timestamp();
    let paused_by = pause_sources(spec, out, now);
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
    let mut tcp = None;
    let mut process = None;
    let mode = spec.resolved_probe_mode();
    for dep in spec.depends_on.iter().filter(|d| d.required) {
        match &dep.target {
            DependencyKind::TcpPortOpen { host, port } => {
                *tcp.get_or_insert(true) &= ctx.port(host, *port, mode)
            }
            DependencyKind::ProcessRunning { image } => {
                *process.get_or_insert(true) &= ctx.process(image, None)
            }
            _ => {}
        }
    }
    let listening_ports: Vec<_> = spec
        .readiness_ports
        .iter()
        .copied()
        .filter(|&p| ctx.port("", p, mode))
        .collect();
    let checks = spec
        .readiness_checks
        .iter()
        .filter(|c| ctx.readiness(c, now))
        .count();
    let expected = spec.readiness_ports.len() + spec.readiness_checks.len();
    let up = listening_ports.len() + checks;
    CompanionLiveProbe {
        id: spec.id.clone(),
        enabled: spec.enabled,
        dependency_up: spec.enabled
            && ctx.supports(spec)
            && tcp.unwrap_or(true)
            && process.unwrap_or(true)
            && (!spec.depends_on.is_empty() || spec.network_stack_id.is_some()),
        dependency_port_open: tcp.unwrap_or(false),
        dependency_proc_alive: process.unwrap_or(false),
        all_companions_up: expected > 0 && up == expected,
        any_companion_up: up > 0,
        semantic_healthy: true,
        listening_ports,
        paused: !paused_by.is_empty(),
        paused_by,
        liveness: Vec::new(),
    }
}

pub fn probe_companion_health_with_liveness_in(
    ctx: Option<&CompanionProbeContext>,
    spec: &CompanionSupervisorSpec,
    out: Option<&Path>,
) -> CompanionLiveProbe {
    let mut result = probe_companion_health_in(ctx, spec, out);
    let has_readiness = !spec.readiness_ports.is_empty() || !spec.readiness_checks.is_empty();
    if spec.enabled
        && result.dependency_up
        && !result.paused
        && !spec.liveness_checks.is_empty()
        && (!has_readiness || result.any_companion_up)
    {
        result.liveness = spec.liveness_checks.iter().map(http::probe).collect();
        result.semantic_healthy = result.liveness.iter().all(|check| check.ok);
    }
    result
}
