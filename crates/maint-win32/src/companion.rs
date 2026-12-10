use crate::memory_pdh::{any_process_matches_ci, snapshot_processes_soa, ProcessTableSoA};
use crate::network_win::{query_listening_port_set, tcp_connect_probe, winhttp_request};
use crate::os_env::hidden_command;
use maint_core::config::{
    expand_env_vars, CompanionLivenessProbeSpec, CompanionSupervisorSpec, CompanionWatchReloadCfg,
    OutPaths,
};
use maint_core::lifecycle::{ProbePhaseRole, ProbeRunner, ProbeTargetKind, ProbeVerdict};
use maint_core::network_stacks::{NetworkProcessAliasSpec, ResolvedCompanionNetwork};
use maint_core::sync::{read_json_no_bom, sha256_hex_file};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLivenessLive {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLiveProbe {
    pub id: String,
    pub enabled: bool,
    pub dependency_up: bool,
    pub dependency_port_open: bool,
    pub dependency_proc_alive: bool,
    pub all_companions_up: bool,
    pub any_companion_up: bool,
    pub semantic_healthy: bool,
    pub listening_ports: Vec<u16>,
    pub paused: bool,
    pub paused_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub liveness: Vec<CompanionLivenessLive>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionAction {
    None,
    Start,
    Stop,
}

#[derive(Debug, Clone, Default)]
pub struct CompanionEvalState {
    pub dep_up_since: Option<Instant>,
    pub dep_down_since: Option<Instant>,
    pub last_action_at: Option<Instant>,
    pub managed_running: bool,
    pub in_flight: bool,
    pub consecutive_failures: u32,
    pub unhealthy_streak: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CompanionEvalInput {
    pub enabled: bool,
    pub keep_alive: bool,
    pub stop_on_dependency_down: bool,
    pub dep_alive: bool,
    pub all_companions_up: bool,
    pub any_companion_up: bool,
    pub paused: bool,
    pub has_stop_cmd: bool,
    pub startup_grace_sec: u64,
    pub down_grace_sec: u64,
    pub restart_cooldown_sec: u64,
    pub unhealthy_threshold: u32,
    pub now: Instant,
}

/// Evaluate pure edge/hysteresis transition for a dependency-coupled companion service.
#[must_use]
pub fn evaluate_companion_transition(
    st: &mut CompanionEvalState,
    inp: CompanionEvalInput,
) -> CompanionAction {
    if !inp.enabled {
        st.dep_up_since = None;
        st.dep_down_since = None;
        st.unhealthy_streak = 0;
        return CompanionAction::None;
    }

    if inp.dep_alive {
        st.dep_down_since = None;
        let up_since = *st.dep_up_since.get_or_insert(inp.now);
        let up_elapsed = inp.now.saturating_duration_since(up_since);
        if inp.all_companions_up {
            st.managed_running = true;
            st.consecutive_failures = 0;
            st.unhealthy_streak = 0;
            return CompanionAction::None;
        }
        if !inp.any_companion_up {
            st.managed_running = false;
        }
        if st.in_flight || inp.paused || !inp.keep_alive {
            st.unhealthy_streak = 0;
            return CompanionAction::None;
        }
        st.unhealthy_streak = st.unhealthy_streak.saturating_add(1);
        if up_elapsed < Duration::from_secs(inp.startup_grace_sec) {
            return CompanionAction::None;
        }
        let req_unhealthy = inp.unhealthy_threshold.max(1);
        if st.unhealthy_streak < req_unhealthy {
            return CompanionAction::None;
        }
        let eff_cooldown = inp.restart_cooldown_sec.saturating_mul(
            1u64.checked_shl(st.consecutive_failures.min(3))
                .unwrap_or(8),
        );
        if let Some(prev) = st.last_action_at {
            if inp.now.saturating_duration_since(prev) < Duration::from_secs(eff_cooldown) {
                return CompanionAction::None;
            }
        }
        st.last_action_at = Some(inp.now);
        st.unhealthy_streak = 0;
        return CompanionAction::Start;
    }

    // Dependency is currently absent.
    st.dep_up_since = None;
    st.unhealthy_streak = 0;
    let down_since = *st.dep_down_since.get_or_insert(inp.now);
    let down_elapsed = inp.now.saturating_duration_since(down_since);
    if !inp.any_companion_up {
        st.managed_running = false;
        return CompanionAction::None;
    }
    if st.in_flight || !inp.stop_on_dependency_down || !inp.has_stop_cmd {
        return CompanionAction::None;
    }
    if down_elapsed < Duration::from_secs(inp.down_grace_sec) {
        return CompanionAction::None;
    }
    if let Some(prev) = st.last_action_at {
        if inp.now.saturating_duration_since(prev)
            < Duration::from_secs(inp.restart_cooldown_sec.min(15))
        {
            return CompanionAction::None;
        }
    }
    st.last_action_at = Some(inp.now);
    st.managed_running = false;
    CompanionAction::Stop
}

fn check_pause_flag_active_at(path: &Path, now_unix: i64) -> bool {
    if !path.is_file() {
        return false;
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        let Ok(v) = read_json_no_bom::<Value>(path) else {
            return false;
        };
        if !v.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            return false;
        }
        // INTEROP_EXTERNAL: external pause flag files accept snake_case and camelCase expiry fields.
        let exp = v
            .get("expires_at")
            .or_else(|| v.get("expiresAt"))
            .and_then(|x| {
                x.as_i64()
                    .or_else(|| x.as_f64().map(|f| f as i64))
                    .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })
            .unwrap_or(0);
        if exp > 0 && now_unix >= exp {
            return false;
        }
        // INTEROP_EXTERNAL: external pause flag files accept camelCase and snake_case RFC3339 timestamps.
        if let Some(iso) = v
            .get("expiresAtUtc")
            .or_else(|| v.get("expires_at_utc"))
            .and_then(Value::as_str)
        {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(iso.trim()) {
                if now_unix >= dt.timestamp() {
                    return false;
                }
            }
        }
        return true;
    }
    true
}

fn check_pause_flag_active(path: &Path) -> bool {
    check_pause_flag_active_at(path, chrono::Utc::now().timestamp())
}

fn resolve_bearer_token(env_key: &str, env_file: &str) -> Option<String> {
    let key = env_key.trim();
    if key.is_empty() {
        return None;
    }
    if let Ok(v) = std::env::var(key) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_owned());
        }
    }
    let ef = env_file.trim();
    if ef.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(ef);
    let raw = std::fs::read_to_string(expanded).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        if let Some((k, v)) = clean.split_once('=') {
            if k.trim() == key {
                let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

/// Evaluate HTTP status & RFC 6901 JSON Pointer assertions for a semantic keep-alive probe.
#[must_use]
pub fn evaluate_liveness_response(
    probe: &CompanionLivenessProbeSpec,
    status: u16,
    body: &[u8],
) -> (bool, String) {
    let want_status = probe.resolved_expected_status();
    if status != want_status {
        return (
            false,
            format!("http_status={status} expected={want_status}"),
        );
    }
    if probe.json_equals.is_empty() {
        return (true, format!("http_status={status}"));
    }
    let Ok(json_val) = serde_json::from_slice::<Value>(body) else {
        return (false, "invalid_json_response".to_owned());
    };
    for (ptr, expected) in &probe.json_equals {
        match json_val.pointer(ptr) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return (
                    false,
                    format!("pointer={ptr} got={actual} expected={expected}"),
                );
            }
            None => {
                return (false, format!("missing_pointer={ptr} expected={expected}"));
            }
        }
    }
    (
        true,
        format!(
            "http_status={status} assertions={}",
            probe.json_equals.len()
        ),
    )
}

/// Execute a configured loopback/HTTP + JSON semantic liveness probe directly via WinHTTP.
#[must_use]
pub fn probe_companion_liveness_check(probe: &CompanionLivenessProbeSpec) -> CompanionLivenessLive {
    let url = expand_env_vars(probe.url.trim());
    let hdr = resolve_bearer_token(&probe.bearer_token_env, &probe.env_file)
        .map(|tok| format!("Authorization: Bearer {tok}\r\n"));
    let timeout_i32 = i32::try_from(probe.resolved_timeout_ms()).unwrap_or(3000);
    match winhttp_request(
        probe.resolved_method(),
        &url,
        None,
        hdr.as_deref(),
        timeout_i32,
    ) {
        Ok(resp) => {
            let status_u16 = u16::try_from(resp.status).unwrap_or(0);
            let (ok, detail) = evaluate_liveness_response(probe, status_u16, &resp.body);
            CompanionLivenessLive {
                id: probe.id.clone(),
                ok,
                status: Some(status_u16),
                detail,
            }
        }
        Err(e) => CompanionLivenessLive {
            id: probe.id.clone(),
            ok: false,
            status: None,
            detail: format!("request_error={e}"),
        },
    }
}

#[inline]
fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.eq_ignore_ascii_case("localhost")
}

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
        let need_ports = specs
            .iter()
            .any(|s| s.enabled && s.resolved_probe_mode() != "tcp_connect");
        let need_procs = specs
            .iter()
            .any(|s| s.enabled && !s.dep_process_name.trim().is_empty());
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
        let target_stem =
            if target.len() > 4 && target[target.len() - 4..].eq_ignore_ascii_case(".exe") {
                &target[..target.len() - 4]
            } else {
                target
            };
        Some(procs.names_lower.iter().any(|cn| {
            let n = cn.as_str();
            let n_stem = n.strip_suffix(".exe").unwrap_or(n);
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
                    tcp_connect_probe("127.0.0.1", *port, 250).0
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
    let host = spec.resolved_dep_host();
    let timeout_ms = spec.resolved_probe_timeout_ms();
    let probe_mode = spec.resolved_probe_mode();
    let use_listen_table = probe_mode != "tcp_connect";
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

    let dep_port_ok = if spec.dep_port > 0 {
        if let Some(set) = listen_ports {
            if probe_mode == "listen_socket" || is_loopback_host(host) {
                set.contains(&spec.dep_port)
            } else {
                tcp_connect_probe(host, spec.dep_port, timeout_ms).0
            }
        } else {
            tcp_connect_probe(host, spec.dep_port, timeout_ms).0
        }
    } else {
        true
    };
    let dep_proc_ok = if spec.dep_process_name.trim().is_empty() {
        true
    } else if let Some(hit) = ctx.and_then(|c| c.process_alive(&spec.dep_process_name)) {
        hit
    } else {
        any_process_matches_ci(&[spec.dep_process_name.trim().to_owned()], &[])
    };
    let dep_up = (spec.dep_port > 0 || !spec.dep_process_name.trim().is_empty())
        && dep_port_ok
        && dep_proc_ok;

    let mut listening_ports = Vec::new();
    for &p in &spec.readiness_ports {
        if p == 0 {
            continue;
        }
        let open = match listen_ports {
            Some(set) => set.contains(&p),
            None => tcp_connect_probe("127.0.0.1", p, 250).0,
        };
        if open {
            listening_ports.push(p);
        }
    }
    let any_companion_up = !listening_ports.is_empty();
    let configured_ports: usize = spec.readiness_ports.iter().filter(|&&p| p > 0).count();
    let all_companions_up = configured_ports > 0 && listening_ports.len() == configured_ports;

    let mut paused_by = Vec::new();
    if let Some(od) = out_dir {
        let managed_flag = OutPaths::new(od).companion_pause_file(&spec.id);
        if check_pause_flag_active(&managed_flag) {
            paused_by.push(managed_flag.display().to_string());
        }
    }
    for raw_flag in &spec.pause_flag_files {
        let trimmed = raw_flag.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_env_vars(trimmed);
        if check_pause_flag_active(Path::new(&expanded)) {
            paused_by.push(expanded);
        }
    }

    CompanionLiveProbe {
        id: spec.id.clone(),
        enabled: spec.enabled,
        dependency_up: dep_up,
        dependency_port_open: spec.dep_port > 0 && dep_port_ok,
        dependency_proc_alive: !spec.dep_process_name.trim().is_empty() && dep_proc_ok,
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
    if !spec.enabled || base.paused || !base.dependency_up || spec.liveness_checks.is_empty() {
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

const MAX_WATCH_FILES: usize = 4096;

/// Bounded fingerprint snapshot for declarative source/config hot-reload watchers.
#[derive(Debug, Clone, Default)]
pub struct WatchTreeSnapshot {
    pub file_count: usize,
    pub fingerprint: u64,
    pub json_files: Vec<PathBuf>,
}

fn fnv1a_update(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(1_099_511_628_211);
    }
}

/// Snapshot tracked files under `cfg.watch_paths` while skipping ignored build/cache directories.
#[must_use]
pub fn snapshot_watch_tree(cfg: &CompanionWatchReloadCfg) -> WatchTreeSnapshot {
    let exts: Vec<&str> = cfg
        .include_extensions
        .iter()
        .filter_map(|e| {
            let trimmed = e.trim().trim_start_matches('.');
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .collect();
    let ignore: Vec<&str> = cfg
        .ignore_dirs
        .iter()
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .collect();

    let mut entries: Vec<(String, u64, u128, PathBuf)> = Vec::new();
    let mut stack: Vec<PathBuf> = Vec::new();
    for raw in &cfg.watch_paths {
        let expanded = expand_env_vars(raw.trim());
        if expanded.is_empty() || expanded.contains("..") {
            continue;
        }
        let p = PathBuf::from(expanded);
        if p.is_file() {
            if let Ok(meta) = std::fs::metadata(&p) {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0_u128, |d| d.as_nanos());
                entries.push((p.to_string_lossy().into_owned(), meta.len(), mtime_ns, p));
            }
        } else if p.is_dir() {
            stack.push(p);
        }
    }

    while let Some(dir) = stack.pop() {
        if entries.len() >= MAX_WATCH_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if entries.len() >= MAX_WATCH_FILES {
                break;
            }
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if ignore.iter().any(|d| d.eq_ignore_ascii_case(name)) {
                        continue;
                    }
                }
                stack.push(p);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext_match = exts.is_empty()
                || p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| exts.iter().any(|want| e.eq_ignore_ascii_case(want)));
            if !ext_match {
                continue;
            }
            if let Ok(meta) = ent.metadata() {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0_u128, |d| d.as_nanos());
                entries.push((p.to_string_lossy().into_owned(), meta.len(), mtime_ns, p));
            }
        }
    }

    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);
    let total_files = entries.len();
    let mut hash: u64 = 14_695_981_039_346_656_037;
    let mut json_files = Vec::new();
    for (path_s, len, mt, pb) in entries {
        fnv1a_update(&mut hash, path_s.as_bytes());
        fnv1a_update(&mut hash, &len.to_le_bytes());
        fnv1a_update(&mut hash, &mt.to_le_bytes());
        if pb
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            json_files.push(pb);
        }
    }

    WatchTreeSnapshot {
        file_count: total_files,
        fingerprint: hash,
        json_files,
    }
}

/// Validate tracked `.json` files in pure Rust before triggering companion reload.
pub fn validate_json_watch_files(files: &[PathBuf]) -> std::result::Result<usize, String> {
    let mut checked = 0usize;
    for path in files {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("open {} failed: {e}", path.display()))?;
        let reader = std::io::BufReader::new(file);
        serde_json::from_reader::<_, Value>(reader)
            .map_err(|e| format!("invalid JSON {}: {e}", path.display()))?;
        checked += 1;
    }
    Ok(checked)
}

/// Split CLI arguments while respecting double/single quoted spans without shell interpolation.
#[must_use]
pub fn split_cli_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

/// Explicit environment overrides applied when spawning a companion process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompanionSpawnEnv {
    pub unset_vars: Vec<String>,
    pub set_vars: BTreeMap<String, String>,
}

impl CompanionSpawnEnv {
    #[must_use]
    pub fn from_resolved_network(net: Option<&ResolvedCompanionNetwork>) -> Self {
        match net {
            Some(n) => Self {
                unset_vars: n.unset_vars.clone(),
                set_vars: n.set_vars.clone(),
            },
            None => Self::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessAliasSyncItem {
    pub source_exe: String,
    pub alias_exe: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Ensure isolated executable aliases exist and match `source_exe` content SHA-256
/// (using NTFS hardlink first, falling back to atomic cross-volume copy).
#[must_use]
pub fn ensure_process_aliases(
    aliases: &[NetworkProcessAliasSpec],
    dry_run: bool,
) -> Vec<ProcessAliasSyncItem> {
    let mut out = Vec::with_capacity(aliases.len());
    for raw in aliases {
        let src_s = expand_env_vars(raw.source_exe.trim());
        let dst_s = expand_env_vars(raw.alias_exe.trim());
        let src = PathBuf::from(&src_s);
        let dst = PathBuf::from(&dst_s);
        if src_s.is_empty() || dst_s.is_empty() || src_s.contains("..") || dst_s.contains("..") {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "invalid".to_owned(),
                error: Some("invalid source_exe or alias_exe path".to_owned()),
            });
            continue;
        }
        if !src.is_file() {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "missing_source".to_owned(),
                error: Some("source executable does not exist".to_owned()),
            });
            continue;
        }
        let Ok((src_hash, _)) = sha256_hex_file(&src) else {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "hash_error".to_owned(),
                error: Some("failed to hash source executable".to_owned()),
            });
            continue;
        };
        if dst.is_file() {
            if let Ok((dst_hash, _)) = sha256_hex_file(&dst) {
                if dst_hash == src_hash {
                    out.push(ProcessAliasSyncItem {
                        source_exe: src_s,
                        alias_exe: dst_s,
                        action: "in_sync".to_owned(),
                        error: None,
                    });
                    continue;
                }
            }
        }
        if dry_run {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "would_sync".to_owned(),
                error: None,
            });
            continue;
        }
        if let Some(parent) = dst.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                out.push(ProcessAliasSyncItem {
                    source_exe: src_s,
                    alias_exe: dst_s,
                    action: "error".to_owned(),
                    error: Some(format!("create alias dir failed: {e}")),
                });
                continue;
            }
        }
        let tmp_name = format!(
            ".{}.maint-alias.tmp",
            dst.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("alias.exe")
        );
        let tmp_dst = dst.with_file_name(tmp_name);
        let _ = std::fs::remove_file(&tmp_dst);
        let (method, stage_res) = match std::fs::hard_link(&src, &tmp_dst) {
            Ok(()) => ("hardlink", Ok(())),
            Err(_) => ("copy", std::fs::copy(&src, &tmp_dst).map(|_| ())),
        };
        if let Err(e) = stage_res {
            let _ = std::fs::remove_file(&tmp_dst);
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "error".to_owned(),
                error: Some(format!("stage alias failed ({method}): {e}")),
            });
            continue;
        }
        if let Err(e) = std::fs::rename(&tmp_dst, &dst) {
            let _ = std::fs::remove_file(&tmp_dst);
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "locked_or_error".to_owned(),
                error: Some(format!("replace alias failed (running?): {e}")),
            });
            continue;
        }
        out.push(ProcessAliasSyncItem {
            source_exe: src_s,
            alias_exe: dst_s,
            action: format!("synced_{method}"),
            error: None,
        });
    }
    out
}

/// Spawn companion start/stop command completely windowless (`CREATE_NO_WINDOW`) and return exit code.
pub fn exec_companion_command(
    raw_cmd: &str,
    raw_args: &str,
    raw_work_dir: &str,
) -> std::io::Result<i32> {
    exec_companion_command_with_env(
        raw_cmd,
        raw_args,
        raw_work_dir,
        &CompanionSpawnEnv::default(),
    )
}

/// Spawn companion command windowless (`CREATE_NO_WINDOW`) with explicit environment mutations.
pub fn exec_companion_command_with_env(
    raw_cmd: &str,
    raw_args: &str,
    raw_work_dir: &str,
    env_cfg: &CompanionSpawnEnv,
) -> std::io::Result<i32> {
    let cmd_str = expand_env_vars(raw_cmd.trim());
    if cmd_str.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty companion command",
        ));
    }
    let expanded_args = expand_env_vars(raw_args.trim());
    let arg_vec = split_cli_args(&expanded_args);
    let mut cmd = hidden_command(&cmd_str);
    for k in &env_cfg.unset_vars {
        cmd.env_remove(k);
    }
    for (k, v) in &env_cfg.set_vars {
        cmd.env(k, v);
    }
    if !raw_work_dir.trim().is_empty() {
        let wd = expand_env_vars(raw_work_dir.trim());
        if Path::new(&wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    cmd.args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let st = cmd.status()?;
    Ok(st.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_cli_args_preserves_quoted_paths() {
        let parsed = split_cli_args(
            r#"-NoProfile -WindowStyle Hidden -File "R:\CODE\qq agent\start-stack.ps1" --fast"#,
        );
        assert_eq!(
            parsed,
            vec![
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-File",
                r"R:\CODE\qq agent\start-stack.ps1",
                "--fast",
            ]
        );
    }

    #[test]
    fn evaluate_companion_lifecycle_covers_boot_pause_flap_and_dep_exit() {
        let t0 = Instant::now();
        let mut st = CompanionEvalState::default();
        let base = CompanionEvalInput {
            enabled: true,
            keep_alive: true,
            stop_on_dependency_down: true,
            dep_alive: true,
            all_companions_up: false,
            any_companion_up: false,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            unhealthy_threshold: 1,
            now: t0,
        };

        // Within startup grace -> waits cleanly.
        assert_eq!(
            evaluate_companion_transition(&mut st, base),
            CompanionAction::None
        );

        // Past startup grace + paused -> does NOT start during maintenance.
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    paused: true,
                    now: t0 + Duration::from_secs(3),
                    ..base
                }
            ),
            CompanionAction::None
        );

        // Unpaused past grace -> Start!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    paused: false,
                    now: t0 + Duration::from_secs(4),
                    ..base
                }
            ),
            CompanionAction::Start
        );

        // Anti-flap: threshold=3 requires 3 consecutive unhealthy polls after healthy/cooldown.
        let mut st_flap = CompanionEvalState::default();
        let flap_in = CompanionEvalInput {
            unhealthy_threshold: 3,
            now: t0 + Duration::from_secs(5),
            ..base
        };
        assert_eq!(
            evaluate_companion_transition(&mut st_flap, flap_in),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st_flap,
                CompanionEvalInput {
                    now: t0 + Duration::from_secs(20),
                    ..flap_in
                }
            ),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st_flap,
                CompanionEvalInput {
                    now: t0 + Duration::from_secs(35),
                    ..flap_in
                }
            ),
            CompanionAction::Start
        );

        // Brief dependency flap (<15s) while companions UP -> waits, does NOT stop!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(10),
                    ..base
                }
            ),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(20),
                    ..base
                }
            ),
            CompanionAction::None
        );

        // Dependency confirmed DOWN (>= 15s elapsed since t0+10) -> Stop!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(26),
                    ..base
                }
            ),
            CompanionAction::Stop
        );
    }

    #[test]
    fn check_pause_flag_supports_json_enabled_and_sentinel_files() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let mj = td.path().join("maintenance.json");
        let _ = std::fs::write(&mj, r#"{"enabled":false}"#);
        assert!(!check_pause_flag_active(&mj));
        let _ = std::fs::write(&mj, r#"{"enabled":true}"#);
        assert!(check_pause_flag_active(&mj));
        let _ = std::fs::write(&mj, r#"{"enabled":true,"expires_at":1700000000}"#);
        assert!(!check_pause_flag_active_at(&mj, 1_700_000_010));
        assert!(check_pause_flag_active_at(&mj, 1_699_999_990));

        let sentinel = td.path().join("manual-stop.flag");
        assert!(!check_pause_flag_active(&sentinel));
        let _ = std::fs::write(&sentinel, "1");
        assert!(check_pause_flag_active(&sentinel));
    }

    #[test]
    fn evaluate_liveness_response_checks_status_and_json_pointers() {
        let mut chk = CompanionLivenessProbeSpec {
            id: "onebot".to_owned(),
            url: "http://127.0.0.1:3000/get_status".to_owned(),
            expected_status: 200,
            ..Default::default()
        };
        chk.json_equals
            .insert("/retcode".to_owned(), serde_json::json!(0));
        chk.json_equals
            .insert("/data/online".to_owned(), serde_json::json!(true));
        chk.json_equals
            .insert("/data/good".to_owned(), serde_json::json!(true));

        let good = br#"{"status":"ok","retcode":0,"data":{"online":true,"good":true}}"#;
        assert!(evaluate_liveness_response(&chk, 200, good).0);

        let logged_out = br#"{"status":"ok","retcode":0,"data":{"online":false,"good":true}}"#;
        let res_bad = evaluate_liveness_response(&chk, 200, logged_out);
        assert!(!res_bad.0);
        assert!(res_bad.1.contains("/data/online"));

        assert!(!evaluate_liveness_response(&chk, 503, good).0);
    }

    #[test]
    fn watch_tree_snapshot_and_json_validation_work_and_ignore_caches() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let cache_dir = td.path().join("__pycache__");
        let _ = std::fs::create_dir_all(&cache_dir);
        let _ = std::fs::write(cache_dir.join("ignored.py"), "x = 1\n");
        let plugin_py = td.path().join("plugin.py");
        let cfg_json = td.path().join("config.json");
        let _ = std::fs::write(&plugin_py, "def hello(): pass\n");
        let _ = std::fs::write(&cfg_json, r#"{"enabled": true}"#);

        let wr = CompanionWatchReloadCfg {
            enabled: true,
            watch_paths: vec![td.path().display().to_string()],
            ..Default::default()
        };
        let snap1 = snapshot_watch_tree(&wr);
        assert_eq!(snap1.file_count, 2);
        assert_eq!(snap1.json_files.len(), 1);
        assert!(validate_json_watch_files(&snap1.json_files).is_ok());

        let _ = std::fs::write(&cfg_json, r#"{"enabled": invalid"#);
        let snap2 = snapshot_watch_tree(&wr);
        assert_ne!(snap1.fingerprint, snap2.fingerprint);
        assert!(validate_json_watch_files(&snap2.json_files).is_err());
    }
}
