use chrono::{DateTime, Utc};
use maint_core::config::{expand_env_vars, or_pos_f64, AutoGcCfg, Policy};
use maint_core::math::round_n;
use maint_core::FastHashMap;
#[cfg(feature = "full-scanners")]
use maint_core::FastHashSet;
#[cfg(not(feature = "full-scanners"))]
use maint_win32::filesystem_ntfs::filetime_to_datetime_utc;
#[cfg(feature = "full-scanners")]
use maint_win32::filesystem_ntfs::{
    filetime_to_datetime_utc, get_physical_file_size, walk_kernel_tree_dyn, KernelDirScanOpts,
};
use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use maint_win32::network_win::{is_loopback_http_reachable, winhttp_request};
use maint_win32::os_env::run_command_capture_in_cwd_bounded;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
#[cfg(feature = "full-scanners")]
use std::path::Path;
use std::path::PathBuf;

pub use maint_core::{val_bool, val_f64, val_i64, val_str, val_str_arr};

/// Compact storage/audit finding shared across `probe_engine`, `scan_zones`, and `audit_findings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub gb: f64,
    pub mb: f64,
    pub approval: String,
    pub elevate: bool,
    pub cleanable: bool,
    #[serde(rename = "runningLock")]
    pub running_lock: bool,
    pub note: String,
}

/// Struct-of-Arrays (SoA) hot-column layout for [`AuditFinding`] reducing stride during cleanable/lock aggregations.
#[derive(Debug, Clone, Default)]
pub struct AuditFindingTableSoA {
    pub bytes: Vec<u64>,
    /// Bit 0 = cleanable, Bit 1 = elevate, Bit 2 = running_lock.
    pub flags: Vec<u8>,
}

impl AuditFindingTableSoA {
    #[must_use]
    pub fn from_findings(findings: &[AuditFinding]) -> Self {
        let mut bytes = Vec::with_capacity(findings.len());
        let mut flags = Vec::with_capacity(findings.len());
        for f in findings {
            bytes.push(f.bytes);
            flags.push(
                u8::from(f.cleanable)
                    | (u8::from(f.elevate) << 1)
                    | (u8::from(f.running_lock) << 2),
            );
        }
        Self { bytes, flags }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn sum_cleanable_bytes(&self) -> u64 {
        self.bytes
            .iter()
            .zip(self.flags.iter())
            .filter_map(|(&b, &fl)| ((fl & 1) != 0).then_some(b))
            .sum()
    }
}

/// Discover Docker Desktop and WSL2 `.vhdx` virtual disks plus the largest WSL2 store candidate.
#[cfg(feature = "full-scanners")]
pub(crate) fn discover_host_vhdx_and_largest_wsl(
    localapp: &str,
) -> (Vec<Value>, Option<(PathBuf, f64, f64)>) {
    let mut seen = FastHashSet::default();
    let mut out: Vec<(u64, Value)> = Vec::new();
    let mut best_wsl: Option<(PathBuf, u64, u64)> = None;
    let mut inspect_file = |kind: &str, p: PathBuf, track_best_wsl: bool| {
        if !p.is_file() {
            return;
        }
        let key = p.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let log_b = p.metadata().map(|m| m.len()).unwrap_or(0);
        let phy_b = get_physical_file_size(&p).unwrap_or(log_b);
        if track_best_wsl && best_wsl.as_ref().is_none_or(|b| log_b > b.1) {
            best_wsl = Some((p.clone(), log_b, phy_b));
        }
        let log_gb = round_n(log_b as f64 / 1_073_741_824.0, 2);
        let phy_gb = round_n(phy_b as f64 / 1_073_741_824.0, 2);
        out.push((
            phy_b,
            json!({
                "kind": kind,
                "path": p.display().to_string(),
                "logicalGb": log_gb,
                "physicalGb": phy_gb,
                "isSparse": phy_b < ((log_b as f64 * 0.96) as u64),
            }),
        ));
    };

    let base = Path::new(localapp);
    for (kind, rel) in [
        ("docker_desktop_data", r"Docker\wsl\disk\docker_data.vhdx"),
        ("docker_wsl_data", r"Docker\wsl\data\ext4.vhdx"),
    ] {
        inspect_file(kind, base.join(rel), false);
    }
    for vhdx in maint_win32::list_wsl_distro_vhdx_paths() {
        inspect_file("wsl_lxss", vhdx, true);
    }
    for (kind, sub, depth, track_best) in [
        ("wsl2", "wsl", 3usize, true),
        ("wsl_store_pkg", "Packages", 3usize, true),
    ] {
        let root = base.join(sub);
        if root.is_dir() {
            let out_files = std::sync::Mutex::new(Vec::new());
            walk_kernel_tree_dyn(
                &root,
                KernelDirScanOpts {
                    max_depth: Some(depth.saturating_sub(1)),
                    ..Default::default()
                },
                1,
                false,
                &|_| true,
                &|entry| {
                    if entry.name_eq_ascii_icase("ext4.vhdx") {
                        use std::os::windows::ffi::OsStringExt;
                        let nm = std::ffi::OsString::from_wide(entry.name_u16);
                        if let Ok(mut g) = out_files.lock() {
                            g.push(entry.parent_dir.join(nm));
                        }
                    }
                },
            );
            if let Ok(files) = out_files.into_inner() {
                for p in files {
                    inspect_file(kind, p, track_best);
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    let largest_wsl = best_wsl.map(|(p, l, ph)| {
        (
            p,
            round_n(l as f64 / 1_073_741_824.0, 2),
            round_n(ph as f64 / 1_073_741_824.0, 2),
        )
    });
    (out.into_iter().map(|(_, v)| v).collect(), largest_wsl)
}

#[cfg(test)]
static EMPTY_CUSTOM_FAMILIES: BTreeMap<String, String> = BTreeMap::new();

/// Unified runtime process-family normalization shared across `audit` and `governor`,
/// checking `custom` (`Policy.process_families`) before the built-in mapping.
#[must_use]
pub fn classify_process_family_with<'a>(
    raw_name: &'a str,
    custom: &'a BTreeMap<String, String>,
) -> &'a str {
    let base = raw_name.strip_suffix(".exe").unwrap_or(raw_name);
    let mut stack_buf = [0u8; 64];
    let mut heap_low: Option<String> = None;
    let low_str: &str = if base.len() <= stack_buf.len() {
        for (dst, &src) in stack_buf.iter_mut().zip(base.as_bytes().iter()) {
            *dst = src.to_ascii_lowercase();
        }
        std::str::from_utf8(&stack_buf[..base.len()]).unwrap_or("")
    } else {
        heap_low.insert(base.to_ascii_lowercase()).as_str()
    };

    if !custom.is_empty() {
        if let Some(mapped) = custom.get(low_str).or_else(|| custom.get(raw_name)) {
            if !mapped.trim().is_empty() {
                return mapped.trim();
            }
        }
        if let Some((_, mapped)) = custom.iter().find(|(k, v)| {
            !v.trim().is_empty() && k.trim().trim_end_matches(".exe").eq_ignore_ascii_case(base)
        }) {
            return mapped.trim();
        }
    }
    match low_str {
        "code" => "Code",
        "cursor" => "Cursor",
        "windsurf" => "Windsurf",
        "claude" => "Claude",
        "vmmem" | "vmmemwsl" => "WSL2",
        "docker" | "dockerd" | "com.docker.backend" | "com.docker.build" => "Docker",
        "podman" | "podman-machine" => "Podman",
        "rust-analyzer" | "rust-analyzer-proc-macro-srv" | "cargo" | "rustc" | "sccache" => {
            "RustToolchain"
        }
        "ollama" | "llama-server" => "LocalLLM",
        _ => base,
    }
}

/// Shared guard recognizing live Rust-analyzer `proc-macro-srv*` temporary folders.
#[must_use]
pub fn is_proc_macro_temp_dir(name: &str, is_dir: bool) -> bool {
    is_dir
        && name
            .as_bytes()
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"proc-macro-srv"))
}

/// Parse external local inference `/health` metrics across snake_case and camelCase schemas.
pub(crate) fn parse_inference_health_metrics(hv: &Value) -> (u64, usize, f64, f64) {
    // INTEROP_EXTERNAL: external local inference server /health payload accepts snake_case and camelCase keys.
    let active_req = hv
        .get("active_requests")
        .or_else(|| hv.get("activeRequests"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // INTEROP_EXTERNAL: external inference server loaded model list.
    let loaded_cnt = hv
        .get("loaded_models")
        .or_else(|| hv.get("loadedModels"))
        .and_then(Value::as_array)
        .map_or_else(
            || {
                let emb = hv
                    .get("embed_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let rnk = hv
                    .get("rerank_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                usize::from(emb) + usize::from(rnk)
            },
            Vec::len,
        );
    // INTEROP_EXTERNAL: external inference server idle duration.
    let idle_sec = hv
        .get("idle_sec")
        .or_else(|| hv.get("idleSec"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    // INTEROP_EXTERNAL: external inference server VRAM allocation metric.
    let vram_mb = hv
        .get("vram_allocated_mb")
        .or_else(|| hv.get("vramMb"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    (active_req, loaded_cnt, idle_sec, vram_mb)
}

pub(crate) struct BootSnapshotInput<'a> {
    pub policy: &'a Policy,
    pub procs: &'a ProcessTableSoA,
    pub os_mem: &'a OsMemoryQuick,
    pub mc_delta: &'a MemCacheDelta,
    pub boot_utc: DateTime<Utc>,
    pub now_iso: &'a str,
    pub uptime_hours: f64,
    pub pagefile_used_mb: u64,
    pub pagefile_peak_mb: u64,
    pub hiberboot: u32,
    pub sysmain: &'a str,
    pub cpu_pct: Option<f64>,
    pub boot_win_max_min: f64,
}

fn summarize_phase_families(
    map: FastHashMap<String, (usize, f64, f64, f64, u32)>,
    phase: &str,
) -> Vec<Value> {
    let mut out: Vec<Value> = map
        .into_iter()
        .map(|(family, (cnt, priv_mb, ws_mb, max_off, handles))| {
            json!({
                "family": family,
                "phase": phase,
                "cnt": cnt,
                "privMb": round_n(priv_mb, 1),
                "wsMb": round_n(ws_mb, 1),
                "maxOffMin": round_n(max_off, 2),
                "handles": handles,
            })
        })
        .collect();
    maint_core::sort_by_f64_key(&mut out, true, |v| {
        v.get("privMb").and_then(Value::as_f64).unwrap_or(0.0)
    });
    out.truncate(5);
    out
}

/// Shared boot-window telemetry & startup-spike snapshot builder used by both `audit` and `governor`.
#[must_use]
pub(crate) fn build_boot_snapshot_payload(inp: &BootSnapshotInput<'_>) -> Value {
    let core_win = or_pos_f64(inp.policy.thresholds.m6_core_window_minutes, 1.5);
    let boot_win = or_pos_f64(inp.policy.thresholds.m6_boot_window_minutes, 5.0);
    let startup_win = inp.boot_win_max_min.max(boot_win);

    let mut comp_mb = 0.0_f64;
    let mut core_priv = 0.0_f64;
    let mut early_priv = 0.0_f64;
    let mut boot_ws = 0.0_f64;
    let mut boot_cnt = 0usize;
    let mut core_fams: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let mut early_fams: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let mut offenders: Vec<(f64, String)> = Vec::new();

    for i in 0..inp.procs.len() {
        let name = inp.procs.names[i].as_str();
        let name_lower = inp.procs.names_lower[i].as_str();
        let ws_mb = f64::from(inp.procs.working_set_kb[i]) / 1024.0;
        let priv_mb = f64::from(inp.procs.private_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(inp.procs.peak_ws_kb[i]) / 1024.0;
        let create_ft = inp.procs.create_filetime_100ns[i];
        let handles = inp.procs.handle_counts[i];
        let pid = inp.procs.pids[i];

        if name_lower.starts_with("memory compression") {
            comp_mb = round_n(ws_mb, 1);
        }
        if create_ft == 0 {
            continue;
        }
        let dt = filetime_to_datetime_utc(create_ft);
        let off_min = (dt - inp.boot_utc).num_seconds() as f64 / 60.0;
        if !(-1.0..=startup_win).contains(&off_min) {
            continue;
        }
        let fam = classify_process_family_with(name, &inp.policy.process_families).to_owned();
        if off_min <= boot_win {
            boot_cnt += 1;
            boot_ws += ws_mb;
            let target_map = if off_min <= core_win {
                core_priv += priv_mb;
                &mut core_fams
            } else {
                early_priv += priv_mb;
                &mut early_fams
            };
            let ent = target_map.entry(fam).or_insert((0, 0.0, 0.0, off_min, 0));
            ent.0 += 1;
            ent.1 += priv_mb;
            ent.2 += ws_mb;
            ent.3 = ent.3.max(off_min);
            ent.4 = ent.4.saturating_add(handles);
        }
        if pid > 4 && peak_ws_mb.max(priv_mb) >= 120.0 {
            let off_sec = (dt - inp.boot_utc).num_seconds().max(0);
            let peak_m = round_n(peak_ws_mb.max(priv_mb), 1);
            let label = format!(
                "{}#{}({}s):{}M",
                name.trim_end_matches(".exe"),
                pid,
                off_sec,
                peak_m.round() as u64
            );
            offenders.push((peak_m, label));
        }
    }

    maint_core::sort_by_f64_key(&mut offenders, true, |x| x.0);
    offenders.truncate(6);
    let startup_offenders: Vec<String> = offenders.into_iter().map(|(_, s)| s).collect();

    let core_boot_gb = round_n(core_priv / 1024.0, 2);
    let early_app_gb = round_n(early_priv / 1024.0, 2);
    let boot_win_priv_gb = round_n(core_boot_gb + early_app_gb, 2);

    json!({
        "bootTimeUtc": inp.boot_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "capturedAt": inp.now_iso,
        "uptimeHours": round_n(inp.uptime_hours, 2),
        "usedGb": inp.os_mem.used_gb,
        "availableGb": inp.os_mem.available_gb,
        "freeZeroGb": inp.mc_delta.free_zero_gb,
        "standbyGb": inp.mc_delta.standby_gb,
        "standbyCoreMb": inp.mc_delta.standby_core_mb,
        "modifiedMb": inp.mc_delta.modified_mb,
        "sysCacheMb": inp.mc_delta.sys_cache_mb,
        "compressedMb": comp_mb,
        "commitPct": inp.os_mem.commit_pct,
        "commitPeakGb": inp.os_mem.commit_peak_gb,
        "nonPagedGb": inp.os_mem.non_paged_gb,
        "pagedGb": inp.os_mem.paged_gb,
        "pagefileUsedMb": inp.pagefile_used_mb,
        "pagefilePeakMb": inp.pagefile_peak_mb,
        "hiberbootEnabled": inp.hiberboot,
        "sysMainState": inp.sysmain,
        "processCount": inp.os_mem.process_count,
        "handleCount": inp.os_mem.handle_count,
        "threadCount": inp.os_mem.thread_count,
        "bootWinProcs": boot_cnt,
        "bootWinWsGb": round_n(boot_ws / 1024.0, 2),
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": boot_win_priv_gb,
        "coreTopFamilies": summarize_phase_families(core_fams, "core"),
        "earlyTopFamilies": summarize_phase_families(early_fams, "early"),
        "peakUsedGb": inp.os_mem.used_gb,
        "peakCommitPct": inp.os_mem.commit_pct,
        "peakCompressedMb": comp_mb,
        "peakBootCpuPct": inp.cpu_pct,
        "peakHandleCount": inp.os_mem.handle_count,
        "startupOffenders": startup_offenders,
        "bootSamplesCount": 1u64,
    })
}

/// Outcome of probing a configured inference health endpoint.
pub enum InferenceProbeError {
    /// Loopback port not listening or transport timed out / refused.
    Unreachable,
    /// Endpoint returned a non-2xx HTTP status code.
    HttpStatus(u32),
    /// Endpoint responded 2xx but payload was not valid JSON.
    InvalidJson,
}

/// Normalize configured inference endpoint URL (strip trailing `/` and `/health`), returning `None` when unconfigured.
#[must_use]
pub fn resolve_inference_base_url(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let base = if lower.ends_with("/health") {
        &trimmed[..trimmed.len() - 7]
    } else {
        trimmed
    };
    let clean = base.trim_end_matches('/');
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// Probe `<base_url>/health` after fast loopback port pre-check to avoid Windows ~2s TCP SYN stall on closed localhost ports.
pub fn probe_inference_health(
    base_url: &str,
    timeout_ms: i32,
) -> std::result::Result<Value, InferenceProbeError> {
    let health_url = format!("{base_url}/health");
    if !is_loopback_http_reachable(&health_url) {
        return Err(InferenceProbeError::Unreachable);
    }
    let resp = winhttp_request("GET", &health_url, None, None, timeout_ms)
        .map_err(|_| InferenceProbeError::Unreachable)?;
    if !(200..300).contains(&resp.status) {
        return Err(InferenceProbeError::HttpStatus(resp.status));
    }
    serde_json::from_slice::<Value>(&resp.body).map_err(|_| InferenceProbeError::InvalidJson)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomMeasureExecOutcome {
    pub id: String,
    pub label: String,
    pub zone_id: String,
    pub phase: String,
    pub status: String,
    pub exit_ok: bool,
    pub output_excerpt: String,
}

/// Safely execute enabled `policy.custom_measures` for `phase` (`probe`, `clean`, or `autogc`)
/// directly via `Command` (no shell wrapper), honoring dry-run & approval gates.
#[must_use]
pub fn execute_custom_measures_for_phase(
    policy: &Policy,
    phase: &str,
    dry_run: bool,
    approve: bool,
) -> Vec<CustomMeasureExecOutcome> {
    let mut out = Vec::new();
    for spec in &policy.custom_measures {
        if !spec.enabled || !spec.phase.trim().eq_ignore_ascii_case(phase) {
            continue;
        }
        if !dry_run && phase != "probe" && spec.requires_approve && !approve {
            out.push(CustomMeasureExecOutcome {
                id: spec.id.clone(),
                label: spec.label.clone(),
                zone_id: spec.zone_id.clone(),
                phase: phase.to_owned(),
                status: "SKIPPED_NEEDS_APPROVE".to_owned(),
                exit_ok: false,
                output_excerpt: "requires explicit --approve / approve=true".to_owned(),
            });
            continue;
        }
        let raw_args: Vec<String> = if dry_run && !spec.dry_run_args.is_empty() {
            spec.dry_run_args
                .iter()
                .map(|a| expand_env_vars(a))
                .collect()
        } else if dry_run && phase != "probe" {
            out.push(CustomMeasureExecOutcome {
                id: spec.id.clone(),
                label: spec.label.clone(),
                zone_id: spec.zone_id.clone(),
                phase: phase.to_owned(),
                status: "DRYRUN".to_owned(),
                exit_ok: true,
                output_excerpt: format!("would run `{}`", spec.executable),
            });
            continue;
        } else {
            spec.args.iter().map(|a| expand_env_vars(a)).collect()
        };
        let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
        let exe_expanded = expand_env_vars(spec.executable.trim());
        let cwd_buf = (!spec.working_dir.trim().is_empty())
            .then(|| PathBuf::from(expand_env_vars(spec.working_dir.trim())))
            .filter(|p| p.is_dir());
        let timeout = std::time::Duration::from_secs(spec.timeout_sec.clamp(1, 120));
        match run_command_capture_in_cwd_bounded(
            &exe_expanded,
            &arg_refs,
            cwd_buf.as_deref(),
            None,
            timeout,
        ) {
            Some((ok, bytes)) => {
                let text = String::from_utf8_lossy(&bytes);
                let excerpt: String = text.trim().chars().take(240).collect();
                out.push(CustomMeasureExecOutcome {
                    id: spec.id.clone(),
                    label: spec.label.clone(),
                    zone_id: spec.zone_id.clone(),
                    phase: phase.to_owned(),
                    status: if dry_run {
                        "DRYRUN_OK".to_owned()
                    } else if ok {
                        "EXECUTED".to_owned()
                    } else {
                        "FAILED".to_owned()
                    },
                    exit_ok: ok,
                    output_excerpt: excerpt,
                });
            }
            None => {
                out.push(CustomMeasureExecOutcome {
                    id: spec.id.clone(),
                    label: spec.label.clone(),
                    zone_id: spec.zone_id.clone(),
                    phase: phase.to_owned(),
                    status: "SKIPPED_NOT_FOUND_OR_TIMEOUT".to_owned(),
                    exit_ok: false,
                    output_excerpt: format!("executable `{exe_expanded}` unavailable or timed out"),
                });
            }
        }
    }
    out
}

/// Evaluate Dev Drive watermark level against configured `gb` or volume-`pct` thresholds.
#[must_use]
pub fn evaluate_dev_watermark(
    dev_free_gb: Option<f64>,
    dev_size_gb: Option<f64>,
    cfg: &AutoGcCfg,
) -> &'static str {
    let Some(free_gb) = dev_free_gb else {
        return "GREEN";
    };
    if cfg.normalized_watermark_mode() == "pct" {
        if let Some(size_gb) = dev_size_gb.filter(|&s| s > 0.0) {
            let free_pct = (free_gb / size_gb) * 100.0;
            let red_pct = cfg.resolved_watermark_red_pct();
            let yellow_pct = cfg.resolved_watermark_yellow_pct().max(red_pct);
            return if free_pct < red_pct {
                "RED"
            } else if free_pct < yellow_pct {
                "YELLOW"
            } else {
                "GREEN"
            };
        }
    }
    let red = cfg.resolved_watermark_red_gb();
    let yellow = cfg.resolved_watermark_yellow_gb().max(red);
    if free_gb < red {
        "RED"
    } else if free_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    }
}

/// Evaluate watched non-system data drives (`watched_data_drives`, e.g. `D:`) returning `(min_free_gb, watermark)`.
#[must_use]
pub fn evaluate_watched_data_drives(
    vols: &[maint_win32::filesystem_ntfs::VolumeSpaceInfo],
    cfg: &AutoGcCfg,
) -> (Option<f64>, &'static str) {
    let drives = cfg.resolved_watched_data_drives();
    if drives.is_empty() {
        return (None, "GREEN");
    }
    let mut min_free: Option<f64> = None;
    for drv in drives {
        let free_opt = vols
            .iter()
            .find(|v| {
                v.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&drv)
            })
            .map(|v| v.free_gb)
            .or_else(|| maint_win32::filesystem_ntfs::query_drive_free_gb(&drv));
        if let Some(fg) = free_opt {
            min_free = Some(min_free.map_or(fg, |cur| cur.min(fg)));
        }
    }
    let Some(min_gb) = min_free else {
        return (None, "GREEN");
    };
    let red = cfg.resolved_data_drive_red_gb();
    let yellow = cfg.resolved_data_drive_yellow_gb().max(red);
    let wm = if min_gb < red {
        "RED"
    } else if min_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    };
    (Some(round_n(min_gb, 2)), wm)
}

#[cfg(test)]
mod tests {
    use super::{classify_process_family_with, EMPTY_CUSTOM_FAMILIES};
    use std::collections::BTreeMap;

    fn classify_process_family(raw_name: &str) -> &str {
        classify_process_family_with(raw_name, &EMPTY_CUSTOM_FAMILIES)
    }

    #[test]
    fn classify_process_family_normalizes_general_dev_runtimes() {
        assert_eq!(classify_process_family("Code.exe"), "Code");
        assert_eq!(classify_process_family("vmmemWSL"), "WSL2");
        assert_eq!(classify_process_family("com.docker.backend.exe"), "Docker");
        assert_eq!(classify_process_family("Cursor.exe"), "Cursor");
        assert_eq!(
            classify_process_family("rust-analyzer.exe"),
            "RustToolchain"
        );
        assert_eq!(classify_process_family("ollama.exe"), "LocalLLM");
        assert_eq!(classify_process_family("chrome.exe"), "chrome");
    }

    #[test]
    fn classify_process_family_with_honors_custom_map_case_insensitively() {
        let mut custom = BTreeMap::new();
        custom.insert("my-agent.exe".to_owned(), "CustomAgent".to_owned());
        custom.insert("chrome".to_owned(), "BrowserPool".to_owned());
        assert_eq!(
            classify_process_family_with("MY-AGENT.exe", &custom),
            "CustomAgent"
        );
        assert_eq!(
            classify_process_family_with("chrome.exe", &custom),
            "BrowserPool"
        );
        assert_eq!(
            classify_process_family_with("ollama.exe", &custom),
            "LocalLLM"
        );
    }

    #[test]
    fn audit_finding_soa_sum_matches_row_iteration() {
        let rows = vec![
            super::AuditFinding {
                id: "A1".to_owned(),
                name: "temp".to_owned(),
                path: r"C:\Temp".to_owned(),
                bytes: 1_000_000,
                gb: 0.0,
                mb: 1.0,
                approval: "safe".to_owned(),
                elevate: false,
                cleanable: true,
                running_lock: false,
                note: String::new(),
            },
            super::AuditFinding {
                id: "A2".to_owned(),
                name: "locked".to_owned(),
                path: r"C:\Busy".to_owned(),
                bytes: 5_000_000,
                gb: 0.0,
                mb: 5.0,
                approval: "locked".to_owned(),
                elevate: true,
                cleanable: false,
                running_lock: true,
                note: String::new(),
            },
        ];
        let soa = super::AuditFindingTableSoA::from_findings(&rows);
        assert_eq!(soa.len(), 2);
        assert!(!soa.is_empty());
        assert_eq!(soa.sum_cleanable_bytes(), 1_000_000);
    }
}
