use chrono::Utc;
use maint_analytics::gc::{
    build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent, GcLedgerItem,
};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::discovery::resolve_maint_home;
use maint_core::error::{MaintError, Result};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::os_env::{decode_win_cli_bytes, is_current_process_admin, write_maint_event};
use maint_win32::doh::apply_proxy_hardening;
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, get_physical_file_size, query_drive_free_gb, remove_tree_safe};
use maint_win32::memory_pdh::{round_n, snapshot_processes, terminate_process_pid};
use maint_win32::sys_info::{query_defender_telemetry, shell_execute_elevated};
use maint_win32::win_tasks::{
    delete_scheduled_task, run_scheduled_task, set_scheduled_task_enabled, stop_scheduled_task,
};
use maint_win32::wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_volumes_devdrive_info,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SyncPair {
    pub src: String,
    pub dst: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UacPlan {
    pub schema: u32,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "mainDir")]
    pub main_dir: String,
    #[serde(rename = "sysTemp")]
    pub sys_temp: bool,
    #[serde(rename = "winUpdate")]
    pub win_update: bool,
    #[serde(rename = "nvidiaCache")]
    pub nvidia_cache: bool,
    #[serde(rename = "removeTasks")]
    pub remove_tasks: Vec<String>,
    #[serde(rename = "disableTasks")]
    pub disable_tasks: Vec<String>,
    #[serde(rename = "uninstallMsiCodes")]
    pub uninstall_msi_codes: Vec<String>,
    #[serde(rename = "pruneDeadHklm")]
    pub prune_dead_hklm: Vec<String>,
    #[serde(rename = "vssCheck")]
    pub vss_check: bool,
    #[serde(rename = "optimizeDevDriveDefender")]
    pub optimize_dev_drive_defender: bool,
    #[serde(rename = "extraExclusions")]
    pub extra_exclusions: Vec<String>,
    #[serde(rename = "tuneMemoryAgent")]
    pub tune_memory_agent: bool,
    #[serde(rename = "systemHygiene")]
    pub system_hygiene: bool,
    #[serde(rename = "vhdxPaths")]
    pub vhdx_paths: Vec<String>,
    #[serde(rename = "proxyHardening")]
    pub proxy_hardening: bool,
    #[serde(rename = "syncPairs")]
    pub sync_pairs: Vec<SyncPair>,
    #[serde(rename = "restartDaemons")]
    pub restart_daemons: bool,
    #[serde(rename = "manualLogNote")]
    pub manual_log_note: Option<String>,
    #[serde(rename = "gitCommits")]
    pub git_commits: Vec<GitCommitSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GitCommitSpec {
    #[serde(rename = "repoDir")]
    pub repo_dir: String,
    pub message: String,
    pub add_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UacDoneReport {
    pub ok: bool,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub executed: Vec<String>,
    pub errors: Vec<String>,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
    #[serde(rename = "finishedAt")]
    pub finished_at: String,
}

fn is_valid_msi_guid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    let inner = &b[1..37];
    inner.iter().enumerate().all(|(i, &ch)| match i {
        8 | 13 | 18 | 23 => ch == b'-',
        _ => ch.is_ascii_hexdigit(),
    })
}

fn is_safe_task_name(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 200
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | '-' | '_' | '.' | ' '))
}

fn is_safe_defender_exclusion(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() >= 4
        && s.len() <= 260
        && !s.contains(['\'', '"', '`', ';', '|', '&', '$', '\r', '\n', '*', '?'])
        && !matches!(s.trim_end_matches(['\\', '/']).len(), 0..=2)
}

fn is_allowed_git_repo(repo_dir: &Path, main_dir: &Path, policy: &Policy) -> bool {
    let norm_target = maint_core::config::normalize_win_path(repo_dir).to_ascii_lowercase();
    if norm_target.is_empty() {
        return false;
    }
    let norm_main = maint_core::config::normalize_win_path(main_dir).to_ascii_lowercase();
    if norm_target == norm_main {
        return true;
    }
    for raw_root in &policy.code_roots {
        let exp = expand_env_vars(raw_root);
        let root_norm = maint_core::config::normalize_win_path(Path::new(&exp)).to_ascii_lowercase();
        if root_norm.is_empty() {
            continue;
        }
        if norm_target == root_norm || norm_target.starts_with(&format!("{root_norm}\\")) {
            return true;
        }
    }
    false
}

fn clean_tree_mb(policy: &Policy, p: &Path) -> f64 {
    if !p.is_dir() {
        return 0.0;
    }
    let before = get_dir_stats_fast(p, false).logical_bytes;
    let _ = remove_tree_safe(policy, p, true);
    let after = get_dir_stats_fast(p, false).logical_bytes;
    round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2)
}

fn sync_file_pair(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_file() {
        return Err(MaintError::IoPath {
            path: src.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "sync source missing"),
        });
    }
    if let Some(par) = dst.parent() {
        fs::create_dir_all(par)?;
    }
    let old = dst.with_extension("old-sync");
    if old.is_file() {
        let _ = fs::remove_file(&old);
    }
    let tmp = dst.with_extension("tmp-sync");
    fs::copy(src, &tmp)?;
    if dst.exists() {
        let _ = fs::remove_file(&old);
        let _ = fs::rename(dst, &old);
        if let Err(e) = fs::rename(&tmp, dst) {
            let _ = fs::rename(&old, dst);
            return Err(e.into());
        }
        let _ = fs::remove_file(&old);
    } else {
        fs::rename(&tmp, dst)?;
    }
    Ok(())
}

fn wait_stop_resident_daemons(bin_dir: &Path, sup_task: Option<&str>) {
    let mut tasks = vec![r"\PC-Maintenance-RuntimeGovernor"];
    if let Some(st) = sup_task.map(str::trim).filter(|s| !s.is_empty() && is_safe_task_name(s)) {
        tasks.insert(0, st);
    }
    for tn in tasks {
        let _ = stop_scheduled_task(tn);
    }
    for attempt in 0..30 {
        let procs = snapshot_processes(false);
        let alive: Vec<u32> = procs
            .iter()
            .filter(|p| {
                matches!(
                    p.name_lower.as_str(),
                    "maintd-sys" | "maintd-sys.exe" | "maintd-user" | "maintd-user.exe"
                )
            })
            .map(|p| p.pid)
            .collect();
        if alive.is_empty() {
            break;
        }
        if attempt == 12 {
            for pid in alive {
                let _ = terminate_process_pid(pid);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    std::thread::sleep(std::time::Duration::from_millis(250));
    if let Ok(rd) = fs::read_dir(bin_dir) {
        for ent in rd.flatten() {
            let nm = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if nm.ends_with(".old-sync") || nm.ends_with(".tmp-sync") {
                let _ = fs::remove_file(ent.path());
            }
        }
    }
}

fn ensure_start_resident_daemons(executed: &mut Vec<String>, sup_task: Option<&str>) {
    let mut tasks = vec![(r"\PC-Maintenance-RuntimeGovernor", "maintd-user")];
    if let Some(st) = sup_task.map(str::trim).filter(|s| !s.is_empty() && is_safe_task_name(s)) {
        tasks.insert(0, (st, "maintd-sys"));
    }
    for (tn, stem) in tasks {
        let mut alive = false;
        for try_idx in 0..3 {
            let _ = run_scheduled_task(tn);
            for _ in 0..8 {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if snapshot_processes(false)
                    .iter()
                    .any(|p| p.name_lower.trim_end_matches(".exe") == stem)
                {
                    alive = true;
                    break;
                }
            }
            if alive {
                break;
            }
            if try_idx < 2 {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
        executed.push(format!("RestartDaemon:{tn}={alive}"));
    }
}

/// Execute allowlisted elevated plan (`maint.exe uac-worker --plan <json>`). Requires Administrator token.
#[allow(clippy::too_many_lines)]
pub fn run_uac_worker(plan_path: &Path) -> Result<UacDoneReport> {
    if !is_current_process_admin() {
        return Err(MaintError::Win32 {
            api: "CheckTokenMembership",
            code: 5,
            detail: "uac-worker requires Administrator token".to_owned(),
        });
    }
    let raw = fs::read_to_string(plan_path)?;
    let plan: UacPlan = serde_json::from_str(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))?;
    let main_dir = if plan.main_dir.trim().is_empty() {
        resolve_maint_home(None, std::env::current_exe().ok().as_deref()).main_dir
    } else {
        PathBuf::from(&plan.main_dir)
    };
    let policy = Policy::load_from_main_dir(&main_dir)?;
    let out_dir = policy.resolved_output_dir();
    let op_id = if plan.op_id.trim().is_empty() {
        new_op_id("uac")
    } else {
        plan.op_id.clone()
    };

    let sys_drv = policy.resolved_system_drive();
    let sys_key = sys_drv.trim_end_matches(':').to_owned();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let c_before = query_drive_free_gb(&sys_drv);
    let r_before = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let mut executed = Vec::new();
    let mut errors = Vec::new();
    let mut tot_mb = 0.0_f64;
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut items: Vec<GcLedgerItem> = Vec::new();

    let mut rec_reclaim = |id: &str, cat: &str, path: &Path, mb: f64| {
        if mb >= 0.05 {
            tot_mb += mb;
            *by_drive.entry(sys_key.clone()).or_insert(0.0) += mb;
            *by_cat.entry(cat.to_owned()).or_insert(0.0) += mb;
            items.push(GcLedgerItem {
                id: id.to_owned(),
                cat: cat.to_owned(),
                drive: sys_key.clone(),
                mb,
                target: path.display().to_string(),
            });
        }
    };

    if plan.sys_temp {
        let stp = Path::new(r"C:\Windows\Temp");
        let mb = clean_tree_mb(&policy, stp);
        rec_reclaim("A1-SYS", "System Temp", stp, mb);
        executed.push(format!("SysTemp:{mb}MB"));
    }

    if plan.win_update {
        let wud = Path::new(r"C:\Windows\SoftwareDistribution\Download");
        let mb = clean_tree_mb(&policy, wud);
        rec_reclaim("A8-WUD", "Windows Update", wud, mb);
        executed.push(format!("WinUpdate:{mb}MB"));
    }

    if plan.nvidia_cache {
        let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        for p in [
            Path::new(&localapp).join(r"NVIDIA\DXCache"),
            Path::new(&appdata).join(r"NVIDIA\ComputeCache"),
        ] {
            let mb = clean_tree_mb(&policy, &p);
            rec_reclaim("A2-NV", "NVIDIA Cache", &p, mb);
            executed.push(format!("NvidiaCache:{mb}MB"));
        }
    }

    for tn in &plan.disable_tasks {
        if is_safe_task_name(tn) {
            let ok = set_scheduled_task_enabled(tn.trim(), false).is_ok();
            executed.push(format!("DisableTask:{tn}={ok}"));
        } else {
            errors.push(format!("Rejected unsafe task name: {tn}"));
        }
    }

    for tn in &plan.remove_tasks {
        if is_safe_task_name(tn) {
            let ok = delete_scheduled_task(tn.trim()).is_ok();
            executed.push(format!("RemoveTask:{tn}={ok}"));
        } else {
            errors.push(format!("Rejected unsafe task name: {tn}"));
        }
    }

    for code in &plan.uninstall_msi_codes {
        if is_valid_msi_guid(code) {
            let ok = Command::new("msiexec.exe")
                .args(["/x", code.trim(), "/qn", "/norestart"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            executed.push(format!("UninstallMsi:{code}={ok}"));
        } else {
            errors.push(format!("Invalid MSI GUID: {code}"));
        }
    }

    if !plan.prune_dead_hklm.is_empty() {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for sub in &plan.prune_dead_hklm {
            if sub.starts_with(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\")
                || sub.starts_with(
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\",
                )
            {
                match hklm.delete_subkey_all(sub) {
                    Ok(()) => executed.push(format!("PruneDeadHklm:{sub}")),
                    Err(e) => errors.push(format!("PruneDeadHklm {sub}: {e}")),
                }
            } else {
                errors.push(format!("Disallowed HKLM uninstall path: {sub}"));
            }
        }
    }

    if plan.vss_check {
        let ok = Command::new("vssadmin.exe")
            .args(["list", "shadowstorage"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            executed.push("VssCheck:ok".to_owned());
        } else {
            errors.push("VssCheck failed".to_owned());
        }
    }

    let snap_path = out_dir.join(r"reports\elevated-system-snapshot.json");
    let mut snap_obj = fs::read_to_string(&snap_path)
        .ok()
        .and_then(|raw| {
            serde_json::from_str::<serde_json::Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
                .ok()
        })
        .unwrap_or_else(|| json!({ "schema": 1 }));
    let mut snap_touched = false;

    if plan.optimize_dev_drive_defender || !plan.extra_exclusions.is_empty() {
        let mut excls: Vec<String> = Vec::new();
        for raw_ex in &policy.system_tuning.defender_dev_exclusions {
            let ex = expand_env_vars(raw_ex);
            if is_safe_defender_exclusion(&ex) && !excls.contains(&ex) {
                excls.push(ex);
            }
        }
        for x in &plan.extra_exclusions {
            let ex = expand_env_vars(x);
            if !is_safe_defender_exclusion(&ex) {
                errors.push(format!("Rejected unsafe Defender exclusion: {x}"));
            } else if !excls.contains(&ex) {
                excls.push(ex);
            }
        }
        if !excls.is_empty() {
            let factor = policy.system_tuning.defender_scan_cpu_factor.clamp(10, 50) as u8;
            if let Err(e) = configure_defender_exclusions_and_cpu(&excls, factor) {
                errors.push(format!("Defender preference update failed: {e}"));
            }
        }
        let mut dev_drives = serde_json::Map::new();
        for v in query_volumes_devdrive_info() {
            dev_drives.insert(
                v.drive_letter.clone(),
                json!({
                    "filesystem": v.filesystem,
                    "fileSystemType": v.file_system_type,
                    "volumeFlags": v.volume_flags,
                    "healthStatus": v.health_status,
                    "isDevDrive": v.is_dev_drive,
                }),
            );
        }
        let def = query_defender_telemetry();
        if let Some(m) = snap_obj.as_object_mut() {
            m.insert("schema".to_owned(), json!(1));
            m.insert(
                "ts".to_owned(),
                json!(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            );
            m.insert(
                "devDrives".to_owned(),
                serde_json::Value::Object(dev_drives),
            );
            m.insert(
                "defender".to_owned(),
                json!({
                    "rtpEnabled": def.rtp_enabled,
                    "devDriveProtection": def.dev_drive_protection,
                    "scanAvgCpuLoadFactor": def.scan_avg_cpu_factor,
                    "exclusionPathCount": def.exclusion_paths_count,
                    "addedThisRun": excls,
                }),
            );
        }
        snap_touched = true;
        executed.push(format!("OptimizeDevDriveDefender:count={}", excls.len()));
    }

    if plan.tune_memory_agent || plan.system_hygiene {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut mm_reg_val = serde_json::Value::Null;
        match hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(mm) => {
                let dpe = u32::from(policy.system_tuning.disable_paging_executive);
                if let Err(e) = mm.set_value("DisablePagingExecutive", &dpe) {
                    errors.push(format!("Set DisablePagingExecutive: {e}"));
                }
                if let Err(e) = mm.set_value("LargeSystemCache", &0u32) {
                    errors.push(format!("Set LargeSystemCache: {e}"));
                }
                mm_reg_val = json!({
                    "disablePagingExecutive": mm.get_value::<u32, _>("DisablePagingExecutive").ok(),
                    "largeSystemCache": mm.get_value::<u32, _>("LargeSystemCache").ok(),
                    "clearPageFileAtShutdown": mm.get_value::<u32, _>("ClearPageFileAtShutdown").ok(),
                    "pagingFiles": mm.get_value::<Vec<String>, _>("PagingFiles").unwrap_or_default(),
                });
            }
            Err(e) => errors.push(format!("Open Memory Management registry failed: {e}")),
        }
        match hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(pwr) => {
                if let Err(e) = pwr.set_value("HiberbootEnabled", &0u32) {
                    errors.push(format!("Set HiberbootEnabled: {e}"));
                }
            }
            Err(e) => errors.push(format!("Open Power registry failed: {e}")),
        }
        if plan.tune_memory_agent {
            let mm_agent_val = query_mmagent_status();
            if let Some(m) = snap_obj.as_object_mut() {
                m.insert("schema".to_owned(), json!(1));
                m.insert(
                    "ts".to_owned(),
                    json!(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                );
                if let Some(ma) = mm_agent_val {
                    m.insert(
                        "mmAgent".to_owned(),
                        json!({
                            "memoryCompression": ma.memory_compression,
                            "pageCombining": ma.page_combining,
                            "applicationLaunchPrefetching": ma.application_launch_prefetching,
                            "operationAPI": ma.operation_api,
                            "maxOperationAPIFiles": ma.max_operation_api_files,
                        }),
                    );
                }
                if !mm_reg_val.is_null() {
                    m.insert("mmReg".to_owned(), mm_reg_val);
                }
            }
            snap_touched = true;
        }
        executed.push("TuneMemoryAgent+SystemHygiene:ok".to_owned());
    }
    if snap_touched {
        let mut s = serde_json::to_string_pretty(&snap_obj)?;
        s.push('\n');
        let _ = write_atomic_utf8(&snap_path, &s);
    }

    for raw_v in &plan.vhdx_paths {
        let vp = PathBuf::from(expand_env_vars(raw_v));
        if vp.is_file()
            && vp
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
        {
            match Command::new("wsl.exe")
                .arg("--shutdown")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(o) => errors.push(format!(
                    "wsl --shutdown failed: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                )),
                Err(e) => errors.push(format!("wsl --shutdown spawn failed: {e}")),
            }
            let before_b = get_physical_file_size(&vp).unwrap_or(0);
            let script = format!(
                "select vdisk file=\"{}\"\nattach vdisk readonly\ncompact vdisk\ndetach vdisk\n",
                vp.display()
            );
            let tmp_s = out_dir.join("logs").join("diskpart-compact.txt");
            if let Err(e) = write_atomic_utf8(&tmp_s, &script) {
                errors.push(format!("Write diskpart script failed: {e}"));
            } else {
                match Command::new("diskpart.exe")
                    .args(["/s", &tmp_s.to_string_lossy()])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => errors.push(format!(
                        "diskpart compact failed: {}",
                        decode_win_cli_bytes(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("diskpart spawn failed: {e}")),
                }
                let _ = fs::remove_file(&tmp_s);
            }
            let after_b = get_physical_file_size(&vp).unwrap_or(before_b);
            let mb = round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 2);
            rec_reclaim("M2-VHDX", "WSL VHDX Compact", &vp, mb);
            executed.push(format!("VhdxCompact:{mb}MB"));
        }
    }

    if plan.proxy_hardening {
        match apply_proxy_hardening() {
            Ok(msgs) => executed.push(format!("ProxyHardening:{}", msgs.join(","))),
            Err(e) => errors.push(format!("ProxyHardening failed: {e}")),
        }
    }

    let sup_task_opt = policy
        .network_profile
        .enabled
        .then_some(policy.network_profile.supervisor_task_name.as_str());
    if plan.restart_daemons {
        wait_stop_resident_daemons(&main_dir.join("bin"), sup_task_opt);
    }

    for sp in &plan.sync_pairs {
        let src = PathBuf::from(expand_env_vars(&sp.src));
        let dst = PathBuf::from(expand_env_vars(&sp.dst));
        match sync_file_pair(&src, &dst) {
            Ok(()) => executed.push(format!("Sync:{}->{}", src.display(), dst.display())),
            Err(e) => errors.push(format!(
                "Sync failed {}->{}: {e}",
                src.display(),
                dst.display()
            )),
        }
    }

    if plan.restart_daemons {
        ensure_start_resident_daemons(&mut executed, sup_task_opt);
    }

    if let Some(ref note) = plan.manual_log_note {
        let man = PathBuf::from(expand_env_vars(&policy.manual_path));
        if man.is_file() && !note.trim().is_empty() {
            match fs::read_to_string(&man) {
                Ok(cur) => {
                    let stamp = Utc::now().format("%Y-%m-%d").to_string();
                    let updated = format!("<!-- maint-update: {stamp} {note} -->\n{cur}");
                    match write_atomic_utf8(&man, &updated) {
                        Ok(()) => executed.push("ManualLog:updated".to_owned()),
                        Err(e) => errors.push(format!("ManualLog write failed: {e}")),
                    }
                }
                Err(e) => errors.push(format!("ManualLog read failed: {e}")),
            }
        }
    }

    for gc in &plan.git_commits {
        let repo = PathBuf::from(expand_env_vars(&gc.repo_dir));
        if !is_allowed_git_repo(&repo, &main_dir, &policy) {
            errors.push(format!("Rejected disallowed git repo outside code_roots: {}", gc.repo_dir));
            continue;
        }
        let repo_str = repo.display().to_string();
        if repo.join(".git").is_dir() && !gc.message.trim().is_empty() {
            if gc.add_all {
                match Command::new("git.exe")
                    .args(["-C", &repo_str, "add", "-A"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        errors.push(format!(
                            "GitAdd {repo_str}: {}",
                            decode_win_cli_bytes(&o.stderr).trim()
                        ));
                        continue;
                    }
                    Err(e) => {
                        errors.push(format!("GitAdd {repo_str}: {e}"));
                        continue;
                    }
                }
            }
            let out = Command::new("git.exe")
                .args(["-C", &repo_str, "commit", "-m", &gc.message])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    executed.push(format!("GitCommit:{repo_str}=ok"))
                }
                Ok(o) => errors.push(format!(
                    "GitCommit {repo_str}: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                )),
                Err(e) => errors.push(format!("GitCommit {repo_str}: {e}")),
            }
        }
    }

    let c_after = query_drive_free_gb(&sys_drv);
    let r_after = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    if tot_mb >= 0.1 {
        let _ = write_maint_gc_event(
            &out_dir,
            &main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("uac|{op_id}"),
                ts: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "uac".to_owned(),
                mode: "ELEVATED".to_owned(),
                op_id: op_id.clone(),
                log_ref: r"logs\maintenance.jsonl".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                c_free_before_gb: c_before,
                c_free_after_gb: c_after,
                r_free_before_gb: r_before,
                r_free_after_gb: r_after,
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(&out_dir, &main_dir, false);
    }

    let summary_msg = format!(
        "uac-worker op={op_id} ok={} exec={} errs={} reclaimed={}MB",
        errors.is_empty(),
        executed.len(),
        errors.len(),
        round_n(tot_mb, 1)
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: &main_dir,
        component: "uac-worker",
        event: "uac_done",
        message: &summary_msg,
        level: if errors.is_empty() {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id: &op_id,
        data: None,
    });

    let done = UacDoneReport {
        ok: errors.is_empty(),
        op_id,
        executed,
        errors,
        reclaimed_mb: round_n(tot_mb, 2),
        finished_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    let done_path = plan_path.with_extension("done");
    write_atomic_utf8(&done_path, &serde_json::to_string_pretty(&done)?)?;
    Ok(done)
}

/// Launch single-UAC `maint.exe uac-worker` cleanly via `ShellExecuteExW(runas)`.
pub fn launch_uac_batch(plan_path: &Path, timeout_sec: u32) -> Result<UacDoneReport> {
    let cur_exe = std::env::current_exe()?;
    if is_current_process_admin() {
        return run_uac_worker(plan_path);
    }
    let done_path = plan_path.with_extension("done");
    let _ = fs::remove_file(&done_path);
    let args = format!("uac-worker --plan \"{}\"", plan_path.display());
    let exit = shell_execute_elevated(&cur_exe, &args, timeout_sec.saturating_mul(1000))?;
    if !done_path.is_file() {
        return Err(MaintError::Win32 {
            api: "ShellExecuteExW",
            code: exit as u32,
            detail: format!("uac-worker exited code={exit} without .done file"),
        });
    }
    let raw = fs::read_to_string(&done_path)?;
    Ok(serde_json::from_str::<UacDoneReport>(&raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_validators_block_injections() {
        assert!(is_valid_msi_guid("{12345678-1234-ABCD-EF01-1234567890AB}"));
        assert!(!is_valid_msi_guid("bad & whoami"));
        assert!(is_safe_task_name(r"\ProxyBridge-Supervisor"));
        assert!(!is_safe_task_name("task & cmd /c calc"));
        assert!(is_safe_defender_exclusion(r"R:\CODE\repo"));
        assert!(!is_safe_defender_exclusion(r"C:\"));
        assert!(!is_safe_defender_exclusion("bad';rm -rf"));

        let policy = Policy {
            code_roots: vec![r"R:\CODE".to_owned()],
            ..Default::default()
        };
        assert!(is_allowed_git_repo(
            Path::new(r"R:\CODE\pc-maintenance-rs"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
        assert!(is_allowed_git_repo(
            Path::new(r"C:\Maintenance"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
        assert!(!is_allowed_git_repo(
            Path::new(r"C:\Windows\System32"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
    }
}
