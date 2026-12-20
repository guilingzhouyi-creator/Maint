use super::UacPlan;
use super::fs_ops::{ReclaimAccumulator, is_safe_task_name};
use maint_core::config::{Policy, expand_env_vars};
use maint_core::math::round_n;
use maint_core::now_iso_utc;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{get_physical_file_size, query_file_sparse_flag};
use maint_win32::os_env::{decode_win_cli_bytes, hidden_command};
use maint_win32::reg_helpers::{
    apply_memory_mgmt_and_hiberboot_tuning, enable_win32_long_paths,
    prune_dead_hklm_uninstall_subkey,
};
use maint_win32::sys_info::query_defender_telemetry;
use maint_win32::tasks::{delete_scheduled_task, set_scheduled_task_enabled};
use maint_win32::wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_volumes_devdrive_info,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DevDriveSnapshotEntry<'a> {
    filesystem: &'a str,
    file_system_type: i64,
    volume_flags: u32,
    health_status: i64,
    is_dev_drive: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DefenderSnapshotEntry<'a> {
    rtp_enabled: Option<bool>,
    dev_drive_protection: Option<bool>,
    scan_avg_cpu_load_factor: Option<u32>,
    exclusion_path_count: Option<usize>,
    added_this_run: &'a [String],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MmAgentSnapshotEntry {
    memory_compression: bool,
    page_combining: bool,
    application_launch_prefetching: bool,
    #[serde(rename = "operationAPI")]
    operation_api: bool,
    #[serde(rename = "maxOperationAPIFiles")]
    max_operation_api_files: u64,
}

pub fn is_valid_msi_guid(s: &str) -> bool {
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

/// Strictly validate published OEM INF identifier (`oem<digits>.inf`), rejecting flags or path separators.
pub fn is_valid_oem_inf(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 8 || t.len() > 16 {
        return false;
    }
    let low = t.to_ascii_lowercase();
    let Some(mid) = low.strip_prefix("oem").and_then(|x| x.strip_suffix(".inf")) else {
        return false;
    };
    !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_safe_defender_exclusion(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() >= 4
        && s.len() <= 260
        && !s.contains(['\'', '"', '`', ';', '|', '&', '$', '\r', '\n', '*', '?'])
        && !matches!(s.trim_end_matches(['\\', '/']).len(), 0..=2)
}

pub(super) fn apply_task_and_msi_actions(
    plan: &UacPlan,
    out_dir: &Path,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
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
            let ok = hidden_command(maint_core::config::catalog::EXE_MSIEXEC)
                .args(["/x", code.trim(), "/qn", "/norestart"])
                .status()
                .is_ok_and(|s| s.success());
            executed.push(format!("UninstallMsi:{code}={ok}"));
        } else {
            errors.push(format!("Invalid MSI GUID: {code}"));
        }
    }
    if !plan.prune_dead_hklm.is_empty() {
        let bak_dir = maint_core::OutPaths::new(out_dir).reg_backups_dir();
        for (idx, sub) in plan.prune_dead_hklm.iter().enumerate() {
            match prune_dead_hklm_uninstall_subkey(sub, &bak_dir, &plan.op_id, idx) {
                Ok(msg) => executed.push(msg),
                Err(msg) => errors.push(msg),
            }
        }
    }
    if plan.vss_check {
        let ok = hidden_command(maint_core::config::catalog::EXE_VSSADMIN)
            .args(["list", "shadowstorage"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            executed.push("VssCheck:ok".to_owned());
        } else {
            errors.push("VssCheck failed".to_owned());
        }
    }
    if plan.dism_component_cleanup {
        let ok = hidden_command(maint_core::config::catalog::EXE_DISM)
            .args(["/Online", "/Cleanup-Image", "/StartComponentCleanup"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            executed.push("DismComponentCleanup:ok".to_owned());
        } else {
            errors.push("DismComponentCleanup failed".to_owned());
        }
    }
    if !plan.remove_stale_drivers.is_empty() {
        let active_infs = maint_win32::collect_active_class_inf_names();
        for raw_oem in &plan.remove_stale_drivers {
            if !is_valid_oem_inf(raw_oem) {
                errors.push(format!("Rejected unsafe OEM INF name: {raw_oem}"));
                continue;
            }
            let oem_clean = raw_oem.trim();
            if active_infs.contains(&oem_clean.to_ascii_lowercase()) {
                errors.push(format!("Refused active bound driver INF: {oem_clean}"));
                continue;
            }
            let ok = hidden_command(maint_core::config::catalog::EXE_PNPUTIL)
                .args(["/delete-driver", oem_clean])
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                executed.push(format!("DeleteStaleDriver:{oem_clean}=ok"));
            } else {
                errors.push(format!("DeleteStaleDriver:{oem_clean} failed"));
            }
        }
    }
}

pub(super) fn apply_system_tuning(
    plan: &UacPlan,
    policy: &Policy,
    out_dir: &Path,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let snap_path = maint_core::OutPaths::new(out_dir).elevated_snapshot();
    let mut snap_obj = read_json_no_bom::<Value>(&snap_path).unwrap_or_else(|_| {
        let mut m = Map::new();
        m.insert("schema".to_owned(), Value::from(1u32));
        Value::Object(m)
    });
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
            let factor = maint_core::config::catalog::LIMIT_DEFENDER_CPU_PCT
                .clamp(policy.system_tuning.defender_scan_cpu_factor)
                as u8;
            if let Err(e) = configure_defender_exclusions_and_cpu(&excls, factor) {
                errors.push(format!("Defender preference update failed: {e}"));
            }
        }
        let mut dev_drives = serde_json::Map::new();
        for v in query_volumes_devdrive_info() {
            if let Ok(entry) = maint_core::to_json_value(DevDriveSnapshotEntry {
                filesystem: &v.filesystem,
                file_system_type: v.file_system_type,
                volume_flags: v.volume_flags,
                health_status: v.health_status,
                is_dev_drive: v.is_dev_drive,
            }) {
                dev_drives.insert(v.drive_letter.clone(), entry);
            }
        }
        let def = query_defender_telemetry();
        if let Some(m) = snap_obj.as_object_mut() {
            m.insert("schema".to_owned(), Value::from(1u32));
            m.insert("ts".to_owned(), Value::String(now_iso_utc()));
            m.insert("devDrives".to_owned(), Value::Object(dev_drives));
            if let Ok(entry) = maint_core::to_json_value(DefenderSnapshotEntry {
                rtp_enabled: def.rtp_enabled,
                dev_drive_protection: def.dev_drive_protection,
                scan_avg_cpu_load_factor: def.scan_avg_cpu_factor,
                exclusion_path_count: def.exclusion_paths_count,
                added_this_run: &excls,
            }) {
                m.insert("defender".to_owned(), entry);
            }
        }
        snap_touched = true;
        executed.push(format!("OptimizeDevDriveDefender:count={}", excls.len()));
    }

    if plan.tune_memory_agent || plan.system_hygiene {
        let (mm_reg_val, mut reg_errs) =
            apply_memory_mgmt_and_hiberboot_tuning(policy.system_tuning.disable_paging_executive);
        errors.append(&mut reg_errs);
        if plan.tune_memory_agent {
            let mm_agent_val = query_mmagent_status();
            if let Some(m) = snap_obj.as_object_mut() {
                m.insert("schema".to_owned(), Value::from(1u32));
                m.insert("ts".to_owned(), Value::String(now_iso_utc()));
                if let Some(ma) = mm_agent_val
                    && let Ok(entry) = maint_core::to_json_value(MmAgentSnapshotEntry {
                        memory_compression: ma.memory_compression,
                        page_combining: ma.page_combining,
                        application_launch_prefetching: ma.application_launch_prefetching,
                        operation_api: ma.operation_api,
                        max_operation_api_files: ma.max_operation_api_files,
                    })
                {
                    m.insert("mmAgent".to_owned(), entry);
                }
                if !mm_reg_val.is_null() {
                    m.insert("mmReg".to_owned(), mm_reg_val);
                }
            }
            snap_touched = true;
        }
        executed.push("TuneMemoryAgent+SystemHygiene:ok".to_owned());
    }

    if plan.enable_long_paths {
        let bak_dir = maint_core::OutPaths::new(out_dir).reg_backups_dir();
        match enable_win32_long_paths(&bak_dir, &plan.op_id) {
            Ok(msg) => executed.push(msg),
            Err(msg) => errors.push(msg),
        }
    }

    if snap_touched && let Ok(mut s) = maint_core::to_pretty_json(&snap_obj) {
        s.push('\n');
        let _ = write_atomic_utf8(&snap_path, &s);
    }
}

pub fn compact_plan_vhdx(
    plan: &UacPlan,
    policy: &Policy,
    out_dir: &Path,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if plan.vhdx_paths.is_empty() {
        return;
    }
    let Some(distro) = maint_win32::sys_info::resolve_wsl_distro(&policy.wsl_governor.distro)
    else {
        errors.push("wsl distro resolve failed: no installed WSL distribution found".to_owned());
        return;
    };
    let distro = distro.as_str();
    for raw_v in &plan.vhdx_paths {
        let vp = PathBuf::from(expand_env_vars(raw_v));
        if vp.is_file()
            && vp
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
        {
            let was_sparse = query_file_sparse_flag(&vp).unwrap_or(false);
            let _ = hidden_command(maint_core::config::catalog::EXE_WSL)
                .args(["-d", distro, "-u", "root", "--", "fstrim", "-v", "/"])
                .output();
            match hidden_command(maint_core::config::catalog::EXE_WSL)
                .arg("--shutdown")
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(o) => errors.push(format!(
                    "wsl --shutdown failed: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                )),
                Err(e) => errors.push(format!("wsl --shutdown spawn failed: {e}")),
            }
            if was_sparse {
                match hidden_command(maint_core::config::catalog::EXE_WSL)
                    .args([
                        "--manage",
                        distro,
                        "--set-sparse",
                        "false",
                        "--allow-unsafe",
                    ])
                    .output()
                {
                    Ok(o) if o.status.success() => executed.push("VhdxSparseOff:true".to_owned()),
                    Ok(o) => errors.push(format!(
                        "wsl --set-sparse false failed: {}",
                        decode_win_cli_bytes(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("wsl --set-sparse false spawn: {e}")),
                }
            }
            let before_b = get_physical_file_size(&vp).unwrap_or(0);
            let mut compacted_native = false;
            if policy.autogc.compact_vhdx_native {
                match maint_win32::compact_vhdx_native(&vp) {
                    Ok(res) => {
                        compacted_native = true;
                        executed.push(format!("VhdxCompactNative:{}B", res.reclaimed_bytes));
                    }
                    Err(e) => {
                        executed.push(format!("VhdxNativeFallback:{e}"));
                    }
                }
            }
            if !compacted_native {
                let script = format!(
                    "select vdisk file=\"{}\"\nattach vdisk readonly\ncompact vdisk\ndetach vdisk\n",
                    vp.display()
                );
                let tmp_s = maint_core::OutPaths::new(out_dir)
                    .logs_dir()
                    .join(maint_core::config::catalog::FILE_DISKPART_COMPACT_TXT);
                if let Err(e) = write_atomic_utf8(&tmp_s, &script) {
                    errors.push(format!("Write diskpart script failed: {e}"));
                } else {
                    match hidden_command(maint_core::config::catalog::EXE_DISKPART)
                        .args(["/s", &tmp_s.to_string_lossy()])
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
            }
            let after_b = get_physical_file_size(&vp).unwrap_or(before_b);
            if was_sparse {
                match hidden_command(maint_core::config::catalog::EXE_WSL)
                    .args(["--manage", distro, "--set-sparse", "true", "--allow-unsafe"])
                    .output()
                {
                    Ok(o) if o.status.success() => executed.push("VhdxSparseOn:true".to_owned()),
                    Ok(o) => errors.push(format!(
                        "wsl --set-sparse true failed: {}",
                        decode_win_cli_bytes(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("wsl --set-sparse true spawn: {e}")),
                }
            }
            let mb = round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 2);
            reclaim.record("M2-VHDX", "WSL VHDX Compact", &vp, mb);
            executed.push(format!("VhdxCompact(sparse={was_sparse}):{mb}MB"));
        }
    }
}
