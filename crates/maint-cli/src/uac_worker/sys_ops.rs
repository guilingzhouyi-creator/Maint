use super::fs_ops::{is_safe_task_name, ReclaimAccumulator};
use super::UacPlan;
use maint_core::config::{expand_env_vars, Policy};
use maint_core::now_iso_utc;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{get_physical_file_size, query_file_sparse_flag};
use maint_win32::memory_pdh::round_n;
use maint_win32::os_env::{decode_win_cli_bytes, hidden_command};
use maint_win32::reg_helpers::export_hklm_subkey_backup;
use maint_win32::sys_info::query_defender_telemetry;
use maint_win32::win_tasks::{delete_scheduled_task, set_scheduled_task_enabled};
use maint_win32::wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_volumes_devdrive_info,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub(super) fn is_valid_msi_guid(s: &str) -> bool {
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
pub(super) fn is_valid_oem_inf(s: &str) -> bool {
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

pub(super) fn is_safe_defender_exclusion(raw: &str) -> bool {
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
            let ok = hidden_command("msiexec.exe")
                .args(["/x", code.trim(), "/qn", "/norestart"])
                .status()
                .is_ok_and(|s| s.success());
            executed.push(format!("UninstallMsi:{code}={ok}"));
        } else {
            errors.push(format!("Invalid MSI GUID: {code}"));
        }
    }
    if !plan.prune_dead_hklm.is_empty() {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let bak_dir = maint_core::OutPaths::new(out_dir).reg_backups_dir();
        for (idx, sub) in plan.prune_dead_hklm.iter().enumerate() {
            let allow_u1 = format!(r"{}\", maint_win32::constants::REG_UNINSTALL_SUBKEY);
            let allow_u2 = format!(r"{}\", maint_win32::constants::REG_UNINSTALL_WOW64_SUBKEY);
            if sub.starts_with(&allow_u1) || sub.starts_with(&allow_u2) {
                let safe_leaf = sub
                    .rsplit('\\')
                    .next()
                    .unwrap_or("key")
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>();
                let bak_file = bak_dir.join(format!("{}-{idx}-{safe_leaf}.reg", plan.op_id));
                if let Err(be) = export_hklm_subkey_backup(sub, &bak_file) {
                    errors.push(format!("RegBackup {sub}: {be}"));
                    continue;
                }
                match hklm.delete_subkey_all(sub) {
                    Ok(()) => {
                        executed.push(format!("PruneDeadHklm:{sub}(bak={})", bak_file.display()))
                    }
                    Err(e) => errors.push(format!("PruneDeadHklm {sub}: {e}")),
                }
            } else {
                errors.push(format!("Disallowed HKLM uninstall path: {sub}"));
            }
        }
    }
    if plan.vss_check {
        let ok = hidden_command("vssadmin.exe")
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
        let ok = hidden_command("dism.exe")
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
            let ok = hidden_command("pnputil.exe")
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
    let mut snap_obj =
        read_json_no_bom::<Value>(&snap_path).unwrap_or_else(|_| json!({ "schema": 1 }));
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
            m.insert("ts".to_owned(), json!(now_iso_utc()));
            m.insert("devDrives".to_owned(), Value::Object(dev_drives));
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
        let mut mm_reg_val = Value::Null;
        match hklm.open_subkey_with_flags(
            maint_win32::constants::REG_MEMORY_MGMT_SUBKEY,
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
            maint_win32::constants::REG_SESSION_POWER_SUBKEY,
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
                m.insert("ts".to_owned(), json!(now_iso_utc()));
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

    if plan.enable_long_paths {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let bak_dir = maint_core::OutPaths::new(out_dir).reg_backups_dir();
        let bak_file = bak_dir.join(format!("{}-longpaths.reg", plan.op_id));
        if let Err(be) =
            export_hklm_subkey_backup(maint_win32::constants::REG_FILESYSTEM_SUBKEY, &bak_file)
        {
            errors.push(format!("RegBackup LongPathsEnabled: {be}"));
        } else {
            match hklm.open_subkey_with_flags(
                maint_win32::constants::REG_FILESYSTEM_SUBKEY,
                KEY_READ | KEY_WRITE,
            ) {
                Ok(fs_key) => {
                    if let Err(e) = fs_key.set_value("LongPathsEnabled", &1u32) {
                        errors.push(format!("Set LongPathsEnabled: {e}"));
                    } else {
                        executed.push(format!("EnableLongPaths:1(bak={})", bak_file.display()));
                    }
                }
                Err(e) => errors.push(format!("Open FileSystem registry failed: {e}")),
            }
        }
    }

    if snap_touched {
        if let Ok(mut s) = serde_json::to_string_pretty(&snap_obj) {
            s.push('\n');
            let _ = write_atomic_utf8(&snap_path, &s);
        }
    }
}

pub(super) fn compact_plan_vhdx(
    plan: &UacPlan,
    policy: &Policy,
    out_dir: &Path,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let distro = if policy.wsl_governor.distro.trim().is_empty() {
        "Ubuntu"
    } else {
        policy.wsl_governor.distro.trim()
    };
    for raw_v in &plan.vhdx_paths {
        let vp = PathBuf::from(expand_env_vars(raw_v));
        if vp.is_file()
            && vp
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
        {
            let was_sparse = query_file_sparse_flag(&vp).unwrap_or(false);
            let _ = hidden_command("wsl.exe")
                .args(["-d", distro, "-u", "root", "--", "fstrim", "-v", "/"])
                .output();
            match hidden_command("wsl.exe").arg("--shutdown").output() {
                Ok(o) if o.status.success() => {}
                Ok(o) => errors.push(format!(
                    "wsl --shutdown failed: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                )),
                Err(e) => errors.push(format!("wsl --shutdown spawn failed: {e}")),
            }
            if was_sparse {
                match hidden_command("wsl.exe")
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
                let tmp_s = out_dir.join("logs").join("diskpart-compact.txt");
                if let Err(e) = write_atomic_utf8(&tmp_s, &script) {
                    errors.push(format!("Write diskpart script failed: {e}"));
                } else {
                    match hidden_command("diskpart.exe")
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
                match hidden_command("wsl.exe")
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
