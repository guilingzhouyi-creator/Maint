use crate::constants::{
    NT_DEVICE_PREFIX, REG_APP_PATHS_SUBKEY, REG_FILESYSTEM_SUBKEY, REG_MEMORY_MGMT_SUBKEY,
    REG_RUN_SUBKEY, REG_RUNONCE_SUBKEY, REG_SERVICES_SUBKEY, REG_SESSION_ENV_SUBKEY,
    REG_SESSION_POWER_SUBKEY, REG_UNINSTALL_SUBKEY, REG_UNINSTALL_WOW64_SUBKEY,
};
use maint_core::config::expand_env_vars;
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

/// Write string registry value only if absent or different, returning `true` on mutation.
pub fn reg_set_str_if_diff(key: &RegKey, name: &str, want: &str) -> bool {
    if key.get_value::<String, _>(name).ok().as_deref() == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

/// Write `REG_DWORD` registry value only if absent or different, returning `true` on mutation.
pub fn reg_set_u32_if_diff(key: &RegKey, name: &str, want: u32) -> bool {
    if key.get_value::<u32, _>(name).ok() == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

/// Write `REG_QWORD` registry value only if absent or different, returning `true` on mutation.
pub fn reg_set_u64_if_diff(key: &RegKey, name: &str, want: u64) -> bool {
    if key.get_value::<u64, _>(name).ok() == Some(want) {
        return false;
    }
    key.set_value(name, &want).is_ok()
}

/// Delete registry value only if present (supports any registry value type), returning `true` on deletion.
pub fn reg_del_if_present(key: &RegKey, name: &str) -> bool {
    if key.get_raw_value(name).is_ok() {
        return key.delete_value(name).is_ok();
    }
    false
}

fn collect_uninstall_names_and_footprints(collect_extra_footprints: bool) -> Vec<String> {
    let mut seen = maint_core::FastHashSet::default();
    let mut out = Vec::new();
    let mut push_tok = |raw: &str| {
        let clean = raw.trim().trim_matches('"');
        if clean.len() >= if collect_extra_footprints { 3 } else { 1 }
            && seen.insert(clean.to_ascii_lowercase())
        {
            out.push(clean.to_owned());
        }
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let paths: [(&RegKey, &str); 3] = [
        (&hklm, REG_UNINSTALL_SUBKEY),
        (&hklm, REG_UNINSTALL_WOW64_SUBKEY),
        (&hkcu, REG_UNINSTALL_SUBKEY),
    ];
    for (root, sub_path) in paths {
        let Ok(uninst) = root.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        for name in uninst.enum_keys().flatten() {
            let Ok(app_key) = uninst.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            if let Ok(disp) = app_key.get_value::<String, _>("DisplayName") {
                push_tok(&disp);
            }
            if collect_extra_footprints {
                if let Ok(pub_name) = app_key.get_value::<String, _>("Publisher") {
                    push_tok(&pub_name);
                }
                if let Ok(inst_loc) = app_key.get_value::<String, _>("InstallLocation")
                    && let Some(leaf) = Path::new(inst_loc.trim().trim_matches('"'))
                        .file_name()
                        .and_then(|s| s.to_str())
                {
                    push_tok(leaf);
                }
            }
        }
    }
    out
}

/// Enumerate installed application `DisplayName` strings from HKLM/HKCU Uninstall keys for orphan detection.
#[must_use]
pub fn list_installed_display_names() -> Vec<String> {
    collect_uninstall_names_and_footprints(false)
}

/// Enumerate multi-source application footprints (`Uninstall DisplayName/Publisher/InstallLocation`,
/// `App Paths` EXE stems, and Windows Service display/image leaves) to reduce false-positive orphan detections.
#[must_use]
pub fn list_installed_app_footprints() -> Vec<String> {
    let mut out = collect_uninstall_names_and_footprints(true);
    let mut seen: maint_core::FastHashSet<String> =
        out.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut push_tok = |raw: &str| {
        let clean = raw.trim().trim_matches('"');
        if clean.len() >= 3 && seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean.to_owned());
        }
    };

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    if let Ok(ap_key) = hklm.open_subkey_with_flags(REG_APP_PATHS_SUBKEY, KEY_READ) {
        for exe_name in ap_key.enum_keys().flatten() {
            let stem = maint_core::strip_exe_suffix(&exe_name);
            push_tok(stem);
        }
    }

    if let Ok(svc_root) = hklm.open_subkey_with_flags(REG_SERVICES_SUBKEY, KEY_READ) {
        for svc_name in svc_root.enum_keys().flatten() {
            push_tok(&svc_name);
            let Ok(sk) = svc_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                continue;
            };
            if let Ok(disp) = sk.get_value::<String, _>("DisplayName")
                && !disp.starts_with('@')
            {
                push_tok(&disp);
            }
            if let Ok(img) = sk.get_value::<String, _>("ImagePath") {
                let first = img.trim().trim_matches('"');
                if !first.is_empty()
                    && !first.to_ascii_lowercase().contains(r"\windows\")
                    && let Some(stem) = Path::new(first).file_stem().and_then(|s| s.to_str())
                {
                    push_tok(stem);
                }
            }
        }
    }

    out
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanSystemEntry {
    pub kind: String,
    pub name: String,
    #[serde(rename = "missingTarget")]
    pub missing_target: String,
    pub source: String,
}

/// Tri-state filesystem existence check that never conflates ACL denial with absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetExistence {
    Present,
    Missing,
    AccessDenied,
    OtherError,
}

/// Classify an `std::fs::metadata` result without swallowing `PermissionDenied` or sharing violations.
#[must_use]
pub fn classify_metadata_result<T>(res: &std::io::Result<T>) -> TargetExistence {
    match res {
        Ok(_) => TargetExistence::Present,
        Err(e) => match e.kind() {
            std::io::ErrorKind::NotFound => TargetExistence::Missing,
            std::io::ErrorKind::PermissionDenied => TargetExistence::AccessDenied,
            // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33) indicate an existing locked file.
            _ if matches!(e.raw_os_error(), Some(32 | 33)) => TargetExistence::Present,
            // ERROR_ACCESS_DENIED (5) fallback if std maps an ACL failure differently.
            _ if e.raw_os_error() == Some(5) => TargetExistence::AccessDenied,
            _ => TargetExistence::OtherError,
        },
    }
}

/// Probe target existence using `std::fs::metadata`, distinguishing `NotFound` from `PermissionDenied`.
#[must_use]
pub fn classify_target_existence(path: &Path) -> TargetExistence {
    classify_metadata_result(&std::fs::metadata(path))
}

fn is_confirmed_missing(path: &Path, sum: &mut OrphanAuditSummary) -> bool {
    match classify_target_existence(path) {
        TargetExistence::Missing => true,
        TargetExistence::AccessDenied => {
            sum.unverified_acl_count += 1;
            false
        }
        TargetExistence::Present | TargetExistence::OtherError => false,
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OrphanAuditSummary {
    #[serde(rename = "uninstallCount")]
    pub uninstall_count: usize,
    #[serde(rename = "serviceCount")]
    pub service_count: usize,
    #[serde(rename = "deadPathCount")]
    pub dead_path_count: usize,
    #[serde(rename = "startupCount")]
    pub startup_count: usize,
    #[serde(rename = "taskScriptCount")]
    pub task_script_count: usize,
    #[serde(rename = "unverifiedAclCount")]
    pub unverified_acl_count: usize,
    pub samples: Vec<OrphanSystemEntry>,
}

/// Export an HKLM uninstall or filesystem subkey via `reg.exe export` prior to elevated mutation (`A14` backup).
pub fn export_hklm_subkey_backup(subkey: &str, out_reg_path: &Path) -> std::io::Result<()> {
    let valid_p1 = format!(r"{REG_UNINSTALL_SUBKEY}\");
    let valid_p2 = format!(r"{REG_UNINSTALL_WOW64_SUBKEY}\");
    let is_allowed = subkey.starts_with(&valid_p1)
        || subkey.starts_with(&valid_p2)
        || subkey == REG_FILESYSTEM_SUBKEY;
    if !is_allowed {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "disallowed registry backup subkey",
        ));
    }
    if let Some(par) = out_reg_path.parent() {
        std::fs::create_dir_all(par)?;
    }
    let full = format!(r"HKLM\{subkey}");
    let out_s = out_reg_path.to_string_lossy().into_owned();
    let res = crate::os_env::run_command_capture_bounded(
        maint_core::config::catalog::EXE_REG,
        &["export", &full, &out_s, "/y"],
        None,
        std::time::Duration::from_secs(maint_core::config::catalog::DEFAULT_SUBPROCESS_TIMEOUT_SEC),
    );
    match res {
        Some((true, _)) if out_reg_path.is_file() => Ok(()),
        Some((_, raw)) => Err(std::io::Error::other(format!(
            "reg export failed for {full}: {}",
            crate::os_env::decode_win_cli_bytes(&raw).trim()
        ))),
        None => Err(std::io::Error::other(format!(
            "reg export spawn/timeout failed for {full}"
        ))),
    }
}

#[cfg(feature = "win32-tasks")]
fn extract_script_path_tokens(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = args.trim();
    while !rest.is_empty() {
        let token = if let Some(after_q) = rest.strip_prefix('"') {
            if let Some(end) = after_q.find('"') {
                rest = after_q[end + 1..].trim_start();
                &after_q[..end]
            } else {
                rest = "";
                after_q
            }
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let tok = &rest[..end];
            rest = rest[end..].trim_start();
            tok
        };
        let low = token.to_ascii_lowercase();
        if (low.ends_with(".ps1")
            || low.ends_with(".vbs")
            || low.ends_with(".bat")
            || low.ends_with(".cmd"))
            && (token.contains(":\\") || token.starts_with('%'))
        {
            out.push(token.to_owned());
        }
    }
    out
}

/// Extract the leading `.exe` path from a Windows Uninstall/Service command string (stripping quotes and CLI flags).
#[must_use]
pub fn extract_leading_exe_path(raw_cmd: &str) -> Option<String> {
    let trimmed = expand_env_vars(raw_cmd.trim());
    let s = trimmed.trim();
    if s.is_empty() {
        return None;
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("msiexec") || low.starts_with("winget") {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        let candidate = rest[..end].trim();
        return (!candidate.is_empty()).then(|| candidate.to_owned());
    }
    let idx = low.find(".exe")?;
    let end = idx + 4;
    let candidate = s[..end].trim();
    if candidate.is_empty() {
        return None;
    }
    let after = s.as_bytes().get(end).copied();
    if after.is_none() || after.is_some_and(|b| matches!(b, b' ' | b'\t' | b',' | b';')) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

fn is_unc_network_path(raw: &str) -> bool {
    raw.starts_with(r"\\") && !raw.starts_with(r"\\?\")
}

fn looks_like_system_relative_exe(exe: &str) -> bool {
    let p = Path::new(exe);
    if p.is_absolute() {
        return false;
    }
    let low = exe.to_ascii_lowercase();
    low.starts_with(r"system32\") || low.starts_with(r"\systemroot\") || !exe.contains(['\\', '/'])
}

/// Read-only A14 registry/service/startup/`PATH` deadlink audit (fast path for `Quick`/`Full` directory findings without slow Task Scheduler COM).
#[must_use]
pub fn scan_orphan_registry_and_path(max_samples: usize) -> OrphanAuditSummary {
    scan_orphan_registry_inner(max_samples, false)
}

/// Scan pre-fetched scheduled task actions/scripts for dead local targets without repeating Task Scheduler COM enumeration.
#[cfg(feature = "win32-tasks")]
pub fn scan_task_script_orphans(
    tasks: &[crate::tasks::ScheduledTaskInfo],
    max_samples: usize,
    sum: &mut OrphanAuditSummary,
) {
    for t in tasks {
        let uri_low = t.uri.to_ascii_lowercase();
        if uri_low.starts_with(r"\microsoft\") {
            continue;
        }
        if let Some(ref raw_cmd) = t.exec_command {
            let expanded_cmd = expand_env_vars(raw_cmd.trim().trim_matches('"'));
            let p = Path::new(&expanded_cmd);
            if p.is_absolute()
                && !is_unc_network_path(&expanded_cmd)
                && is_confirmed_missing(p, sum)
            {
                sum.task_script_count += 1;
                if sum.samples.len() < max_samples {
                    sum.samples.push(OrphanSystemEntry {
                        kind: "task_exec".to_owned(),
                        name: t.name.clone(),
                        missing_target: expanded_cmd,
                        source: t.uri.clone(),
                    });
                }
            }
        }
        if let Some(ref args) = t.exec_arguments {
            for raw_tok in extract_script_path_tokens(args) {
                let expanded = expand_env_vars(&raw_tok);
                let p = Path::new(&expanded);
                if p.is_absolute()
                    && !is_unc_network_path(&expanded)
                    && is_confirmed_missing(p, sum)
                {
                    sum.task_script_count += 1;
                    if sum.samples.len() < max_samples {
                        sum.samples.push(OrphanSystemEntry {
                            kind: "task_script".to_owned(),
                            name: t.name.clone(),
                            missing_target: expanded,
                            source: t.uri.clone(),
                        });
                    }
                }
            }
        }
    }
}

/// Complete A14/C2 audit including Task Scheduler COM script deadlink verification (`Security`/`Full` security section).
#[cfg(feature = "win32-tasks")]
#[must_use]
pub fn scan_orphan_registry_tasks_and_path(max_samples: usize) -> OrphanAuditSummary {
    scan_orphan_registry_inner(max_samples, true)
}

fn scan_orphan_registry_inner(max_samples: usize, include_tasks: bool) -> OrphanAuditSummary {
    let mut sum = OrphanAuditSummary::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let sys_root = crate::os_env::cached_system_root().to_string_lossy();

    let uninst_roots: [(&RegKey, &str, &str); 3] = [
        (&hklm, REG_UNINSTALL_SUBKEY, "HKLM"),
        (&hklm, REG_UNINSTALL_WOW64_SUBKEY, "HKLM32"),
        (&hkcu, REG_UNINSTALL_SUBKEY, "HKCU"),
    ];
    for (root, sub_path, hive) in uninst_roots {
        let Ok(uninst) = root.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        for key_name in uninst.enum_keys().flatten() {
            let Ok(app_key) = uninst.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let Ok(disp) = app_key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let Ok(uninst_str) = app_key.get_value::<String, _>("UninstallString") else {
                continue;
            };
            let Some(exe) = extract_leading_exe_path(&uninst_str) else {
                continue;
            };
            if looks_like_system_relative_exe(&exe) || is_unc_network_path(&exe) {
                continue;
            }
            if is_confirmed_missing(Path::new(&exe), &mut sum) {
                sum.uninstall_count += 1;
                if sum.samples.len() < max_samples {
                    sum.samples.push(OrphanSystemEntry {
                        kind: "uninstall".to_owned(),
                        name: disp.trim().to_owned(),
                        missing_target: exe,
                        source: format!(r"{hive}\{sub_path}\{key_name}"),
                    });
                }
            }
        }
    }

    let sys_root_low = sys_root.to_ascii_lowercase();
    if let Ok(svcs) = hklm.open_subkey_with_flags(REG_SERVICES_SUBKEY, KEY_READ) {
        for svc_name in svcs.enum_keys().flatten() {
            let Ok(sk) = svcs.open_subkey_with_flags(&svc_name, KEY_READ) else {
                continue;
            };
            let Ok(img) = sk.get_value::<String, _>("ImagePath") else {
                continue;
            };
            let Some(raw_exe) = extract_leading_exe_path(&img) else {
                continue;
            };
            if looks_like_system_relative_exe(&raw_exe) {
                continue;
            }
            let resolved = if let Some(rest) = raw_exe.strip_prefix(NT_DEVICE_PREFIX) {
                rest.to_owned()
            } else {
                raw_exe
            };
            if resolved.to_ascii_lowercase().starts_with(&sys_root_low)
                || is_unc_network_path(&resolved)
            {
                continue;
            }
            if Path::new(&resolved).is_absolute()
                && is_confirmed_missing(Path::new(&resolved), &mut sum)
            {
                sum.service_count += 1;
                if sum.samples.len() < max_samples {
                    sum.samples.push(OrphanSystemEntry {
                        kind: "service".to_owned(),
                        name: svc_name.clone(),
                        missing_target: resolved,
                        source: format!(r"HKLM\{REG_SERVICES_SUBKEY}\{svc_name}"),
                    });
                }
            }
        }
    }

    for (root, sub_path, hive) in [
        (&hklm, REG_SESSION_ENV_SUBKEY, "MachinePATH"),
        (&hkcu, "Environment", "UserPATH"),
    ] {
        let Ok(env_k) = root.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        let Ok(raw_path) = env_k.get_value::<String, _>("Path") else {
            continue;
        };
        for seg in raw_path.split(';') {
            let trimmed = seg.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }
            let expanded = expand_env_vars(trimmed);
            if !expanded.is_empty()
                && !is_unc_network_path(&expanded)
                && is_confirmed_missing(Path::new(&expanded), &mut sum)
            {
                sum.dead_path_count += 1;
                if sum.samples.len() < max_samples {
                    sum.samples.push(OrphanSystemEntry {
                        kind: "path_deadlink".to_owned(),
                        name: expanded.clone(),
                        missing_target: expanded,
                        source: hive.to_owned(),
                    });
                }
            }
        }
    }

    for (root, sub_path, hive) in [
        (&hklm, REG_RUN_SUBKEY, r"HKLM\Run"),
        (&hklm, REG_RUNONCE_SUBKEY, r"HKLM\RunOnce"),
        (&hkcu, REG_RUN_SUBKEY, r"HKCU\Run"),
        (&hkcu, REG_RUNONCE_SUBKEY, r"HKCU\RunOnce"),
    ] {
        let Ok(rk) = root.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        for (val_name, val_res) in rk.enum_values().flatten() {
            let cmd = val_res.to_string();
            if let Some(exe) = extract_leading_exe_path(&cmd) {
                let p = Path::new(&exe);
                if p.is_absolute()
                    && !is_unc_network_path(&exe)
                    && is_confirmed_missing(p, &mut sum)
                {
                    sum.startup_count += 1;
                    if sum.samples.len() < max_samples {
                        sum.samples.push(OrphanSystemEntry {
                            kind: "startup_run".to_owned(),
                            name: val_name,
                            missing_target: exe,
                            source: hive.to_owned(),
                        });
                    }
                }
            }
        }
    }

    #[cfg(feature = "win32-tasks")]
    if include_tasks && let Ok(tasks) = crate::tasks::query_user_and_custom_tasks(&[]) {
        scan_task_script_orphans(&tasks, max_samples, &mut sum);
    }
    #[cfg(not(feature = "win32-tasks"))]
    let _ = include_tasks;

    sum
}

/// Export a safety `.reg` backup and delete a validated dead HKLM uninstall subkey.
pub fn prune_dead_hklm_uninstall_subkey(
    subkey: &str,
    bak_dir: &Path,
    op_id: &str,
    idx: usize,
) -> Result<String, String> {
    let allow_u1 = format!(r"{REG_UNINSTALL_SUBKEY}\");
    let allow_u2 = format!(r"{REG_UNINSTALL_WOW64_SUBKEY}\");
    if !(subkey.starts_with(&allow_u1) || subkey.starts_with(&allow_u2)) {
        return Err(format!("Disallowed HKLM uninstall path: {subkey}"));
    }
    let safe_leaf: String = subkey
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
        .collect();
    let bak_file = bak_dir.join(format!("{op_id}-{idx}-{safe_leaf}.reg"));
    if let Err(be) = export_hklm_subkey_backup(subkey, &bak_file) {
        return Err(format!("RegBackup {subkey}: {be}"));
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.delete_subkey_all(subkey)
        .map(|()| format!("PruneDeadHklm:{subkey}(bak={})", bak_file.display()))
        .map_err(|e| format!("PruneDeadHklm {subkey}: {e}"))
}

/// Apply elevated `Memory Management` and Fast Startup (`HiberbootEnabled`) registry tuning,
/// returning captured telemetry JSON plus any non-fatal registry errors.
pub fn apply_memory_mgmt_and_hiberboot_tuning(
    disable_paging_executive: bool,
) -> (Value, Vec<String>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut errors = Vec::new();
    let mut mm_reg_val = Value::Null;
    match hklm.open_subkey_with_flags(REG_MEMORY_MGMT_SUBKEY, KEY_READ | KEY_WRITE) {
        Ok(mm) => {
            let dpe = u32::from(disable_paging_executive);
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
    match hklm.open_subkey_with_flags(REG_SESSION_POWER_SUBKEY, KEY_READ | KEY_WRITE) {
        Ok(pwr) => {
            if let Err(e) = pwr.set_value("HiberbootEnabled", &0u32) {
                errors.push(format!("Set HiberbootEnabled: {e}"));
            }
        }
        Err(e) => errors.push(format!("Open Power registry failed: {e}")),
    }
    (mm_reg_val, errors)
}

/// Export a `.reg` backup of `HKLM\...\FileSystem` and enable `LongPathsEnabled = 1`.
pub fn enable_win32_long_paths(bak_dir: &Path, op_id: &str) -> Result<String, String> {
    let bak_file = bak_dir.join(format!("{op_id}-longpaths.reg"));
    if let Err(be) = export_hklm_subkey_backup(REG_FILESYSTEM_SUBKEY, &bak_file) {
        return Err(format!("RegBackup LongPathsEnabled: {be}"));
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let fs_key = hklm
        .open_subkey_with_flags(REG_FILESYSTEM_SUBKEY, KEY_READ | KEY_WRITE)
        .map_err(|e| format!("Open FileSystem registry failed: {e}"))?;
    fs_key
        .set_value("LongPathsEnabled", &1u32)
        .map(|()| format!("EnableLongPaths:1(bak={})", bak_file.display()))
        .map_err(|e| format!("Set LongPathsEnabled: {e}"))
}
