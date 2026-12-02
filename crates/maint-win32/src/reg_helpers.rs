use maint_core::config::expand_env_vars;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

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

/// Delete registry value only if present, returning `true` on deletion.
pub fn reg_del_if_present(key: &RegKey, name: &str) -> bool {
    if key.get_value::<String, _>(name).is_ok() {
        return key.delete_value(name).is_ok();
    }
    false
}

/// Enumerate installed application `DisplayName` strings from HKLM/HKCU Uninstall keys for orphan detection.
#[must_use]
pub fn list_installed_display_names() -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let paths: [(&RegKey, &str); 3] = [
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            &hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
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
                let clean = disp.trim();
                if !clean.is_empty() && seen.insert(clean.to_ascii_lowercase()) {
                    out.push(clean.to_owned());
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

#[derive(Debug, Clone, Default, Serialize)]
pub struct OrphanAuditSummary {
    #[serde(rename = "uninstallCount")]
    pub uninstall_count: usize,
    #[serde(rename = "serviceCount")]
    pub service_count: usize,
    #[serde(rename = "deadPathCount")]
    pub dead_path_count: usize,
    pub samples: Vec<OrphanSystemEntry>,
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

fn looks_like_system_relative_exe(exe: &str) -> bool {
    let p = Path::new(exe);
    if p.is_absolute() {
        return false;
    }
    let low = exe.to_ascii_lowercase();
    low.starts_with(r"system32\") || low.starts_with(r"\systemroot\") || !exe.contains(['\\', '/'])
}

/// Read-only A14/C2 audit scanning Uninstall keys, non-SystemRoot Service ImagePaths, and Machine/User `PATH` deadlinks.
#[must_use]
pub fn scan_orphan_registry_and_path(max_samples: usize) -> OrphanAuditSummary {
    let mut sum = OrphanAuditSummary::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());

    let uninst_roots: [(&RegKey, &str, &str); 3] = [
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM",
        ),
        (
            &hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM32",
        ),
        (
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKCU",
        ),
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
            if looks_like_system_relative_exe(&exe) {
                continue;
            }
            if !Path::new(&exe).exists() {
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

    if let Ok(svcs) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ) {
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
            let resolved = if let Some(rest) = raw_exe.strip_prefix(r"\??\") {
                rest.to_owned()
            } else {
                raw_exe.clone()
            };
            if resolved
                .to_ascii_lowercase()
                .starts_with(&sys_root.to_ascii_lowercase())
            {
                continue;
            }
            if Path::new(&resolved).is_absolute() && !Path::new(&resolved).exists() {
                sum.service_count += 1;
                if sum.samples.len() < max_samples {
                    sum.samples.push(OrphanSystemEntry {
                        kind: "service".to_owned(),
                        name: svc_name.clone(),
                        missing_target: resolved,
                        source: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{svc_name}"),
                    });
                }
            }
        }
    }

    for (root, sub_path, hive) in [
        (
            &hklm,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "MachinePATH",
        ),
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
            if !expanded.is_empty() && !Path::new(&expanded).exists() {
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

    sum
}

#[cfg(test)]
mod tests {
    use super::extract_leading_exe_path;

    #[test]
    fn extract_leading_exe_strips_quotes_args_and_skips_msiexec() {
        assert_eq!(
            extract_leading_exe_path(r#""C:\Program Files\Demo\unins000.exe" /S"#),
            Some(r"C:\Program Files\Demo\unins000.exe".to_owned())
        );
        assert_eq!(
            extract_leading_exe_path(r"C:\Tools\svc.exe -k netsvcs"),
            Some(r"C:\Tools\svc.exe".to_owned())
        );
        assert_eq!(extract_leading_exe_path("MsiExec.exe /X{1234}"), None);
    }
}
