use std::collections::HashSet;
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
