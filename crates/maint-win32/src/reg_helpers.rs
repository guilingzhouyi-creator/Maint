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
