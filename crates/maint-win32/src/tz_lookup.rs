use windows_sys::Win32::System::Time::{
    GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
};

/// Read current active Windows TimeZone ID (e.g. `"China Standard Time"`, `"Central Standard Time"`) directly from Win32 API.
#[must_use]
pub fn query_current_windows_tz() -> String {
    let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: stack-allocated `DYNAMIC_TIME_ZONE_INFORMATION` out-parameter.
    let rc = unsafe { GetDynamicTimeZoneInformation(&mut dtzi) };
    if rc == u32::MAX {
        return String::new();
    }
    let len = dtzi
        .TimeZoneKeyName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(dtzi.TimeZoneKeyName.len());
    let key = String::from_utf16_lossy(&dtzi.TimeZoneKeyName[..len]);
    if !key.is_empty() {
        return key;
    }
    let std_len = dtzi
        .StandardName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(dtzi.StandardName.len());
    String::from_utf16_lossy(&dtzi.StandardName[..std_len])
}

struct TokenHandleGuard(windows_sys::Win32::Foundation::HANDLE);

impl Drop for TokenHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns token handle opened by `OpenProcessToken`.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

fn enable_time_zone_privilege() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        SE_TIME_ZONE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut tok = std::ptr::null_mut();
    // SAFETY: queries current process token with privilege-adjust access.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut tok,
        )
    } == 0
    {
        return false;
    }
    let _guard = TokenHandleGuard(tok);
    let mut luid = LUID::default();
    // SAFETY: `SE_TIME_ZONE_NAME` is NUL-terminated Win32 privilege constant.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), SE_TIME_ZONE_NAME, &mut luid) } == 0 {
        return false;
    }
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `tp` holds single initialized `LUID_AND_ATTRIBUTES`.
    let ok = unsafe {
        AdjustTokenPrivileges(
            tok,
            0,
            &tp,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: `AdjustTokenPrivileges` signals partial assignment via `GetLastError()`.
    ok != 0 && unsafe { GetLastError() } == 0
}

fn find_dynamic_tz_by_key(
    target: &str,
) -> Option<windows_sys::Win32::System::Time::DYNAMIC_TIME_ZONE_INFORMATION> {
    use windows_sys::Win32::System::Time::{
        EnumDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
    };
    let needle = target.trim();
    if needle.is_empty() {
        return None;
    }
    let mut idx = 0u32;
    loop {
        let mut dtzi = DYNAMIC_TIME_ZONE_INFORMATION::default();
        // SAFETY: passes initialized zeroed struct to `EnumDynamicTimeZoneInformation`.
        let rc = unsafe { EnumDynamicTimeZoneInformation(idx, &mut dtzi) };
        if rc != 0 {
            return None;
        }
        let end = dtzi
            .TimeZoneKeyName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dtzi.TimeZoneKeyName.len());
        let key = String::from_utf16_lossy(&dtzi.TimeZoneKeyName[..end]);
        if key.eq_ignore_ascii_case(needle) {
            return Some(dtzi);
        }
        idx = idx.saturating_add(1);
        if idx > 1024 {
            return None;
        }
    }
}

/// Set active Windows TimeZone natively via `SeTimeZonePrivilege` + `SetDynamicTimeZoneInformation`.
pub fn set_windows_tz(win_tz: &str) -> bool {
    let Some(dtzi) = find_dynamic_tz_by_key(win_tz) else {
        return false;
    };
    if !enable_time_zone_privilege() {
        return false;
    }
    // SAFETY: `dtzi` populated cleanly by `EnumDynamicTimeZoneInformation`.
    unsafe { windows_sys::Win32::System::Time::SetDynamicTimeZoneInformation(&dtzi) != 0 }
}

/// CLDR `windowsZones` canonical IANA TimeZone -> Windows TimeZone ID lookup table.
/// Covers global proxy exit regions (US, CA, UK, EU, JP, KR, SG, HK, TW, CN, AU, etc.).
#[must_use]
pub fn iana_to_windows_tz(iana: &str) -> Option<&'static str> {
    let norm = iana.trim();
    for &(k, v) in CLDR_IANA_TO_WINDOWS {
        if k.eq_ignore_ascii_case(norm) {
            return Some(v);
        }
    }
    // Check prefix fallbacks cleanly without allocations.
    if norm.starts_with("America/Argentina/") {
        return Some("Argentina Standard Time");
    }
    if norm.starts_with("America/Indiana/") {
        return Some("US Eastern Standard Time");
    }
    None
}

const CLDR_IANA_TO_WINDOWS: &[(&str, &str)] = &[
    // East Asia / CN / HK / TW / JP / KR / SG
    ("Asia/Shanghai", "China Standard Time"),
    ("Asia/Chongqing", "China Standard Time"),
    ("Asia/Harbin", "China Standard Time"),
    ("Asia/Urumqi", "Central Asia Standard Time"),
    ("Asia/Hong_Kong", "China Standard Time"),
    ("Asia/Macau", "China Standard Time"),
    ("Asia/Taipei", "Taipei Standard Time"),
    ("Asia/Tokyo", "Tokyo Standard Time"),
    ("Asia/Osaka", "Tokyo Standard Time"),
    ("Asia/Seoul", "Korea Standard Time"),
    ("Asia/Singapore", "Singapore Standard Time"),
    ("Asia/Kuala_Lumpur", "Singapore Standard Time"),
    ("Asia/Manila", "Singapore Standard Time"),
    ("Asia/Bangkok", "SE Asia Standard Time"),
    ("Asia/Ho_Chi_Minh", "SE Asia Standard Time"),
    ("Asia/Saigon", "SE Asia Standard Time"),
    ("Asia/Jakarta", "SE Asia Standard Time"),
    ("Asia/Kolkata", "India Standard Time"),
    ("Asia/Calcutta", "India Standard Time"),
    ("Asia/Dubai", "Arabian Standard Time"),
    ("Asia/Jerusalem", "Israel Standard Time"),
    ("Asia/Riyadh", "Arab Standard Time"),
    ("Asia/Almaty", "Central Asia Standard Time"),
    ("Asia/Tashkent", "West Asia Standard Time"),
    // Americas
    ("America/Los_Angeles", "Pacific Standard Time"),
    ("America/San_Jose", "Pacific Standard Time"),
    ("America/Seattle", "Pacific Standard Time"),
    ("America/Vancouver", "Pacific Standard Time"),
    ("America/Tijuana", "Pacific Standard Time (Mexico)"),
    ("America/Phoenix", "US Mountain Standard Time"),
    ("America/Denver", "Mountain Standard Time"),
    ("America/Edmonton", "Mountain Standard Time"),
    ("America/Chicago", "Central Standard Time"),
    ("America/Dallas", "Central Standard Time"),
    ("America/Houston", "Central Standard Time"),
    ("America/Winnipeg", "Central Standard Time"),
    ("America/Mexico_City", "Central Standard Time (Mexico)"),
    ("America/New_York", "Eastern Standard Time"),
    ("America/Toronto", "Eastern Standard Time"),
    ("America/Detroit", "Eastern Standard Time"),
    ("America/Montreal", "Eastern Standard Time"),
    ("America/Halifax", "Atlantic Standard Time"),
    ("America/St_Johns", "Newfoundland Standard Time"),
    ("America/Anchorage", "Alaskan Standard Time"),
    ("Pacific/Honolulu", "Hawaiian Standard Time"),
    ("America/Sao_Paulo", "E. South America Standard Time"),
    ("America/Buenos_Aires", "Argentina Standard Time"),
    ("America/Santiago", "Pacific SA Standard Time"),
    ("America/Bogota", "SA Pacific Standard Time"),
    ("America/Lima", "SA Pacific Standard Time"),
    // Europe
    ("Europe/London", "GMT Standard Time"),
    ("Europe/Dublin", "GMT Standard Time"),
    ("Europe/Lisbon", "GMT Standard Time"),
    ("UTC", "UTC"),
    ("Etc/UTC", "UTC"),
    ("Etc/GMT", "UTC"),
    ("Europe/Paris", "Romance Standard Time"),
    ("Europe/Brussels", "Romance Standard Time"),
    ("Europe/Madrid", "Romance Standard Time"),
    ("Europe/Copenhagen", "Romance Standard Time"),
    ("Europe/Berlin", "W. Europe Standard Time"),
    ("Europe/Frankfurt", "W. Europe Standard Time"),
    ("Europe/Amsterdam", "W. Europe Standard Time"),
    ("Europe/Zurich", "W. Europe Standard Time"),
    ("Europe/Rome", "W. Europe Standard Time"),
    ("Europe/Vienna", "W. Europe Standard Time"),
    ("Europe/Stockholm", "W. Europe Standard Time"),
    ("Europe/Oslo", "W. Europe Standard Time"),
    ("Europe/Warsaw", "Central European Standard Time"),
    ("Europe/Prague", "Central Europe Standard Time"),
    ("Europe/Budapest", "Central Europe Standard Time"),
    ("Europe/Belgrade", "Central Europe Standard Time"),
    ("Europe/Athens", "GTB Standard Time"),
    ("Europe/Bucharest", "GTB Standard Time"),
    ("Europe/Helsinki", "FLE Standard Time"),
    ("Europe/Kiev", "FLE Standard Time"),
    ("Europe/Kyiv", "FLE Standard Time"),
    ("Europe/Sofia", "FLE Standard Time"),
    ("Europe/Istanbul", "Turkey Standard Time"),
    ("Europe/Moscow", "Russian Standard Time"),
    // Oceania & Africa
    ("Australia/Sydney", "AUS Eastern Standard Time"),
    ("Australia/Melbourne", "AUS Eastern Standard Time"),
    ("Australia/Brisbane", "E. Australia Standard Time"),
    ("Australia/Adelaide", "Cen. Australia Standard Time"),
    ("Australia/Perth", "W. Australia Standard Time"),
    ("Pacific/Auckland", "New Zealand Standard Time"),
    ("Africa/Johannesburg", "South Africa Standard Time"),
    ("Africa/Cairo", "Egypt Standard Time"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_dynamic_tz_enum_behave_safely() {
        assert_eq!(
            iana_to_windows_tz("Asia/Shanghai"),
            Some("China Standard Time")
        );
        assert_eq!(iana_to_windows_tz("UTC"), Some("UTC"));
        assert_eq!(iana_to_windows_tz("Invalid/Zone_999"), None);
        assert!(find_dynamic_tz_by_key("UTC").is_some());
        assert!(!set_windows_tz(""));
        assert!(!set_windows_tz("NonExistent/Zone_999"));
    }
}
