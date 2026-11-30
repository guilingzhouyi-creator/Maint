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

/// Set active Windows TimeZone via `tzutil.exe /s` (called only on actual TZ change).
pub fn set_windows_tz(win_tz: &str) -> bool {
    if win_tz.trim().is_empty() {
        return false;
    }
    std::process::Command::new("tzutil.exe")
        .args(["/s", win_tz])
        .status()
        .is_ok_and(|s| s.success())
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
