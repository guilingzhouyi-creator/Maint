use windows_sys::Win32::System::Time::{
    GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION,
};

/// Read current active Windows TimeZone ID (e.g. `"China Standard Time"`, `"Central Standard Time"`) directly from Win32 API.
#[must_use]
pub fn query_current_windows_tz() -> String {
    let mut dtzi = DYNAMIC_TIME_ZONE_INFORMATION::default();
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

use crate::os_env::OwnedWinHandle as TokenHandleGuard;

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

const CLDR_WINDOWS_TO_IANA_FALLBACK: &[(&str, &str)] = &[
    ("China Standard Time", "Asia/Shanghai"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("India Standard Time", "Asia/Kolkata"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Mountain Standard Time", "America/Denver"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Central Standard Time", "America/Chicago"),
    ("Eastern Standard Time", "America/New_York"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("GMT Standard Time", "Europe/London"),
    ("Romance Standard Time", "Europe/Paris"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("Central Europe Standard Time", "Europe/Prague"),
    ("FLE Standard Time", "Europe/Helsinki"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("UTC", "UTC"),
];

type FnIcuGetWinId = unsafe extern "system" fn(
    id: *const u16,
    id_len: i32,
    win_id: *mut u16,
    cap: i32,
    status: *mut i32,
) -> i32;
type FnIcuGetIanaId = unsafe extern "system" fn(
    win_id: *const u16,
    win_len: i32,
    region: *const i8,
    out_id: *mut u16,
    cap: i32,
    status: *mut i32,
) -> i32;

struct IcuTzProcs {
    _lib: libloading::Library,
    get_win_id: Option<FnIcuGetWinId>,
    get_iana_id: Option<FnIcuGetIanaId>,
}

// SAFETY: proc pointers belong to `_lib` held resident in `OnceLock` for process lifetime; ICU timezone queries are thread-safe.
unsafe impl Send for IcuTzProcs {}
// SAFETY: ICU4C timezone lookup symbols operate read-only on immutable CLDR tables.
unsafe impl Sync for IcuTzProcs {}

fn icu_procs() -> Option<&'static IcuTzProcs> {
    static ICU_PROCS: std::sync::OnceLock<Option<IcuTzProcs>> = std::sync::OnceLock::new();
    ICU_PROCS
        .get_or_init(|| {
            let icu_path =
                crate::os_env::cached_system_root().join(crate::constants::DLL_SYSTEM32_ICU);
            // SAFETY: loads Windows built-in System32 ICU DLL read-only and resolves timezone conversion symbols once.
            unsafe {
                let lib = libloading::Library::new(icu_path).ok()?;
                let get_win_id = lib
                    .get::<FnIcuGetWinId>(b"ucal_getWindowsTimeZoneID\0")
                    .ok()
                    .map(|s| *s);
                let get_iana_id = lib
                    .get::<FnIcuGetIanaId>(b"ucal_getTimeZoneIDForWindowsID\0")
                    .ok()
                    .map(|s| *s);
                Some(IcuTzProcs {
                    _lib: lib,
                    get_win_id,
                    get_iana_id,
                })
            }
        })
        .as_ref()
}

fn with_stack_utf16<R>(s: &str, f: impl FnOnce(&[u16]) -> Option<R>) -> Option<R> {
    let mut stack = [0u16; 96];
    let mut n = 0usize;
    for u in s.encode_utf16() {
        if n < stack.len() {
            stack[n] = u;
            n += 1;
        } else {
            let owned: Vec<u16> = s.encode_utf16().collect();
            return f(&owned);
        }
    }
    f(&stack[..n])
}

fn icu_iana_to_windows_tz(iana: &str) -> Option<String> {
    let clean = iana.trim();
    if clean.is_empty() {
        return None;
    }
    let func = icu_procs()?.get_win_id?;
    let mut out = [0u16; 128];
    let mut status: i32 = 0;
    let written = with_stack_utf16(clean, |in_u16| {
        let in_len = i32::try_from(in_u16.len()).ok()?;
        // SAFETY: passes valid UTF-16 input slice and writable stack buffer to ICU.
        Some(unsafe { func(in_u16.as_ptr(), in_len, out.as_mut_ptr(), 128, &mut status) })
    })?;
    if status > 0 || written <= 0 {
        return None;
    }
    let len = usize::try_from(written).ok()?.min(out.len());
    let candidate = String::from_utf16_lossy(&out[..len])
        .trim_end_matches('\0')
        .trim()
        .to_owned();
    (!candidate.is_empty() && find_dynamic_tz_by_key(&candidate).is_some()).then_some(candidate)
}

fn icu_windows_tz_to_iana(win_tz: &str) -> Option<String> {
    let clean = win_tz.trim();
    if clean.is_empty() {
        return None;
    }
    let func = icu_procs()?.get_iana_id?;
    let mut out = [0u16; 128];
    let mut status: i32 = 0;
    let written = with_stack_utf16(clean, |in_u16| {
        let in_len = i32::try_from(in_u16.len()).ok()?;
        // SAFETY: passes valid UTF-16 Windows TZ ID and null region for default ("001") canonical IANA zone.
        Some(unsafe {
            func(
                in_u16.as_ptr(),
                in_len,
                std::ptr::null(),
                out.as_mut_ptr(),
                128,
                &mut status,
            )
        })
    })?;
    if status > 0 || written <= 0 {
        return None;
    }
    let len = usize::try_from(written).ok()?.min(out.len());
    let candidate = String::from_utf16_lossy(&out[..len])
        .trim_end_matches('\0')
        .trim()
        .to_owned();
    (!candidate.is_empty()).then_some(candidate)
}

/// Resolve an arbitrary IANA TimeZone identifier to an active Windows TimeZone ID.
///
/// Uses Windows native `icu.dll` (`ucal_getWindowsTimeZoneID`, ~400+ zones) first and validates
/// against the local machine's dynamic registry table, falling back cleanly to the static CLDR list.
#[must_use]
pub fn resolve_iana_to_windows_tz(iana: &str) -> Option<String> {
    if let Some(icu_hit) = icu_iana_to_windows_tz(iana) {
        return Some(icu_hit);
    }
    iana_to_windows_tz(iana).map(str::to_owned)
}

/// Reverse-map a Windows TimeZone ID (e.g. `"China Standard Time"`) back to its canonical IANA ID.
#[must_use]
pub fn windows_tz_to_iana(win_tz: &str) -> Option<String> {
    let clean = win_tz.trim();
    if clean.is_empty() {
        return None;
    }
    if let Some(icu_hit) = icu_windows_tz_to_iana(clean) {
        return Some(icu_hit);
    }
    CLDR_WINDOWS_TO_IANA_FALLBACK
        .iter()
        .find(|&&(w, _)| w.eq_ignore_ascii_case(clean))
        .map(|&(_, iana)| iana.to_owned())
}

/// Query current effective OS UTC offset in signed minutes (e.g. `+480` for UTC+8, `-300` for EST).
#[must_use]
pub fn query_current_tz_utc_bias_minutes() -> Option<i32> {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: `TIME_ZONE_INFORMATION` POD struct zero-initialized before `GetTimeZoneInformation`.
    let mut tzi: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: stack-allocated `TIME_ZONE_INFORMATION` out-parameter.
    let mode = unsafe { GetTimeZoneInformation(&mut tzi) };
    if mode == u32::MAX {
        return None;
    }
    let extra = match mode {
        1 => tzi.StandardBias,
        2 => tzi.DaylightBias,
        _ => 0,
    };
    Some(-(tzi.Bias.saturating_add(extra)))
}

/// Authoritative Windows region / GeoId descriptor for an ISO-3166 country code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryRegionSpec {
    pub country_code: &'static str,
    pub geo_nation_id: u32,
    pub country_name: &'static str,
    pub locale_name: &'static str,
    pub s_language: &'static str,
    pub locale_hex: &'static str,
}

const KNOWN_COUNTRY_REGIONS: &[CountryRegionSpec] = &[
    CountryRegionSpec {
        country_code: "US",
        geo_nation_id: 244,
        country_name: "United States",
        locale_name: "en-US",
        s_language: "ENU",
        locale_hex: "00000409",
    },
    CountryRegionSpec {
        country_code: "CN",
        geo_nation_id: 45,
        country_name: "China",
        locale_name: "zh-CN",
        s_language: "CHS",
        locale_hex: "00000804",
    },
    CountryRegionSpec {
        country_code: "JP",
        geo_nation_id: 122,
        country_name: "Japan",
        locale_name: "ja-JP",
        s_language: "JPN",
        locale_hex: "00000411",
    },
    CountryRegionSpec {
        country_code: "GB",
        geo_nation_id: 242,
        country_name: "United Kingdom",
        locale_name: "en-GB",
        s_language: "ENG",
        locale_hex: "00000809",
    },
    CountryRegionSpec {
        country_code: "SG",
        geo_nation_id: 215,
        country_name: "Singapore",
        locale_name: "en-SG",
        s_language: "ENE",
        locale_hex: "00004809",
    },
    CountryRegionSpec {
        country_code: "HK",
        geo_nation_id: 104,
        country_name: "Hong Kong SAR",
        locale_name: "zh-HK",
        s_language: "ZHH",
        locale_hex: "00000C04",
    },
    CountryRegionSpec {
        country_code: "TW",
        geo_nation_id: 237,
        country_name: "Taiwan",
        locale_name: "zh-TW",
        s_language: "CHT",
        locale_hex: "00000404",
    },
    CountryRegionSpec {
        country_code: "DE",
        geo_nation_id: 94,
        country_name: "Germany",
        locale_name: "de-DE",
        s_language: "DEU",
        locale_hex: "00000407",
    },
    CountryRegionSpec {
        country_code: "FR",
        geo_nation_id: 84,
        country_name: "France",
        locale_name: "fr-FR",
        s_language: "FRA",
        locale_hex: "0000040C",
    },
    CountryRegionSpec {
        country_code: "CA",
        geo_nation_id: 39,
        country_name: "Canada",
        locale_name: "en-CA",
        s_language: "ENC",
        locale_hex: "00001009",
    },
    CountryRegionSpec {
        country_code: "AU",
        geo_nation_id: 12,
        country_name: "Australia",
        locale_name: "en-AU",
        s_language: "ENA",
        locale_hex: "00000C09",
    },
    CountryRegionSpec {
        country_code: "KR",
        geo_nation_id: 134,
        country_name: "Korea",
        locale_name: "ko-KR",
        s_language: "KOR",
        locale_hex: "00000412",
    },
    CountryRegionSpec {
        country_code: "NL",
        geo_nation_id: 176,
        country_name: "Netherlands",
        locale_name: "nl-NL",
        s_language: "NLD",
        locale_hex: "00000413",
    },
    CountryRegionSpec {
        country_code: "IN",
        geo_nation_id: 113,
        country_name: "India",
        locale_name: "en-IN",
        s_language: "ENN",
        locale_hex: "00004009",
    },
    CountryRegionSpec {
        country_code: "BR",
        geo_nation_id: 32,
        country_name: "Brazil",
        locale_name: "pt-BR",
        s_language: "PTB",
        locale_hex: "00000416",
    },
];

/// Owned country/region metadata resolved from Win32 Globalization (`EnumSystemGeoID` + `GetGeoInfoW`)
/// and supplemented by built-in `KNOWN_COUNTRY_REGIONS` locale triplets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryRegionInfo {
    pub country_code: String,
    pub geo_nation_id: u32,
    pub country_name: String,
    pub locale_name: String,
    pub s_language: String,
    pub locale_hex: String,
}

fn query_geo_str(geoid: i32, geo_type: i32) -> Option<String> {
    use windows_sys::Win32::Globalization::GetGeoInfoW;
    let mut buf = [0u16; 128];
    // SAFETY: valid writable UTF-16 buffer for Win32 `GetGeoInfoW`.
    let n = unsafe { GetGeoInfoW(geoid, geo_type, buf.as_mut_ptr(), buf.len() as i32, 0) };
    if n <= 0 {
        return None;
    }
    let len = (n as usize).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..len])
        .trim_end_matches('\0')
        .trim()
        .to_owned();
    (!s.is_empty()).then_some(s)
}

fn cached_win32_geo_table() -> &'static Vec<(String, u32, String)> {
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Globalization::{
        EnumSystemGeoID, GEOCLASS_NATION, GEO_FRIENDLYNAME, GEO_ISO2,
    };

    static COLLECTOR: Mutex<Vec<(String, u32, String)>> = Mutex::new(Vec::new());
    static TABLE: OnceLock<Vec<(String, u32, String)>> = OnceLock::new();

    unsafe extern "system" fn geo_enum_cb(geoid: i32) -> i32 {
        if geoid > 0 {
            if let Some(iso2) = query_geo_str(geoid, GEO_ISO2) {
                let name = query_geo_str(geoid, GEO_FRIENDLYNAME).unwrap_or_else(|| iso2.clone());
                if let Ok(mut guard) = COLLECTOR.lock() {
                    guard.push((iso2.to_ascii_uppercase(), geoid as u32, name));
                }
            }
        }
        1
    }

    TABLE.get_or_init(|| {
        if let Ok(mut guard) = COLLECTOR.lock() {
            guard.clear();
        }
        // SAFETY: enumerates national GeoIDs via synchronous callback on current thread.
        unsafe {
            let _ = EnumSystemGeoID(GEOCLASS_NATION as u32, 0, Some(geo_enum_cb));
        }
        COLLECTOR
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    })
}

/// Resolve any ISO-3166 alpha-2 country code (`US`, `JP`, `SG`, ...) to its Windows `GeoID` via Win32 Globalization APIs.
#[must_use]
pub fn resolve_country_geo_id_win32(cc: &str) -> Option<u32> {
    let clean = cc.trim().to_ascii_uppercase();
    if clean.is_empty() {
        return None;
    }
    cached_win32_geo_table()
        .iter()
        .find(|(code, _, _)| code == &clean)
        .map(|(_, id, _)| *id)
        .or_else(|| country_code_to_region_info(&clean).map(|r| r.geo_nation_id))
}

/// Resolve region metadata dynamically across all ISO-3166 countries using Win32 `EnumSystemGeoID` + locale fallback.
#[must_use]
pub fn resolve_country_region_info(cc: &str) -> Option<CountryRegionInfo> {
    let clean = cc.trim().to_ascii_uppercase();
    if clean.is_empty() {
        return None;
    }
    let static_hit = country_code_to_region_info(&clean);
    let win32_hit = cached_win32_geo_table()
        .iter()
        .find(|(code, _, _)| code == &clean);
    match (win32_hit, static_hit) {
        (Some((_, gid, cname)), Some(st)) => Some(CountryRegionInfo {
            country_code: clean,
            geo_nation_id: *gid,
            country_name: if cname.is_empty() {
                st.country_name.to_owned()
            } else {
                cname.clone()
            },
            locale_name: st.locale_name.to_owned(),
            s_language: st.s_language.to_owned(),
            locale_hex: st.locale_hex.to_owned(),
        }),
        (Some((_, gid, cname)), None) => Some(CountryRegionInfo {
            country_code: clean,
            geo_nation_id: *gid,
            country_name: cname.clone(),
            locale_name: "en-US".to_owned(),
            s_language: "ENU".to_owned(),
            locale_hex: "00000409".to_owned(),
        }),
        (None, Some(st)) => Some(CountryRegionInfo {
            country_code: st.country_code.to_owned(),
            geo_nation_id: st.geo_nation_id,
            country_name: st.country_name.to_owned(),
            locale_name: st.locale_name.to_owned(),
            s_language: st.s_language.to_owned(),
            locale_hex: st.locale_hex.to_owned(),
        }),
        (None, None) => None,
    }
}

/// Map an ISO-3166 alpha-2 country code (`US`, `JP`, `GB`, ...) to Windows GeoID & Locale metadata.
#[must_use]
pub fn country_code_to_region_info(cc: &str) -> Option<&'static CountryRegionSpec> {
    let clean = cc.trim();
    if clean.is_empty() {
        return None;
    }
    KNOWN_COUNTRY_REGIONS
        .iter()
        .find(|r| r.country_code.eq_ignore_ascii_case(clean))
}

/// Pre-entry baseline snapshot capturing user OS timezone, Locale, GeoId, `HKCU\Environment\TZ`, and WSL timezone.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct EnvTzBaseline {
    pub schema: u8,
    pub override_active: bool,
    pub original_win_tz: String,
    pub original_locale_name: String,
    pub original_s_language: String,
    pub original_locale_hex: String,
    pub original_s_country: Option<String>,
    pub original_geo_nation: Option<String>,
    pub original_env_tz: Option<String>,
    pub original_wslenv_had_tz: bool,
    pub original_wsl_tz: Option<String>,
    pub managed_exit_iana: Option<String>,
    pub managed_exit_country: Option<String>,
    pub captured_utc: String,
    pub updated_utc: String,
}

/// Cross-IL timezone synchronization request file written by Medium-IL `maintd-user` for High-IL `maintd-sys`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TzSyncRequest {
    pub schema: u8,
    pub target_win_tz: String,
    pub target_iana: String,
    pub reason: String,
    pub requested_utc: String,
    pub applied_utc: Option<String>,
    pub applied_ok: Option<bool>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeTzCheckItem {
    pub runtime: String,
    pub ok: bool,
    pub observed: String,
}

/// Structured toolchain & OS timezone probe report detecting drift/conflict between exit network and local probes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainTzProbeReport {
    pub ok: bool,
    pub conflict_detected: bool,
    pub expected_exit_iana: Option<String>,
    pub expected_win_tz: Option<String>,
    pub os_win_tz: String,
    pub os_inferred_iana: Option<String>,
    pub os_utc_bias_minutes: Option<i32>,
    pub hkcu_env_tz: Option<String>,
    pub process_env_tz: Option<String>,
    pub intl_locale_name: String,
    pub geo_nation: Option<String>,
    pub wsl_tz: Option<String>,
    pub baseline_override_active: bool,
    pub conflict_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runtime_checks: Vec<RuntimeTzCheckItem>,
}

/// Read persisted [`EnvTzBaseline`] from disk (`None` if absent/unreadable).
#[must_use]
pub fn read_env_tz_baseline(path: &std::path::Path) -> Option<EnvTzBaseline> {
    maint_core::sync::read_json_no_bom(path).ok()
}

/// Atomically persist [`EnvTzBaseline`] to disk.
pub fn write_env_tz_baseline(
    path: &std::path::Path,
    st: &EnvTzBaseline,
) -> maint_core::error::Result<()> {
    let mut txt = maint_core::to_pretty_json(st).map_err(maint_core::MaintError::from)?;
    txt.push('\n');
    maint_core::sync::write_atomic_utf8(path, &txt)
}

/// Read persisted [`TzSyncRequest`] from disk (`None` if absent/unreadable).
#[must_use]
pub fn read_tz_sync_request(path: &std::path::Path) -> Option<TzSyncRequest> {
    maint_core::sync::read_json_no_bom(path).ok()
}

/// Atomically persist [`TzSyncRequest`] to disk.
pub fn write_tz_sync_request(
    path: &std::path::Path,
    req: &TzSyncRequest,
) -> maint_core::error::Result<()> {
    let mut txt = maint_core::to_pretty_json(req).map_err(maint_core::MaintError::from)?;
    txt.push('\n');
    maint_core::sync::write_atomic_utf8(path, &txt)
}

/// Read current `HKCU\Environment\TZ` value (`None` when unset or empty).
#[must_use]
pub fn read_hkcu_env_tz() -> Option<String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let env_k = hkcu
        .open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ)
        .ok()?;
    env_k
        .get_value::<String, _>("TZ")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Compute the next `WSLENV` string when adding (`TZ/u`) or removing (`TZ`/`TZ/u`),
/// returning `Some(new_val)` (possibly empty if nothing remains) only if it changed.
fn update_wslenv_tz_list(cur: &str, add_tz: bool) -> Option<String> {
    if add_tz {
        let mut parts: Vec<&str> = cur.split(':').filter(|s| !s.is_empty()).collect();
        if parts.iter().any(|p| p == &"TZ/u" || p == &"TZ") {
            return None;
        }
        parts.push("TZ/u");
        Some(parts.join(":"))
    } else {
        let parts: Vec<&str> = cur
            .split(':')
            .filter(|s| !s.is_empty() && *s != "TZ/u" && *s != "TZ")
            .collect();
        let next = parts.join(":");
        (next != cur).then_some(next)
    }
}

/// Set or delete `HKCU\Environment\TZ` (and optionally add/remove `TZ` in `WSLENV`) without redundant writes.
/// Returns `true` when registry state actually changed.
pub fn apply_hkcu_env_tz(target_iana: Option<&str>, manage_wslenv: bool, dry_run: bool) -> bool {
    use crate::reg_helpers::{reg_del_if_present, reg_set_str_if_diff};
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let flags = if dry_run {
        KEY_READ
    } else {
        KEY_READ | KEY_WRITE
    };
    let Ok(env_k) =
        hkcu.open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, flags)
    else {
        return false;
    };
    let mut changed = false;
    match target_iana.map(str::trim).filter(|s| !s.is_empty()) {
        Some(want_tz) => {
            if dry_run {
                changed |= env_k
                    .get_value::<String, _>("TZ")
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    != Some(want_tz);
            } else {
                changed |= reg_set_str_if_diff(&env_k, "TZ", want_tz);
            }
            if manage_wslenv {
                let cur_wsl = env_k.get_value::<String, _>("WSLENV").unwrap_or_default();
                if let Some(want_wsl) = update_wslenv_tz_list(&cur_wsl, true) {
                    if dry_run || env_k.set_value("WSLENV", &want_wsl).is_ok() {
                        changed = true;
                    }
                }
            }
        }
        None => {
            let cur_tz = env_k.get_value::<String, _>("TZ").ok();
            if cur_tz.is_some() && (dry_run || reg_del_if_present(&env_k, "TZ")) {
                changed = true;
            }
            if manage_wslenv {
                if let Ok(cur_wsl) = env_k.get_value::<String, _>("WSLENV") {
                    if let Some(want_wsl) = update_wslenv_tz_list(&cur_wsl, false) {
                        let ok = if dry_run {
                            true
                        } else if want_wsl.is_empty() {
                            env_k.delete_value("WSLENV").is_ok()
                        } else {
                            env_k.set_value("WSLENV", &want_wsl).is_ok()
                        };
                        if ok {
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    if changed && !dry_run {
        crate::network_win::broadcast_setting_change("Environment");
    }
    changed
}

/// Capture live user International + Geo registry baseline fields alongside `WinTZ` and `TZ` env.
#[must_use]
pub fn snapshot_current_env_tz_baseline(wsl_tz: Option<String>) -> EnvTzBaseline {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut b = EnvTzBaseline {
        schema: 1,
        override_active: false,
        original_win_tz: query_current_windows_tz(),
        original_env_tz: read_hkcu_env_tz(),
        original_wsl_tz: wsl_tz,
        captured_utc: maint_core::now_iso_utc(),
        updated_utc: maint_core::now_iso_utc(),
        ..Default::default()
    };
    if let Ok(env_k) =
        hkcu.open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ)
    {
        let cur_wsl = env_k.get_value::<String, _>("WSLENV").unwrap_or_default();
        b.original_wslenv_had_tz = cur_wsl.split(':').any(|p| p == "TZ" || p == "TZ/u");
    }
    if let Ok(intl) =
        hkcu.open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_SUBKEY, KEY_READ)
    {
        b.original_locale_name = intl
            .get_value::<String, _>("LocaleName")
            .unwrap_or_default();
        b.original_s_language = intl.get_value::<String, _>("sLanguage").unwrap_or_default();
        b.original_locale_hex = intl.get_value::<String, _>("Locale").unwrap_or_default();
        b.original_s_country = intl.get_value::<String, _>("sCountry").ok();
    }
    if let Ok(geo) =
        hkcu.open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_GEO_SUBKEY, KEY_READ)
    {
        b.original_geo_nation = geo.get_value::<String, _>("Nation").ok();
    }
    b
}

/// Apply International (`LocaleName`, `sLanguage`, `Locale`, optional `sCountry`) and `Geo\Nation` updates.
pub fn apply_locale_and_geo(
    locale: &maint_core::config::LocaleTriplet,
    s_country: Option<&str>,
    geo_nation: Option<&str>,
) -> bool {
    use crate::reg_helpers::reg_set_str_if_diff;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut changed = false;
    if let Ok(intl) = hkcu.open_subkey_with_flags(
        crate::constants::REG_INTERNATIONAL_SUBKEY,
        KEY_READ | KEY_WRITE,
    ) {
        if !locale.locale_name.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "LocaleName", &locale.locale_name);
        }
        if !locale.s_language.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "sLanguage", &locale.s_language);
        }
        if !locale.locale_hex.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "Locale", &locale.locale_hex);
        }
        if let Some(sc) = s_country.map(str::trim).filter(|s| !s.is_empty()) {
            changed |= reg_set_str_if_diff(&intl, "sCountry", sc);
        }
    }
    if let Some(nat) = geo_nation.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok((geo, _)) = hkcu.create_subkey_with_flags(
            crate::constants::REG_INTERNATIONAL_GEO_SUBKEY,
            KEY_READ | KEY_WRITE,
        ) {
            changed |= reg_set_str_if_diff(&geo, "Nation", nat);
        }
    }
    if changed {
        crate::network_win::broadcast_setting_change("intl");
    }
    changed
}

/// Input snapshot for [`evaluate_tz_conflicts_for_mode`].
pub struct TzConflictInput<'a> {
    pub expected_exit_iana: Option<&'a str>,
    pub expected_win_tz: Option<&'a str>,
    pub os_win_tz: &'a str,
    pub os_inferred_iana: Option<&'a str>,
    pub hkcu_env_tz: Option<&'a str>,
    pub process_env_tz: Option<&'a str>,
    pub wsl_tz: Option<&'a str>,
    pub require_hkcu_tz: bool,
    pub include_process_env: bool,
}

/// Mode-aware conflict classifier comparing expected exit zone against OS, HKCU env, process env, and WSL zones.
///
/// Allows background daemon repair checks to pass `require_hkcu_tz` and `include_process_env = false`
/// so inherited parent-shell `TZ` variables do not trigger endless repair loops.
#[must_use]
pub fn evaluate_tz_conflicts_for_mode(input: &TzConflictInput<'_>) -> Vec<String> {
    let mut reasons = Vec::new();
    let Some(exp_iana) = input
        .expected_exit_iana
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        // Without an active expected exit IANA, check OS vs user `HKCU\TZ` divergence.
        if let (Some(os_iana), Some(env_tz)) = (
            input
                .os_inferred_iana
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            input.hkcu_env_tz.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            if !os_iana.eq_ignore_ascii_case(env_tz) {
                reasons.push(format!("hkcu_env_tz_mismatch({env_tz} != {os_iana})"));
            }
        }
        return reasons;
    };

    if let Some(exp_w) = input
        .expected_win_tz
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !input.os_win_tz.eq_ignore_ascii_case(exp_w) {
            reasons.push(format!(
                "os_win_tz_mismatch({} != {exp_w})",
                input.os_win_tz
            ));
        }
    }
    if input.require_hkcu_tz {
        match input.hkcu_env_tz.map(str::trim).filter(|s| !s.is_empty()) {
            Some(env_tz) if !env_tz.eq_ignore_ascii_case(exp_iana) => {
                reasons.push(format!("hkcu_env_tz_conflict({env_tz} != {exp_iana})"));
            }
            None => {
                reasons.push("hkcu_env_tz_unset".to_owned());
            }
            _ => {}
        }
    }
    if input.include_process_env {
        if let Some(ptz) = input
            .process_env_tz
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !ptz.eq_ignore_ascii_case(exp_iana) {
                reasons.push(format!("process_env_tz_conflict({ptz} != {exp_iana})"));
            }
        }
    }
    if let Some(wtz) = input.wsl_tz.map(str::trim).filter(|s| !s.is_empty()) {
        if !wtz.eq_ignore_ascii_case(exp_iana) {
            reasons.push(format!("wsl_tz_conflict({wtz} != {exp_iana})"));
        }
    }
    reasons
}

/// Pure conflict classifier comparing expected exit zone against OS, HKCU env, process env, and WSL zones.
#[must_use]
pub fn evaluate_tz_conflicts(
    expected_exit_iana: Option<&str>,
    expected_win_tz: Option<&str>,
    os_win_tz: &str,
    os_inferred_iana: Option<&str>,
    hkcu_env_tz: Option<&str>,
    process_env_tz: Option<&str>,
    wsl_tz: Option<&str>,
) -> Vec<String> {
    evaluate_tz_conflicts_for_mode(&TzConflictInput {
        expected_exit_iana,
        expected_win_tz,
        os_win_tz,
        os_inferred_iana,
        hkcu_env_tz,
        process_env_tz,
        wsl_tz,
        require_hkcu_tz: true,
        include_process_env: true,
    })
}

/// Tier-1 zero-subprocess probe inspecting OS, HKCU Environment, Process Env, International/Geo, and optional baseline.
#[must_use]
pub fn probe_toolchain_timezone(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
) -> ToolchainTzProbeReport {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    use winreg::RegKey;

    let baseline = baseline_path.and_then(read_env_tz_baseline);
    let eff_exit_iana = expected_exit_iana
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            baseline
                .as_ref()
                .filter(|b| b.override_active)
                .and_then(|b| b.managed_exit_iana.clone())
        });
    let expected_win_tz = eff_exit_iana
        .as_deref()
        .and_then(resolve_iana_to_windows_tz);
    let os_win_tz = query_current_windows_tz();
    let os_inferred_iana = windows_tz_to_iana(&os_win_tz);
    let os_utc_bias_minutes = query_current_tz_utc_bias_minutes();
    let hkcu_env_tz = read_hkcu_env_tz();
    let process_env_tz = std::env::var("TZ")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let intl_locale_name = hkcu
        .open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<String, _>("LocaleName").ok())
        .unwrap_or_default();
    let geo_nation = hkcu
        .open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_GEO_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<String, _>("Nation").ok());
    let wsl_tz = wsl_tz_file_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let conflict_reasons = evaluate_tz_conflicts(
        eff_exit_iana.as_deref(),
        expected_win_tz.as_deref(),
        &os_win_tz,
        os_inferred_iana.as_deref(),
        hkcu_env_tz.as_deref(),
        process_env_tz.as_deref(),
        wsl_tz.as_deref(),
    );
    let conflict_detected = !conflict_reasons.is_empty();

    ToolchainTzProbeReport {
        ok: !conflict_detected,
        conflict_detected,
        expected_exit_iana: eff_exit_iana,
        expected_win_tz,
        os_win_tz,
        os_inferred_iana,
        os_utc_bias_minutes,
        hkcu_env_tz,
        process_env_tz,
        intl_locale_name,
        geo_nation,
        wsl_tz,
        baseline_override_active: baseline.is_some_and(|b| b.override_active),
        conflict_reasons,
        runtime_checks: Vec::new(),
    }
}

/// Tier-2 deep probe (used on explicit `maint tz-probe --deep`): additionally inspects external CLI runtimes (`node` / `python` / configured probes).
#[must_use]
pub fn probe_toolchain_timezone_with_runtimes(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
    deep: bool,
) -> ToolchainTzProbeReport {
    probe_toolchain_timezone_with_specs(
        expected_exit_iana,
        baseline_path,
        wsl_tz_file_path,
        deep,
        &[],
    )
}

/// Tier-2 deep probe accepting custom [`maint_core::config::ToolchainProbeSpec`] commands alongside built-in runtimes.
#[must_use]
pub fn probe_toolchain_timezone_with_specs(
    expected_exit_iana: Option<&str>,
    baseline_path: Option<&std::path::Path>,
    wsl_tz_file_path: Option<&std::path::Path>,
    deep: bool,
    custom_probes: &[maint_core::config::ToolchainProbeSpec],
) -> ToolchainTzProbeReport {
    let mut rep = probe_toolchain_timezone(expected_exit_iana, baseline_path, wsl_tz_file_path);
    if !deep {
        return rep;
    }
    let env_tz = rep.hkcu_env_tz.clone();
    let run_probe = |prog: &str, args: &[&str]| -> Option<String> {
        let env_pair = env_tz.as_deref().map(|tz| [("TZ", tz)]);
        let (ok, stdout) = crate::os_env::run_command_capture_with_env_bounded(
            prog,
            args,
            env_pair.as_ref().map(|a| &a[..]),
            None,
            None,
            std::time::Duration::from_secs(
                maint_core::config::catalog::DEFAULT_SUBPROCESS_TIMEOUT_SEC,
            ),
        )?;
        if !ok {
            return None;
        }
        let s = crate::os_env::decode_win_cli_bytes(&stdout)
            .trim()
            .to_owned();
        (!s.is_empty()).then_some(s)
    };
    if let Some(node_tz) = run_probe(
        maint_core::config::catalog::EXE_NODE,
        &[
            "-e",
            "console.log(Intl.DateTimeFormat().resolvedOptions().timeZone)",
        ],
    ) {
        let ok = rep
            .expected_exit_iana
            .as_deref()
            .or(rep.os_inferred_iana.as_deref())
            .is_none_or(|exp| node_tz.eq_ignore_ascii_case(exp));
        if !ok {
            rep.conflict_detected = true;
            rep.ok = false;
            rep.conflict_reasons
                .push(format!("node_intl_tz_conflict({node_tz})"));
        }
        rep.runtime_checks.push(RuntimeTzCheckItem {
            runtime: "node".to_owned(),
            ok,
            observed: node_tz,
        });
    }
    if let Some(py_tz) = run_probe(
        maint_core::config::catalog::EXE_PYTHON,
        &[
            "-c",
            "import datetime; dt=datetime.datetime.now().astimezone(); print(f'{dt.tzname()}|{int(dt.utcoffset().total_seconds()//60)}')",
        ],
    ) {
        let mut ok = true;
        if let (Some(exp_bias), Some((_, obs_bias_s))) =
            (rep.os_utc_bias_minutes, py_tz.split_once('|'))
        {
            if let Ok(obs_bias) = obs_bias_s.trim().parse::<i32>() {
                ok = obs_bias == exp_bias;
            }
        }
        if !ok {
            rep.conflict_detected = true;
            rep.ok = false;
            rep.conflict_reasons
                .push(format!("python_offset_conflict({py_tz})"));
        }
        rep.runtime_checks.push(RuntimeTzCheckItem {
            runtime: "python".to_owned(),
            ok,
            observed: py_tz,
        });
    }
    for spec in custom_probes {
        let exe = spec.executable.trim();
        let id = spec.id.trim();
        if exe.is_empty() || id.is_empty() {
            continue;
        }
        let arg_refs: Vec<&str> = spec.tz_args.iter().map(String::as_str).collect();
        if let Some(obs) = run_probe(exe, &arg_refs) {
            let ok = rep
                .expected_exit_iana
                .as_deref()
                .or(rep.os_inferred_iana.as_deref())
                .is_none_or(|exp| obs.eq_ignore_ascii_case(exp));
            if !ok {
                rep.conflict_detected = true;
                rep.ok = false;
                rep.conflict_reasons
                    .push(format!("{id}_tz_conflict({obs})"));
            }
            rep.runtime_checks.push(RuntimeTzCheckItem {
                runtime: id.to_owned(),
                ok,
                observed: obs,
            });
        }
    }
    rep
}

/// Restore user OS TZ, `International` + `Geo\Nation`, `HKCU\Environment\TZ`, and optionally signal `maintd-sys`
/// strictly from a persisted [`EnvTzBaseline`]. Returns `Ok(true)` if any restoration mutation occurred.
pub fn restore_env_tz_from_baseline(
    baseline_path: &std::path::Path,
    tz_sync_req_path: Option<&std::path::Path>,
    sys_tz_sync_event: Option<&str>,
) -> maint_core::error::Result<bool> {
    let Some(mut bl) = read_env_tz_baseline(baseline_path) else {
        return Ok(false);
    };
    if !bl.override_active {
        return Ok(false);
    }
    let mut changed = false;
    if !bl.original_win_tz.trim().is_empty() {
        let cur_tz = query_current_windows_tz();
        if !cur_tz.eq_ignore_ascii_case(&bl.original_win_tz) {
            if set_windows_tz(&bl.original_win_tz) {
                changed = true;
            } else if let Some(req_p) = tz_sync_req_path {
                let _ = write_tz_sync_request(
                    req_p,
                    &TzSyncRequest {
                        schema: 1,
                        target_win_tz: bl.original_win_tz.clone(),
                        target_iana: windows_tz_to_iana(&bl.original_win_tz).unwrap_or_default(),
                        reason: "baseline_restore".to_owned(),
                        requested_utc: maint_core::now_iso_utc(),
                        applied_utc: None,
                        applied_ok: None,
                    },
                );
                if let Some(ev_name) = sys_tz_sync_event {
                    let _ = crate::sync::NamedEvent::signal_existing(ev_name);
                }
                changed = true;
            }
        }
    }
    let loc = maint_core::config::LocaleTriplet {
        locale_name: bl.original_locale_name.clone(),
        s_language: bl.original_s_language.clone(),
        locale_hex: bl.original_locale_hex.clone(),
    };
    changed |= apply_locale_and_geo(
        &loc,
        bl.original_s_country.as_deref(),
        bl.original_geo_nation.as_deref(),
    );
    changed |= apply_hkcu_env_tz(
        bl.original_env_tz.as_deref(),
        !bl.original_wslenv_had_tz,
        false,
    );
    bl.override_active = false;
    bl.managed_exit_iana = None;
    bl.managed_exit_country = None;
    bl.updated_utc = maint_core::now_iso_utc();
    write_env_tz_baseline(baseline_path, &bl)?;
    Ok(changed)
}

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
        assert_eq!(
            resolve_iana_to_windows_tz("America/New_York").as_deref(),
            Some("Eastern Standard Time")
        );
        assert_eq!(
            country_code_to_region_info("US").map(|r| r.geo_nation_id),
            Some(244)
        );
        assert_eq!(
            country_code_to_region_info("jp").map(|r| (r.geo_nation_id, r.locale_name)),
            Some((122, "ja-JP"))
        );
    }

    #[test]
    fn evaluate_tz_conflicts_catches_us_exit_vs_cn_toolchain_probe() {
        let issues = evaluate_tz_conflicts(
            Some("America/New_York"),
            Some("Eastern Standard Time"),
            "China Standard Time",
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
        );
        assert!(issues.iter().any(|r| r.contains("os_win_tz_mismatch")));
        assert!(issues.iter().any(|r| r.contains("hkcu_env_tz_conflict")));
        assert!(issues.iter().any(|r| r.contains("process_env_tz_conflict")));
        assert!(issues.iter().any(|r| r.contains("wsl_tz_conflict")));

        let aligned = evaluate_tz_conflicts(
            Some("America/New_York"),
            Some("Eastern Standard Time"),
            "Eastern Standard Time",
            Some("America/New_York"),
            Some("America/New_York"),
            None,
            Some("America/New_York"),
        );
        assert!(aligned.is_empty());

        // Background mode: skip HKCU check when toolchain override disabled, and skip inherited process TZ.
        let daemon_ok = evaluate_tz_conflicts_for_mode(&TzConflictInput {
            expected_exit_iana: Some("America/New_York"),
            expected_win_tz: Some("Eastern Standard Time"),
            os_win_tz: "Eastern Standard Time",
            os_inferred_iana: Some("America/New_York"),
            hkcu_env_tz: None,
            process_env_tz: Some("Asia/Shanghai"),
            wsl_tz: Some("America/New_York"),
            require_hkcu_tz: false,
            include_process_env: false,
        });
        assert!(daemon_ok.is_empty());

        // Neutral mode detects orphan HKCU TZ divergence against OS TZ.
        let orphan = evaluate_tz_conflicts(
            None,
            None,
            "China Standard Time",
            Some("Asia/Shanghai"),
            Some("America/New_York"),
            None,
            None,
        );
        assert!(orphan.iter().any(|r| r.contains("hkcu_env_tz_mismatch")));
    }

    #[test]
    fn wslenv_list_and_icu_tz_boundaries() {
        assert_eq!(update_wslenv_tz_list("", true), Some("TZ/u".to_owned()));
        assert_eq!(
            update_wslenv_tz_list("BASH_ENV", true),
            Some("BASH_ENV:TZ/u".to_owned())
        );
        assert_eq!(update_wslenv_tz_list("BASH_ENV:TZ/u", true), None);
        assert_eq!(
            update_wslenv_tz_list("BASH_ENV:TZ/u", false),
            Some("BASH_ENV".to_owned())
        );
        assert_eq!(update_wslenv_tz_list("TZ/u", false), Some(String::new()));
        assert_eq!(update_wslenv_tz_list("BASH_ENV", false), None);

        // Verify ICU DLL resolves non-CLDR-table zones cleanly on Windows.
        assert_eq!(resolve_iana_to_windows_tz("").as_deref(), None);
        assert!(resolve_iana_to_windows_tz("Europe/Berlin").is_some());
        assert!(windows_tz_to_iana("China Standard Time").is_some());
        assert_eq!(windows_tz_to_iana(""), None);
    }
}
