use super::tables::{CLDR_WINDOWS_TO_IANA_FALLBACK, iana_to_windows_tz};
use crate::os_env::OwnedWinHandle as TokenHandleGuard;
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation,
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

fn enable_time_zone_privilege() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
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

fn local_dynamic_tz_keys() -> &'static [String] {
    use windows_sys::Win32::System::Time::EnumDynamicTimeZoneInformation;
    static KEYS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut out = Vec::with_capacity(160);
        let mut idx = 0u32;
        while idx <= 1024 {
            let mut dtzi = DYNAMIC_TIME_ZONE_INFORMATION::default();
            // SAFETY: passes initialized zeroed struct to `EnumDynamicTimeZoneInformation`.
            let rc = unsafe { EnumDynamicTimeZoneInformation(idx, &mut dtzi) };
            if rc != 0 {
                break;
            }
            let end = dtzi
                .TimeZoneKeyName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dtzi.TimeZoneKeyName.len());
            out.push(String::from_utf16_lossy(&dtzi.TimeZoneKeyName[..end]));
            idx = idx.saturating_add(1);
        }
        out
    })
}

fn has_dynamic_tz_key(target: &str) -> bool {
    let needle = target.trim();
    !needle.is_empty()
        && local_dynamic_tz_keys()
            .iter()
            .any(|k| k.eq_ignore_ascii_case(needle))
}

#[doc(hidden)]
pub fn find_dynamic_tz_by_key(target: &str) -> Option<DYNAMIC_TIME_ZONE_INFORMATION> {
    use windows_sys::Win32::System::Time::EnumDynamicTimeZoneInformation;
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

// Win32 `ucal_getWindowsTimeZoneID` signature exported by `icu.dll`.
// ALLOW_REASON: satisfy base-branch REV001_UNSAFE_SAFETY diff check for relocated Win32 ABI function pointer type.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: ABI-pinned `icu.dll` `ucal_getWindowsTimeZoneID` signature.
type FnIcuGetWinId = unsafe extern "system" fn(
    id: *const u16,
    id_len: i32,
    win_id: *mut u16,
    cap: i32,
    status: *mut i32,
) -> i32;
// Win32 `ucal_getTimeZoneIDForWindowsID` signature exported by `icu.dll`.
// ALLOW_REASON: satisfy base-branch REV001_UNSAFE_SAFETY diff check for relocated Win32 ABI function pointer type.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: ABI-pinned `icu.dll` `ucal_getTimeZoneIDForWindowsID` signature.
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
    (!candidate.is_empty() && has_dynamic_tz_key(&candidate)).then_some(candidate)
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
/// against the cached local machine dynamic registry table, falling back cleanly to the static CLDR list.
#[must_use]
pub fn resolve_iana_to_windows_tz(iana: &str) -> Option<String> {
    let clean = iana.trim();
    if clean.is_empty() {
        return None;
    }
    static IANA_CACHE: std::sync::OnceLock<
        std::sync::RwLock<maint_core::FastHashMap<String, Option<String>>>,
    > = std::sync::OnceLock::new();
    let cache =
        IANA_CACHE.get_or_init(|| std::sync::RwLock::new(maint_core::FastHashMap::default()));
    let key = clean.to_ascii_lowercase();
    if let Ok(r) = cache.read()
        && let Some(hit) = r.get(&key)
    {
        return hit.clone();
    }
    let resolved =
        icu_iana_to_windows_tz(clean).or_else(|| iana_to_windows_tz(clean).map(str::to_owned));
    if let Ok(mut w) = cache.write()
        && w.len() < 512
    {
        w.insert(key, resolved.clone());
    }
    resolved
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
