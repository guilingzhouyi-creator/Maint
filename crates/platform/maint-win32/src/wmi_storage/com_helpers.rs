use crate::os_env::ComGuard;
use maint_core::error::MaintError;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows::Win32::System::Ole::{
    SafeArrayAccessData, SafeArrayGetDim, SafeArrayGetLBound, SafeArrayGetUBound,
    SafeArrayUnaccessData,
};
use windows::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_NULL, VT_UI1, VT_UI2, VT_UI4,
    VariantClear,
};
use windows::Win32::System::Wmi::{IWbemClassObject, IWbemLocator, IWbemServices, WbemLocator};
use windows::core::{BSTR, PCWSTR};

pub(super) const RPC_C_AUTHN_WINNT_U32: u32 = 10;
pub(super) const RPC_C_AUTHZ_NONE_U32: u32 = 0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct PhysicalDiskHealth {
    pub id: String,
    pub name: String,
    pub media: String,
    pub bus: String,
    pub size_gb: f64,
    pub health: String,
    #[serde(rename = "temperatureC", skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<i64>,
    #[serde(rename = "wearPct", skip_serializing_if = "Option::is_none")]
    pub wear_pct: Option<u64>,
    #[serde(
        rename = "readErrorsUncorrected",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_errors_uncorrected: Option<u64>,
    #[serde(rename = "powerOnHours", skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VideoAdapterStatus {
    pub name: String,
    pub driver: String,
    pub status: String,
    pub vram_mb: u64,
    #[serde(rename = "vramUsedMb", skip_serializing_if = "Option::is_none")]
    pub vram_used_mb: Option<u64>,
    #[serde(rename = "vramBudgetMb", skip_serializing_if = "Option::is_none")]
    pub vram_budget_mb: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VolumeDevDriveInfo {
    pub drive_letter: String,
    pub filesystem: String,
    pub file_system_type: i64,
    pub volume_flags: u32,
    pub health_status: i64,
    pub is_dev_drive: bool,
    #[serde(rename = "devVolumeFlag", skip_serializing_if = "Option::is_none")]
    pub dev_volume_flag: Option<bool>,
    #[serde(rename = "defenderAsyncFilter")]
    pub defender_async_filter: Option<bool>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MmAgentStatus {
    pub memory_compression: bool,
    pub page_combining: bool,
    pub application_launch_prefetching: bool,
    pub operation_api: bool,
    pub max_operation_api_files: u64,
}

pub(super) struct VariantGuard(pub(super) VARIANT);

impl Drop for VariantGuard {
    fn drop(&mut self) {
        // SAFETY: frees owned COM VARIANT members (`BSTR`/`SAFEARRAY`/`IUnknown`) once.
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

struct SafeArrayAccessGuard(*mut SAFEARRAY);

impl Drop for SafeArrayAccessGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: balances prior `SafeArrayAccessData(self.0, ..)` on this pointer.
            unsafe {
                let _ = SafeArrayUnaccessData(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DefenderPreferenceWmi {
    pub rtp_enabled: Option<bool>,
    pub dev_drive_protection: Option<bool>,
    pub scan_avg_cpu_factor: Option<u32>,
    pub exclusion_paths_count: Option<usize>,
    pub exclusion_procs_count: Option<usize>,
}

/// Interpret raw `MSFT_MpPreference` exclusion strings, returning `None` when Defender masks values in Medium IL.
#[must_use]
pub fn parse_mp_preference_exclusion_items(items: &[String]) -> Option<usize> {
    if items.iter().any(|s| {
        let low = s.trim().to_ascii_lowercase();
        low.starts_with("n/a:") || low.contains("must be an administrator")
    }) {
        return None;
    }
    Some(items.iter().filter(|s| !s.trim().is_empty()).count())
}

pub(super) fn get_prop_opt_i64(obj: &IWbemClassObject, name: &str) -> Option<i64> {
    let mut v = VARIANT::default();
    // SAFETY: `with_wide_nul` supplies NUL-terminated UTF-16 property name; `VariantGuard` clears returned `VARIANT`.
    let ok = crate::os_env::with_wide_nul(name, |wp| unsafe {
        obj.Get(windows::core::PCWSTR(wp), 0, &mut v, None, None)
            .is_ok()
    });
    if !ok {
        return None;
    }
    let guard = VariantGuard(v);
    // SAFETY: reads COM VARIANT tag and integer/bool union fields without assuming ownership transfer.
    unsafe {
        let vt = guard.0.Anonymous.Anonymous.vt;
        if vt == VT_NULL || vt == VT_EMPTY {
            return None;
        }
        if vt == VT_BOOL {
            return Some(i64::from(bool::from(
                guard.0.Anonymous.Anonymous.Anonymous.boolVal,
            )));
        }
        if vt == VT_I4 {
            return Some(guard.0.Anonymous.Anonymous.Anonymous.lVal as i64);
        }
        if vt == VT_UI4 {
            return Some(guard.0.Anonymous.Anonymous.Anonymous.ulVal as i64);
        }
        if vt == VT_I2 {
            return Some(guard.0.Anonymous.Anonymous.Anonymous.iVal as i64);
        }
        if vt == VT_UI2 {
            return Some(guard.0.Anonymous.Anonymous.Anonymous.uiVal as i64);
        }
        if vt == VT_UI1 {
            return Some(guard.0.Anonymous.Anonymous.Anonymous.bVal as i64);
        }
        if vt == VT_BSTR {
            return guard
                .0
                .Anonymous
                .Anonymous
                .Anonymous
                .bstrVal
                .display()
                .to_string()
                .trim()
                .parse::<i64>()
                .ok();
        }
        None
    }
}

pub(super) fn read_prop_bstr_vec(obj: &IWbemClassObject, name: &str) -> Option<Vec<String>> {
    let mut v = VARIANT::default();
    // SAFETY: `with_wide_nul` supplies NUL-terminated UTF-16 property name; `VariantGuard` frees `SAFEARRAY`/`BSTR`.
    let ok = crate::os_env::with_wide_nul(name, |wp| unsafe {
        obj.Get(windows::core::PCWSTR(wp), 0, &mut v, None, None)
            .is_ok()
    });
    if !ok {
        return None;
    }
    let guard = VariantGuard(v);
    // SAFETY: checks VARIANT tag before reading `bstrVal` or locking 1D `BSTR` SAFEARRAY.
    unsafe {
        let inner = &*(guard.0.Anonymous.Anonymous);
        let vt = inner.vt;
        if vt == VT_NULL || vt == VT_EMPTY {
            return None;
        }
        if vt == VT_BSTR {
            return Some(vec![inner.Anonymous.bstrVal.display().to_string()]);
        }
        if vt.0 != (VT_ARRAY.0 | VT_BSTR.0) {
            return None;
        }
        let psa = inner.Anonymous.parray;
        if psa.is_null() || SafeArrayGetDim(psa) != 1 {
            return None;
        }
        let lb = SafeArrayGetLBound(psa, 1).ok()?;
        let ub = SafeArrayGetUBound(psa, 1).ok()?;
        if ub < lb {
            return Some(Vec::new());
        }
        let count = usize::try_from(ub.saturating_sub(lb).saturating_add(1))
            .ok()?
            .min(65_536);
        let mut raw_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        SafeArrayAccessData(psa, &mut raw_ptr).ok()?;
        let _sa_guard = SafeArrayAccessGuard(psa);
        if raw_ptr.is_null() {
            return Some(Vec::new());
        }
        let bstrs = std::slice::from_raw_parts(raw_ptr.cast::<*const u16>(), count);
        let mut out = Vec::with_capacity(count);
        for &ptr in bstrs {
            if !ptr.is_null()
                && let Ok(s) = PCWSTR(ptr).to_string()
            {
                out.push(s);
            }
        }
        Some(out)
    }
}
pub(super) fn init_com_security_guard() -> Option<ComGuard> {
    ComGuard::init_multithreaded().ok()
}

fn bstr_or_empty(v: &VARIANT) -> String {
    // SAFETY: `VARIANT` union read guarded strictly by `vt == VT_BSTR` tag check.
    unsafe {
        if v.Anonymous.Anonymous.vt == VT_BSTR {
            return v
                .Anonymous
                .Anonymous
                .Anonymous
                .bstrVal
                .display()
                .to_string();
        }
    }
    String::new()
}

fn i64_or_default(v: &VARIANT, default: i64) -> i64 {
    // SAFETY: each `VARIANT` union arm read is guarded strictly by matching `vt` variant tag.
    unsafe {
        let vt = v.Anonymous.Anonymous.vt;
        if vt == VT_I4 {
            v.Anonymous.Anonymous.Anonymous.lVal as i64
        } else if vt == VT_UI4 {
            v.Anonymous.Anonymous.Anonymous.ulVal as i64
        } else if vt == VT_I2 {
            v.Anonymous.Anonymous.Anonymous.iVal as i64
        } else if vt == VT_UI2 {
            v.Anonymous.Anonymous.Anonymous.uiVal as i64
        } else if vt == VT_UI1 {
            v.Anonymous.Anonymous.Anonymous.bVal as i64
        } else if vt == VT_BOOL {
            i64::from(bool::from(v.Anonymous.Anonymous.Anonymous.boolVal))
        } else if vt == VT_BSTR {
            v.Anonymous
                .Anonymous
                .Anonymous
                .bstrVal
                .display()
                .to_string()
                .parse::<i64>()
                .unwrap_or(default)
        } else {
            default
        }
    }
}

pub(super) fn get_prop_str(obj: &IWbemClassObject, name: &str) -> String {
    let mut v = VARIANT::default();
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wname` is NUL-terminated UTF-16; `VariantClear` releases returned COM `VARIANT`.
    unsafe {
        if obj
            .Get(windows::core::PCWSTR(wname.as_ptr()), 0, &mut v, None, None)
            .is_ok()
        {
            let s = bstr_or_empty(&v);
            let _ = VariantClear(&mut v);
            return s;
        }
    }
    String::new()
}

pub(super) fn get_prop_i64(obj: &IWbemClassObject, name: &str, default: i64) -> i64 {
    let mut v = VARIANT::default();
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wname` is NUL-terminated; `VariantClear` runs unconditionally on success.
    unsafe {
        if obj
            .Get(windows::core::PCWSTR(wname.as_ptr()), 0, &mut v, None, None)
            .is_ok()
        {
            let val = i64_or_default(&v, default);
            let _ = VariantClear(&mut v);
            return val;
        }
    }
    default
}

pub(super) fn connect_wmi_namespace(
    ns_str: &str,
) -> std::result::Result<IWbemServices, MaintError> {
    // SAFETY: local in-proc WMI locator + service connection on caller-initialized COM apartment.
    let locator: IWbemLocator = unsafe {
        CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
    }
    .map_err(|e| MaintError::Win32 {
        api: "CoCreateInstance(WbemLocator)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let ns = BSTR::from(ns_str);
    // SAFETY: `ns` is valid WMI namespace BSTR.
    let svc = unsafe {
        locator.ConnectServer(
            &ns,
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "IWbemLocator::ConnectServer",
        code: e.code().0 as u32,
        detail: format!("{ns_str}: {e}"),
    })?;
    // SAFETY: applies standard WMI impersonation/auth proxy blanket on `svc`.
    let _ = unsafe {
        CoSetProxyBlanket(
            &svc,
            RPC_C_AUTHN_WINNT_U32,
            RPC_C_AUTHZ_NONE_U32,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    };
    Ok(svc)
}
