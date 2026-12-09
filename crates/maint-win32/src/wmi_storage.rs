use crate::os_env::ComGuard;
use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows::core::{Interface, BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoSetProxyBlanket, CLSCTX_INPROC_SERVER, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows::Win32::System::Ole::{
    SafeArrayAccessData, SafeArrayCreateVector, SafeArrayGetDim, SafeArrayGetLBound,
    SafeArrayGetUBound, SafeArrayPutElement, SafeArrayUnaccessData,
};
use windows::Win32::System::Variant::{
    VariantClear, VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_NULL, VT_UI1,
    VT_UI2, VT_UI4, VT_UNKNOWN,
};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY,
};

const RPC_C_AUTHN_WINNT_U32: u32 = 10;
const RPC_C_AUTHZ_NONE_U32: u32 = 0;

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

struct VariantGuard(VARIANT);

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

fn get_prop_opt_i64(obj: &IWbemClassObject, name: &str) -> Option<i64> {
    let mut v = VARIANT::default();
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wname` is NUL-terminated; `VariantGuard` clears the returned COM `VARIANT`.
    let ok = unsafe {
        obj.Get(windows::core::PCWSTR(wname.as_ptr()), 0, &mut v, None, None)
            .is_ok()
    };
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
                .to_string()
                .trim()
                .parse::<i64>()
                .ok();
        }
        None
    }
}

fn read_prop_bstr_vec(obj: &IWbemClassObject, name: &str) -> Option<Vec<String>> {
    let mut v = VARIANT::default();
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wname` is NUL-terminated; `VariantGuard` frees `SAFEARRAY`/`BSTR` on exit.
    let ok = unsafe {
        obj.Get(windows::core::PCWSTR(wname.as_ptr()), 0, &mut v, None, None)
            .is_ok()
    };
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
            return Some(vec![inner.Anonymous.bstrVal.to_string()]);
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
            if !ptr.is_null() {
                if let Ok(s) = PCWSTR(ptr).to_string() {
                    out.push(s);
                }
            }
        }
        Some(out)
    }
}

/// Read-only fallback querying `root\Microsoft\Windows\Defender::MSFT_MpPreference` for fields readable in Medium IL.
#[must_use]
pub fn query_defender_preference_wmi() -> Option<DefenderPreferenceWmi> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"root\Microsoft\Windows\Defender").ok()?;
    let wql = BSTR::from("WQL");
    let q = BSTR::from(
        "SELECT DisableRealtimeMonitoring, EnableDevDriveProtection, ScanAvgCPULoadFactor, ExclusionPath, ExclusionProcess FROM MSFT_MpPreference",
    );
    // SAFETY: read-only Defender WMI query with bounded single-instance fetch.
    let enm = unsafe {
        svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .ok()?;
    let mut objs: [Option<IWbemClassObject>; 1] = [None];
    let mut ret = 0u32;
    // SAFETY: fetches first `MSFT_MpPreference` instance if accessible with bounded timeout.
    let ok = unsafe {
        enm.Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
            .is_ok()
            && ret > 0
    };
    if !ok {
        return None;
    }
    let obj = objs[0].as_ref()?;
    let rtp_enabled = get_prop_opt_i64(obj, "DisableRealtimeMonitoring").map(|v| v == 0);
    let dev_drive_protection = get_prop_opt_i64(obj, "EnableDevDriveProtection").map(|v| v != 0);
    let scan_avg_cpu_factor =
        get_prop_opt_i64(obj, "ScanAvgCPULoadFactor").and_then(|v| u32::try_from(v.max(0)).ok());
    let exclusion_paths_count = read_prop_bstr_vec(obj, "ExclusionPath")
        .and_then(|v| parse_mp_preference_exclusion_items(&v));
    let exclusion_procs_count = read_prop_bstr_vec(obj, "ExclusionProcess")
        .and_then(|v| parse_mp_preference_exclusion_items(&v));
    Some(DefenderPreferenceWmi {
        rtp_enabled,
        dev_drive_protection,
        scan_avg_cpu_factor,
        exclusion_paths_count,
        exclusion_procs_count,
    })
}

fn init_com_security_guard() -> Option<ComGuard> {
    ComGuard::init_multithreaded().ok()
}

fn bstr_or_empty(v: &VARIANT) -> String {
    // SAFETY: `VARIANT` union read guarded strictly by `vt == VT_BSTR` tag check.
    unsafe {
        if v.Anonymous.Anonymous.vt == VT_BSTR {
            return v.Anonymous.Anonymous.Anonymous.bstrVal.to_string();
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
                .to_string()
                .parse::<i64>()
                .unwrap_or(default)
        } else {
            default
        }
    }
}

fn get_prop_str(obj: &IWbemClassObject, name: &str) -> String {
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

fn get_prop_i64(obj: &IWbemClassObject, name: &str, default: i64) -> i64 {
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

fn connect_wmi_namespace(ns_str: &str) -> std::result::Result<IWbemServices, MaintError> {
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

/// Query hardware storage health from `root\Microsoft\Windows\Storage` (`MSFT_PhysicalDisk`).
/// Uses direct `IOCTL_STORAGE_QUERY_PROPERTY` NVMe SMART Health Logs first, falling back to
/// `MSFT_StorageReliabilityCounter` WMI only for drives without native NVMe telemetry (SATA/USB/Virtual).
#[must_use]
pub fn query_physical_disks_health() -> Vec<PhysicalDiskHealth> {
    let _com = init_com_security_guard();
    let mut out = Vec::new();
    let Ok(svc) = connect_wmi_namespace(r"root\Microsoft\Windows\Storage") else {
        return out;
    };
    #[derive(Clone, Copy, Default)]
    struct DiskSmartMetrics {
        temperature_c: Option<i64>,
        wear_pct: Option<u64>,
        read_errors_uncorrected: Option<u64>,
        power_on_hours: Option<u64>,
    }
    // Query MSFT_PhysicalDisk first so NVMe drives can fetch SMART metrics directly via IOCTL without WMI counter query overhead.
    // SAFETY: scoped WMI COM calls strictly read-only with bounded enumerator iteration.
    unsafe {
        let wql = BSTR::from("WQL");
        let q = BSTR::from("SELECT DeviceId, FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk");
        let Ok(enm) = svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        ) else {
            return out;
        };
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut ret = 0u32;
            if enm
                .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                .is_err()
                || ret == 0
            {
                break;
            }
            if let Some(obj) = &objs[0] {
                let id = get_prop_str(obj, "DeviceId");
                let name = get_prop_str(obj, "FriendlyName");
                let media_num = get_prop_i64(obj, "MediaType", 0);
                let bus_num = get_prop_i64(obj, "BusType", 0);
                let size_b = get_prop_i64(obj, "Size", 0).max(0) as f64;
                let hs_num = get_prop_i64(obj, "HealthStatus", 5);
                let health = match hs_num {
                    0 => "Healthy",
                    1 => "Warning",
                    2 => "Unhealthy",
                    _ => "Unknown",
                }
                .to_owned();
                let media = match media_num {
                    3 => "HDD",
                    4 => "SSD",
                    5 => "SCM",
                    _ => "Unspecified",
                }
                .to_owned();
                let bus = match bus_num {
                    7 => "USB",
                    11 => "SATA",
                    14 => "Virtual",
                    15 => "FileBackedVirtual",
                    17 => "NVMe",
                    _ => "Other",
                }
                .to_owned();
                let ioctl_smart = if bus == "NVMe" {
                    id.trim()
                        .parse::<u32>()
                        .ok()
                        .and_then(crate::hw_guard::probe_nvme_smart_ioctl_by_drive)
                } else {
                    None
                };
                out.push(PhysicalDiskHealth {
                    id,
                    name,
                    media,
                    bus,
                    size_gb: (size_b / 1073741824.0 * 10.0).round() / 10.0,
                    health,
                    temperature_c: ioctl_smart.and_then(|s| s.temperature_c),
                    wear_pct: ioctl_smart.and_then(|s| s.wear_pct),
                    read_errors_uncorrected: ioctl_smart.and_then(|s| s.media_errors),
                    power_on_hours: ioctl_smart.and_then(|s| s.power_on_hours),
                });
            }
        }
    }

    let need_wmi_reliability = out.iter().any(|d| {
        d.bus != "Virtual"
            && d.bus != "FileBackedVirtual"
            && (d.temperature_c.is_none() || d.wear_pct.is_none())
    });
    if need_wmi_reliability {
        let mut smart_by_id: std::collections::HashMap<String, DiskSmartMetrics> =
            std::collections::HashMap::new();
        // SAFETY: optional fallback WMI reliability query only for non-NVMe drives or when IOCTL lacked coverage.
        unsafe {
            let wql = BSTR::from("WQL");
            let rq = BSTR::from(
                "SELECT DeviceId, Temperature, Wear, ReadErrorsUncorrected, PowerOnHours FROM MSFT_StorageReliabilityCounter",
            );
            if let Ok(enm) = svc.ExecQuery(
                &wql,
                &rq,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            ) {
                loop {
                    let mut objs: [Option<IWbemClassObject>; 1] = [None];
                    let mut ret = 0u32;
                    if enm
                        .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                        .is_err()
                        || ret == 0
                    {
                        break;
                    }
                    if let Some(obj) = &objs[0] {
                        let did = get_prop_str(obj, "DeviceId");
                        if !did.is_empty() {
                            let temperature_c = {
                                let t = get_prop_i64(obj, "Temperature", -999);
                                (t > -100 && t < 200).then_some(t)
                            };
                            let wear_pct = u64::try_from(get_prop_i64(obj, "Wear", -1)).ok();
                            let read_errors_uncorrected =
                                u64::try_from(get_prop_i64(obj, "ReadErrorsUncorrected", -1)).ok();
                            let power_on_hours =
                                u64::try_from(get_prop_i64(obj, "PowerOnHours", -1)).ok();
                            smart_by_id.insert(
                                did,
                                DiskSmartMetrics {
                                    temperature_c,
                                    wear_pct,
                                    read_errors_uncorrected,
                                    power_on_hours,
                                },
                            );
                        }
                    }
                }
            }
        }
        for d in &mut out {
            if let Some(smart) = smart_by_id.get(&d.id) {
                if d.temperature_c.is_none() {
                    d.temperature_c = smart.temperature_c;
                }
                if d.wear_pct.is_none() {
                    d.wear_pct = smart.wear_pct;
                }
                if d.read_errors_uncorrected.is_none() {
                    d.read_errors_uncorrected = smart.read_errors_uncorrected;
                }
                if d.power_on_hours.is_none() {
                    d.power_on_hours = smart.power_on_hours;
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Query GPU display adapter status from `root\cimv2` (`Win32_VideoController`).
#[must_use]
pub fn query_video_controllers() -> Vec<VideoAdapterStatus> {
    let _com = init_com_security_guard();
    let mut out = Vec::new();
    let Ok(svc) = connect_wmi_namespace(r"root\cimv2") else {
        return out;
    };
    // SAFETY: scoped read-only WMI COM query on local CIMv2 namespace.
    unsafe {
        let wql = BSTR::from("WQL");
        let q =
            BSTR::from("SELECT Name, DriverVersion, Status, AdapterRAM FROM Win32_VideoController");
        let Ok(enm) = svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        ) else {
            return out;
        };
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut ret = 0u32;
            if enm
                .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                .is_err()
                || ret == 0
            {
                break;
            }
            if let Some(obj) = &objs[0] {
                let ram = get_prop_i64(obj, "AdapterRAM", 0).max(0) as u64;
                out.push(VideoAdapterStatus {
                    name: get_prop_str(obj, "Name"),
                    driver: get_prop_str(obj, "DriverVersion"),
                    status: get_prop_str(obj, "Status"),
                    vram_mb: (ram as f64 / 1_048_576.0).round() as u64,
                    vram_used_mb: None,
                    vram_budget_mb: None,
                });
            }
        }
    }
    let _ = Path::new("");
    out
}

/// Query mounted fixed volumes via pure Win32 (`GetLogicalDriveStringsW` + `GetVolumeInformationByHandleW`),
/// avoiding slow `MSFT_Volume` WMI COM roundtrips.
#[must_use]
pub fn query_volumes_devdrive_info() -> Vec<VolumeDevDriveInfo> {
    let mut out = Vec::new();
    for vol in crate::filesystem_ntfs::query_fixed_volumes() {
        let Some(ch) = vol.drive.chars().find(|c| c.is_ascii_alphabetic()) else {
            continue;
        };
        let drive_letter = format!("{}:", ch.to_ascii_uppercase());
        let root_str = format!("{drive_letter}\\");
        let root_path = Path::new(&root_str);
        let (fs_handle, volume_flags) =
            crate::wof::query_volume_fs_flags_by_handle(root_path).unwrap_or((vol.fs, 0));
        let filesystem = fs_handle;
        let file_system_type = if filesystem.eq_ignore_ascii_case("ReFS") {
            15
        } else if filesystem.eq_ignore_ascii_case("NTFS") {
            14
        } else {
            0
        };
        let dev_volume_flag = crate::wof::query_is_persistent_dev_volume(root_path);
        let is_dev_drive = dev_volume_flag == Some(true)
            || file_system_type == 15
            || filesystem.eq_ignore_ascii_case("ReFS");
        let defender_async_filter = is_dev_drive.then(|| {
            let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
            let pol_dis: u32 = hklm
                .open_subkey(crate::constants::REG_DEFENDER_POLICIES_RTP_SUBKEY)
                .and_then(|k| k.get_value::<u32, _>("DisableAsyncScanOnDevDrive"))
                .unwrap_or(0);
            let rtp = hklm
                .open_subkey(crate::constants::REG_DEFENDER_RTP_SUBKEY)
                .ok();
            let rtp_dis: u32 = rtp
                .as_ref()
                .and_then(|k| k.get_value::<u32, _>("DisableAsyncScanOnDevDrive").ok())
                .unwrap_or(0);
            let dev_prot = rtp
                .as_ref()
                .and_then(|k| k.get_value::<u32, _>("EnableDevDriveProtection").ok())
                .unwrap_or(1);
            dev_prot != 0 && pol_dis == 0 && rtp_dis == 0
        });
        out.push(VolumeDevDriveInfo {
            drive_letter,
            filesystem,
            file_system_type,
            volume_flags,
            health_status: 0,
            is_dev_drive,
            dev_volume_flag,
            defender_async_filter,
        });
    }
    out.sort_by(|a, b| a.drive_letter.cmp(&b.drive_letter));
    out
}

/// Configure Windows Defender path exclusions (`Add`) and CPU scan cap (`Set`) natively via `MSFT_MpPreference` WMI.
pub fn configure_defender_exclusions_and_cpu(exclusions: &[String], cpu_factor: u8) -> Result<()> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"root\Microsoft\Windows\Defender")?;
    let cls_name = BSTR::from("MSFT_MpPreference");
    let mut cls_opt: Option<IWbemClassObject> = None;
    // SAFETY: queries Defender `MSFT_MpPreference` class schema from open WMI namespace.
    unsafe {
        svc.GetObject(
            &cls_name,
            Default::default(),
            None,
            Some(&mut cls_opt),
            None,
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "IWbemServices::GetObject(MSFT_MpPreference)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let cls = cls_opt.ok_or_else(|| MaintError::Win32 {
        api: "IWbemServices::GetObject(MSFT_MpPreference)",
        code: 0,
        detail: "missing MSFT_MpPreference class object".to_owned(),
    })?;

    if !exclusions.is_empty() {
        let m_add: Vec<u16> = "Add".encode_utf16().chain(std::iter::once(0)).collect();
        let mut in_sig: Option<IWbemClassObject> = None;
        // SAFETY: reads parameter signature of `MSFT_MpPreference::Add`.
        unsafe { cls.GetMethod(PCWSTR(m_add.as_ptr()), 0, &mut in_sig, std::ptr::null_mut()) }
            .map_err(|e| MaintError::Win32 {
                api: "MSFT_MpPreference::GetMethod(Add)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
        if let Some(sig) = in_sig {
            // SAFETY: spawns method input instance from signature.
            let in_inst = unsafe { sig.SpawnInstance(0) }.map_err(|e| MaintError::Win32 {
                api: "MSFT_MpPreference::Add::SpawnInstance",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
            // SAFETY: allocates 1D SAFEARRAY of `BSTR`; wrapped immediately into `VariantGuard`.
            let psa = unsafe { SafeArrayCreateVector(VT_BSTR, 0, exclusions.len() as u32) };
            if psa.is_null() {
                return Err(MaintError::Win32 {
                    api: "SafeArrayCreateVector",
                    code: 0,
                    detail: "allocated null SAFEARRAY".to_owned(),
                });
            }
            let mut arr_var = VARIANT::default();
            // SAFETY: initialize `VARIANT` fields cleanly; `VariantGuard` destroys `psa`.
            unsafe {
                let inner = &mut *arr_var.Anonymous.Anonymous;
                inner.vt = windows::Win32::System::Variant::VARENUM(VT_ARRAY.0 | VT_BSTR.0);
                inner.Anonymous.parray = psa;
            }
            let _var_guard = VariantGuard(arr_var);
            for (idx, item) in exclusions.iter().enumerate() {
                let b = BSTR::from(item.as_str());
                let i = idx as i32;
                // SAFETY: `SafeArrayPutElement` copies the supplied BSTR string internally for `VT_BSTR`.
                unsafe { SafeArrayPutElement(psa, &i, b.as_ptr().cast()) }.map_err(|e| {
                    MaintError::Win32 {
                        api: "SafeArrayPutElement",
                        code: e.code().0 as u32,
                        detail: e.to_string(),
                    }
                })?;
            }
            let prop_excl: Vec<u16> = "ExclusionPath"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: writes `ExclusionPath` string-array VARIANT onto WMI method instance.
            unsafe { in_inst.Put(PCWSTR(prop_excl.as_ptr()), 0, &_var_guard.0, 0) }.map_err(
                |e| MaintError::Win32 {
                    api: "IWbemClassObject::Put(ExclusionPath)",
                    code: e.code().0 as u32,
                    detail: e.to_string(),
                },
            )?;
            // SAFETY: invokes `MSFT_MpPreference::Add` synchronously.
            unsafe {
                svc.ExecMethod(
                    &cls_name,
                    &BSTR::from("Add"),
                    Default::default(),
                    None,
                    &in_inst,
                    None,
                    None,
                )
            }
            .map_err(|e| MaintError::Win32 {
                api: "ExecMethod(MSFT_MpPreference::Add)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
        }
    }

    let m_set: Vec<u16> = "Set".encode_utf16().chain(std::iter::once(0)).collect();
    let mut set_sig: Option<IWbemClassObject> = None;
    // SAFETY: reads parameter signature of `MSFT_MpPreference::Set`.
    unsafe {
        cls.GetMethod(
            PCWSTR(m_set.as_ptr()),
            0,
            &mut set_sig,
            std::ptr::null_mut(),
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "MSFT_MpPreference::GetMethod(Set)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    if let Some(sig) = set_sig {
        // SAFETY: spawns method input instance from signature.
        let in_inst = unsafe { sig.SpawnInstance(0) }.map_err(|e| MaintError::Win32 {
            api: "MSFT_MpPreference::Set::SpawnInstance",
            code: e.code().0 as u32,
            detail: e.to_string(),
        })?;
        let mut cpu_var = VARIANT::default();
        // SAFETY: `VT_UI1` (`u8`) scalar value without heap allocation.
        unsafe {
            let inner = &mut *cpu_var.Anonymous.Anonymous;
            inner.vt = VT_UI1;
            inner.Anonymous.bVal = cpu_factor.clamp(10, 50);
        }
        let prop_cpu: Vec<u16> = "ScanAvgCPULoadFactor"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: assigns `ScanAvgCPULoadFactor` parameter cleanly.
        unsafe { in_inst.Put(PCWSTR(prop_cpu.as_ptr()), 0, &cpu_var, 0) }.map_err(|e| {
            MaintError::Win32 {
                api: "IWbemClassObject::Put(ScanAvgCPULoadFactor)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            }
        })?;
        // SAFETY: invokes `MSFT_MpPreference::Set` synchronously.
        unsafe {
            svc.ExecMethod(
                &cls_name,
                &BSTR::from("Set"),
                Default::default(),
                None,
                &in_inst,
                None,
                None,
            )
        }
        .map_err(|e| MaintError::Win32 {
            api: "ExecMethod(MSFT_MpPreference::Set)",
            code: e.code().0 as u32,
            detail: e.to_string(),
        })?;
    }
    Ok(())
}

/// Query Windows Memory Management Agent state directly via `Root\Microsoft\Windows\PS_MMAgent::Get`.
#[must_use]
pub fn query_mmagent_status() -> Option<MmAgentStatus> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"Root\Microsoft\Windows\PS_MMAgent").ok()?;
    let cls = BSTR::from("PS_MMAgent");
    let method = BSTR::from("Get");
    let mut out_params: Option<IWbemClassObject> = None;
    // SAFETY: calls parameterless read-only CIM method `PS_MMAgent::Get`.
    unsafe {
        svc.ExecMethod(
            &cls,
            &method,
            Default::default(),
            None,
            None,
            Some(&mut out_params),
            None,
        )
    }
    .ok()?;
    let out_obj = out_params?;
    let prop: Vec<u16> = "cmdletOutput"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut v = VARIANT::default();
    // SAFETY: reads `cmdletOutput` embedded CIM object from `Get` output instance.
    let get_ok = unsafe {
        out_obj
            .Get(PCWSTR(prop.as_ptr()), 0, &mut v, None, None)
            .is_ok()
    };
    if !get_ok {
        return None;
    }
    let _guard = VariantGuard(v);
    // SAFETY: checks `VT_UNKNOWN` union field cleanly and casts embedded `IWbemClassObject`.
    let inst: IWbemClassObject = unsafe {
        let inner = &*(_guard.0.Anonymous.Anonymous);
        if inner.vt != VT_UNKNOWN {
            return None;
        }
        inner.Anonymous.punkVal.as_ref()?.cast().ok()?
    };
    Some(MmAgentStatus {
        memory_compression: get_prop_i64(&inst, "MemoryCompression", 0) != 0,
        page_combining: get_prop_i64(&inst, "PageCombining", 0) != 0,
        application_launch_prefetching: get_prop_i64(&inst, "ApplicationLaunchPrefetching", 0) != 0,
        operation_api: get_prop_i64(&inst, "OperationAPI", 0) != 0,
        max_operation_api_files: get_prop_i64(&inst, "MaxOperationAPIFiles", 0).max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_readonly_volume_and_mmagent_queries_execute_safely() {
        let vols = query_volumes_devdrive_info();
        assert!(!vols.is_empty());
        let _mm = query_mmagent_status();
    }

    #[test]
    fn mp_preference_exclusion_sentinel_returns_none_not_fake_zero_or_one() {
        let masked = vec!["N/A: Must be an administrator to view exclusions".to_owned()];
        assert_eq!(parse_mp_preference_exclusion_items(&masked), None);
        assert_eq!(parse_mp_preference_exclusion_items(&[]), Some(0));
        assert_eq!(
            parse_mp_preference_exclusion_items(&[
                r"C:\Maintenance".to_owned(),
                "   ".to_owned(),
                r"R:\cargo-build".to_owned()
            ]),
            Some(2)
        );
    }
}
