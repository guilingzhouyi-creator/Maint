use std::path::Path;
use windows::core::BSTR;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_BOOL, VT_BSTR, VT_I4, VT_UI4};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE,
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
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VideoAdapterStatus {
    pub name: String,
    pub driver: String,
    pub status: String,
    pub vram_mb: u64,
}

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: matches successful `CoInitializeEx` on the current thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn init_com_security_guard() -> ComGuard {
    // SAFETY: thread-safe COM init; handles RPC_E_CHANGED_MODE gracefully without uninitializing foreign init.
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    ComGuard(hr.is_ok())
}

fn bstr_or_empty(v: &VARIANT) -> String {
    unsafe {
        if v.Anonymous.Anonymous.vt == VT_BSTR {
            return v.Anonymous.Anonymous.Anonymous.bstrVal.to_string();
        }
    }
    String::new()
}

fn i64_or_default(v: &VARIANT, default: i64) -> i64 {
    unsafe {
        let vt = v.Anonymous.Anonymous.vt;
        if vt == VT_I4 {
            v.Anonymous.Anonymous.Anonymous.lVal as i64
        } else if vt == VT_UI4 {
            v.Anonymous.Anonymous.Anonymous.ulVal as i64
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

/// Query hardware storage health from `root\Microsoft\Windows\Storage` (`MSFT_PhysicalDisk`).
#[must_use]
pub fn query_physical_disks_health() -> Vec<PhysicalDiskHealth> {
    let _com = init_com_security_guard();
    let mut out = Vec::new();
    // SAFETY: scoped WMI COM calls strictly read-only with bounded enumerator iteration.
    unsafe {
        let Ok(locator): windows::core::Result<IWbemLocator> =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
        else {
            return out;
        };
        let ns = BSTR::from(r"root\Microsoft\Windows\Storage");
        let Ok(svc) = locator.ConnectServer(
            &ns,
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        ) else {
            return out;
        };
        let _ = CoSetProxyBlanket(
            &svc,
            RPC_C_AUTHN_WINNT_U32,
            RPC_C_AUTHZ_NONE_U32,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        );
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
            if enm.Next(WBEM_INFINITE, &mut objs, &mut ret).is_err() || ret == 0 {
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
                out.push(PhysicalDiskHealth {
                    id,
                    name,
                    media,
                    bus,
                    size_gb: (size_b / 1073741824.0 * 10.0).round() / 10.0,
                    health,
                });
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
    // SAFETY: scoped read-only WMI COM query on local CIMv2 namespace.
    unsafe {
        let Ok(locator): windows::core::Result<IWbemLocator> =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
        else {
            return out;
        };
        let ns = BSTR::from(r"root\cimv2");
        let Ok(svc) = locator.ConnectServer(
            &ns,
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        ) else {
            return out;
        };
        let _ = CoSetProxyBlanket(
            &svc,
            RPC_C_AUTHN_WINNT_U32,
            RPC_C_AUTHZ_NONE_U32,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        );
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
            if enm.Next(WBEM_INFINITE, &mut objs, &mut ret).is_err() || ret == 0 {
                break;
            }
            if let Some(obj) = &objs[0] {
                let ram = get_prop_i64(obj, "AdapterRAM", 0).max(0) as u64;
                out.push(VideoAdapterStatus {
                    name: get_prop_str(obj, "Name"),
                    driver: get_prop_str(obj, "DriverVersion"),
                    status: get_prop_str(obj, "Status"),
                    vram_mb: (ram as f64 / 1_048_576.0).round() as u64,
                });
            }
        }
    }
    let _ = Path::new("");
    out
}
