use crate::nt_constants::{NVML_BLOCKED_DLL_VERSIONS, NVML_BLOCKED_DRIVER_VERSIONS};
use libloading::Library;
use std::ffi::{CStr, c_char, c_int, c_uint};
use std::path::Path;
use std::sync::OnceLock;

/// Check whether a candidate `nvml.dll` PE `FileVersion` is allowed (exact match against known crashing builds).
#[must_use]
pub fn nvml_dll_version_allowed(version: Option<&str>, extra_blocked: &[&str]) -> bool {
    let Some(ver) = version.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    !NVML_BLOCKED_DLL_VERSIONS.contains(&ver) && !extra_blocked.iter().any(|b| b.trim() == ver)
}

/// Check whether installed display driver versions avoid known crashing NVML builds (exact match).
#[must_use]
pub fn nvml_drivers_supported<'a>(
    versions: impl Iterator<Item = &'a str>,
    extra_blocked: &[&str],
) -> bool {
    for raw in versions {
        let ver = raw.trim();
        if ver.is_empty() {
            continue;
        }
        if NVML_BLOCKED_DRIVER_VERSIONS.contains(&ver)
            || extra_blocked.iter().any(|b| b.trim() == ver)
        {
            return false;
        }
    }
    true
}

#[cfg(not(feature = "win32-admin-com"))]
fn read_display_driver_versions() -> Vec<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(cls) = hklm.open_subkey_with_flags(crate::constants::REG_DISPLAY_CLASS_SUBKEY, KEY_READ)
    else {
        return out;
    };
    for sub in cls.enum_keys().flatten() {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(k) = cls.open_subkey_with_flags(&sub, KEY_READ)
            && let Ok(ver) = k.get_value::<String, _>("DriverVersion")
        {
            let clean = ver.trim();
            if !clean.is_empty() {
                out.push(clean.to_owned());
            }
        }
    }
    out
}

/// Verify both the `nvml.dll` PE `FileVersion` and display driver registry versions before loading `nvml.dll`.
#[must_use]
pub fn is_nvml_load_allowed(
    sys32_nvml: &Path,
    extra_blocked_dlls: &[&str],
    extra_blocked_drivers: &[&str],
) -> bool {
    let dll_ver = crate::pe_audit::read_pe_file_version(sys32_nvml);
    if !nvml_dll_version_allowed(dll_ver.as_deref(), extra_blocked_dlls) {
        return false;
    }
    #[cfg(feature = "win32-admin-com")]
    {
        let map = crate::dxgi_gpu::read_registry_gpu_drivers();
        nvml_drivers_supported(map.values().map(String::as_str), extra_blocked_drivers)
    }
    #[cfg(not(feature = "win32-admin-com"))]
    {
        let versions = read_display_driver_versions();
        nvml_drivers_supported(versions.iter().map(String::as_str), extra_blocked_drivers)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlUtilization {
    gpu: c_uint,
    memory: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NvidiaTelemetry {
    pub index: u32,
    pub name: String,
    pub temp_c: u32,
    pub gpu_util_pct: u32,
    pub mem_ctrl_pct: u32,
    pub vram_used_mb: u64,
    pub vram_total_mb: u64,
    pub vram_used_pct: f64,
    pub power_w: f64,
    pub sm_clock_mhz: u32,
    pub pstate: String,
}

/// Dynamically probe NVIDIA GPU via `nvml.dll` without spawning `nvidia-smi.exe`.
#[must_use]
pub fn query_nvidia_nvml() -> Option<NvidiaTelemetry> {
    query_nvidia_nvml_with_opts(80, 90.0, &[], &[])
}

/// Dynamically probe NVIDIA GPU via `nvml.dll`, ranking devices against `HardwareGuardCfg` thermal/VRAM thresholds.
#[must_use]
pub fn query_nvidia_nvml_with_thresholds(
    warn_temp_c: u32,
    warn_vram_pct: f64,
) -> Option<NvidiaTelemetry> {
    query_nvidia_nvml_with_opts(warn_temp_c, warn_vram_pct, &[], &[])
}

/// Dynamically probe NVIDIA GPU via `nvml.dll` with caller-supplied extra blocked DLL/driver versions
/// checked **before** `Library::new` (and on subsequent calls against the loaded PE `FileVersion`).
#[must_use]
pub fn query_nvidia_nvml_with_opts(
    warn_temp_c: u32,
    warn_vram_pct: f64,
    extra_blocked_dlls: &[&str],
    extra_blocked_drivers: &[&str],
) -> Option<NvidiaTelemetry> {
    type FnInit = unsafe extern "C" fn() -> c_int;
    type FnShutdown = unsafe extern "C" fn() -> c_int;
    type FnCount = unsafe extern "C" fn(*mut c_uint) -> c_int;
    type FnHandle = unsafe extern "C" fn(c_uint, *mut *mut std::ffi::c_void) -> c_int;
    type FnName = unsafe extern "C" fn(*mut std::ffi::c_void, *mut c_char, c_uint) -> c_int;
    type FnTemp = unsafe extern "C" fn(*mut std::ffi::c_void, c_uint, *mut c_uint) -> c_int;
    type FnUtil = unsafe extern "C" fn(*mut std::ffi::c_void, *mut NvmlUtilization) -> c_int;
    type FnMem = unsafe extern "C" fn(*mut std::ffi::c_void, *mut NvmlMemory) -> c_int;
    type FnPower = unsafe extern "C" fn(*mut std::ffi::c_void, *mut c_uint) -> c_int;
    type FnClock = unsafe extern "C" fn(*mut std::ffi::c_void, c_uint, *mut c_uint) -> c_int;
    type FnPstate = unsafe extern "C" fn(*mut std::ffi::c_void, *mut c_int) -> c_int;

    struct NvmlDevice {
        index: u32,
        handle: *mut std::ffi::c_void,
        name: String,
    }

    struct NvmlSession {
        _lib: Library,
        shutdown: FnShutdown,
        devices: Vec<NvmlDevice>,
        get_temp: Option<FnTemp>,
        get_util: Option<FnUtil>,
        get_mem: Option<FnMem>,
        get_pwr: Option<FnPower>,
        get_clk: Option<FnClock>,
        get_ps: Option<FnPstate>,
    }
    // SAFETY: proc pointers and device handles belong to `_lib` kept resident for process lifetime.
    unsafe impl Send for NvmlSession {}
    // SAFETY: NVML queries operate read-only on persistent initialized library state.
    unsafe impl Sync for NvmlSession {}

    impl Drop for NvmlSession {
        fn drop(&mut self) {
            // SAFETY: balances `nvmlInit_v2` executed once during `OnceLock` initialization.
            unsafe {
                let _ = (self.shutdown)();
            }
        }
    }

    static NVML_SESSION: OnceLock<Option<NvmlSession>> = OnceLock::new();
    let sys32_nvml = crate::os_env::cached_system_root().join(crate::constants::DLL_SYSTEM32_NVML);
    if !is_nvml_load_allowed(&sys32_nvml, extra_blocked_dlls, extra_blocked_drivers) {
        return None;
    }
    let session = NVML_SESSION
        .get_or_init(|| {
            // SAFETY: loads vendor NVML strictly from System32 after PE/driver denylist check to avoid AV crashes and DLL hijacking.
            unsafe {
                let lib = Library::new(sys32_nvml).ok()?;
                let init = *lib.get::<FnInit>(b"nvmlInit_v2\0").ok()?;
                let shutdown = *lib.get::<FnShutdown>(b"nvmlShutdown\0").ok()?;
                let get_cnt = *lib.get::<FnCount>(b"nvmlDeviceGetCount_v2\0").ok()?;
                let get_handle = *lib
                    .get::<FnHandle>(b"nvmlDeviceGetHandleByIndex_v2\0")
                    .ok()?;
                let get_name = lib.get::<FnName>(b"nvmlDeviceGetName\0").ok().map(|s| *s);
                let get_temp = lib
                    .get::<FnTemp>(b"nvmlDeviceGetTemperature\0")
                    .ok()
                    .map(|s| *s);
                let get_util = lib
                    .get::<FnUtil>(b"nvmlDeviceGetUtilizationRates\0")
                    .ok()
                    .map(|s| *s);
                let get_mem = lib
                    .get::<FnMem>(b"nvmlDeviceGetMemoryInfo\0")
                    .ok()
                    .map(|s| *s);
                let get_pwr = lib
                    .get::<FnPower>(b"nvmlDeviceGetPowerUsage\0")
                    .ok()
                    .map(|s| *s);
                let get_clk = lib
                    .get::<FnClock>(b"nvmlDeviceGetClockInfo\0")
                    .ok()
                    .map(|s| *s);
                let get_ps = lib
                    .get::<FnPstate>(b"nvmlDeviceGetPerformanceState\0")
                    .ok()
                    .map(|s| *s);
                if init() != 0 {
                    return None;
                }
                let mut count = 0u32;
                if get_cnt(&mut count) != 0 || count == 0 {
                    let _ = shutdown();
                    return None;
                }
                let mut devices =
                    Vec::with_capacity(count.min(crate::constants::NVML_MAX_GPUS) as usize);
                for idx in 0..count.min(crate::constants::NVML_MAX_GPUS) {
                    let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
                    if get_handle(idx, &mut dev) != 0 || dev.is_null() {
                        continue;
                    }
                    let mut name_buf = [0 as c_char; 96];
                    let name = if let Some(gn) = get_name {
                        if gn(dev, name_buf.as_mut_ptr(), name_buf.len() as c_uint) == 0 {
                            name_buf[name_buf.len() - 1] = 0;
                            CStr::from_ptr(name_buf.as_ptr())
                                .to_string_lossy()
                                .trim()
                                .to_owned()
                        } else {
                            "NVIDIA GPU".to_owned()
                        }
                    } else {
                        "NVIDIA GPU".to_owned()
                    };
                    devices.push(NvmlDevice {
                        index: idx,
                        handle: dev,
                        name,
                    });
                }
                if devices.is_empty() {
                    let _ = shutdown();
                    return None;
                }
                Some(NvmlSession {
                    _lib: lib,
                    shutdown,
                    devices,
                    get_temp,
                    get_util,
                    get_mem,
                    get_pwr,
                    get_clk,
                    get_ps,
                })
            }
        })
        .as_ref()?;

    // SAFETY: cached NVML C ABI function pointers and persistent GPU device handles remain valid while `_lib` is held static.
    unsafe {
        let mut best: Option<NvidiaTelemetry> = None;
        for gpu in &session.devices {
            let dev = gpu.handle;
            let mut temp_c = 0u32;
            if let Some(gt) = session.get_temp {
                let _ = gt(dev, 0, &mut temp_c);
            }
            let mut util = NvmlUtilization::default();
            if let Some(gu) = session.get_util {
                let _ = gu(dev, &mut util);
            }
            let mut mem = NvmlMemory::default();
            if let Some(gm) = session.get_mem {
                let _ = gm(dev, &mut mem);
            }
            let mut power_mw = 0u32;
            if let Some(gp) = session.get_pwr {
                let _ = gp(dev, &mut power_mw);
            }
            let mut sm_clk = 0u32;
            if let Some(gc) = session.get_clk {
                // NVML_CLOCK_SM = 1
                let _ = gc(dev, 1, &mut sm_clk);
            }
            let mut pstate = String::from("P?");
            if let Some(gps) = session.get_ps {
                let mut ps_num = -1i32;
                if gps(dev, &mut ps_num) == 0 && ps_num >= 0 {
                    pstate = format!("P{ps_num}");
                }
            }

            let used_mb = (mem.used as f64 / 1_048_576.0).round() as u64;
            let total_mb = (mem.total as f64 / 1_048_576.0).round() as u64;
            let used_pct = if mem.total > 0 {
                ((mem.used as f64 / mem.total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };

            let candidate = NvidiaTelemetry {
                index: gpu.index,
                name: gpu.name.clone(),
                temp_c,
                gpu_util_pct: util.gpu,
                mem_ctrl_pct: util.memory,
                vram_used_mb: used_mb,
                vram_total_mb: total_mb,
                vram_used_pct: used_pct,
                power_w: (power_mw as f64 / 100.0).round() / 10.0,
                sm_clock_mhz: sm_clk,
                pstate,
            };
            let take_candidate = best.as_ref().is_none_or(|cur| {
                (
                    candidate.temp_c >= warn_temp_c,
                    candidate.vram_used_pct >= warn_vram_pct,
                    candidate.gpu_util_pct,
                    candidate.vram_used_mb,
                    candidate.temp_c,
                    candidate.vram_total_mb,
                ) > (
                    cur.temp_c >= warn_temp_c,
                    cur.vram_used_pct >= warn_vram_pct,
                    cur.gpu_util_pct,
                    cur.vram_used_mb,
                    cur.temp_c,
                    cur.vram_total_mb,
                )
            });
            if take_candidate {
                best = Some(candidate);
            }
        }
        best
    }
}
