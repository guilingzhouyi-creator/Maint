use libloading::Library;
use std::ffi::{c_char, c_int, c_uint, CStr};
use std::sync::OnceLock;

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

    struct NvmlProcs {
        _lib: Library,
        init: FnInit,
        shutdown: FnShutdown,
        get_cnt: FnCount,
        get_handle: FnHandle,
        get_name: Option<FnName>,
        get_temp: Option<FnTemp>,
        get_util: Option<FnUtil>,
        get_mem: Option<FnMem>,
        get_pwr: Option<FnPower>,
        get_clk: Option<FnClock>,
        get_ps: Option<FnPstate>,
    }
    // SAFETY: proc pointers belong to `_lib` held static in `OnceLock` for process lifetime; C functions are thread-safe.
    unsafe impl Send for NvmlProcs {}
    // SAFETY: proc pointers belong to `_lib` held static in `OnceLock`; NVML C queries are thread-safe.
    unsafe impl Sync for NvmlProcs {}

    static NVML_PROCS: OnceLock<Option<NvmlProcs>> = OnceLock::new();
    let procs = NVML_PROCS
        .get_or_init(|| {
            let sys32_nvml = crate::os_env::cached_system_root().join(r"System32\nvml.dll");
            // SAFETY: loads vendor NVML strictly from System32 to avoid CWD/PATH DLL hijacking inside elevated workers.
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
                Some(NvmlProcs {
                    _lib: lib,
                    init,
                    shutdown,
                    get_cnt,
                    get_handle,
                    get_name,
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

    // SAFETY: cached NVML C ABI function pointers backed by static `_lib`; `nvmlShutdown` paired via RAII guard.
    unsafe {
        if (procs.init)() != 0 {
            return None;
        }
        struct NvmlGuard(FnShutdown);
        impl Drop for NvmlGuard {
            fn drop(&mut self) {
                // SAFETY: balances `nvmlInit_v2`.
                unsafe {
                    let _ = (self.0)();
                }
            }
        }
        let _guard = NvmlGuard(procs.shutdown);

        let mut count = 0u32;
        if (procs.get_cnt)(&mut count) != 0 || count == 0 {
            return None;
        }

        let mut best: Option<NvidiaTelemetry> = None;
        for idx in 0..count.min(16) {
            let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
            if (procs.get_handle)(idx, &mut dev) != 0 || dev.is_null() {
                continue;
            }
            let mut name_buf = [0 as c_char; 96];
            let name = if let Some(gn) = procs.get_name {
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

            let mut temp_c = 0u32;
            if let Some(gt) = procs.get_temp {
                let _ = gt(dev, 0, &mut temp_c);
            }
            let mut util = NvmlUtilization::default();
            if let Some(gu) = procs.get_util {
                let _ = gu(dev, &mut util);
            }
            let mut mem = NvmlMemory::default();
            if let Some(gm) = procs.get_mem {
                let _ = gm(dev, &mut mem);
            }
            let mut power_mw = 0u32;
            if let Some(gp) = procs.get_pwr {
                let _ = gp(dev, &mut power_mw);
            }
            let mut sm_clk = 0u32;
            if let Some(gc) = procs.get_clk {
                // NVML_CLOCK_SM = 1
                let _ = gc(dev, 1, &mut sm_clk);
            }
            let mut pstate = String::from("P?");
            if let Some(gps) = procs.get_ps {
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
                index: idx,
                name,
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
                    candidate.temp_c >= 80,
                    candidate.vram_used_pct >= 90.0,
                    candidate.gpu_util_pct,
                    candidate.vram_used_mb,
                    candidate.temp_c,
                    candidate.vram_total_mb,
                ) > (
                    cur.temp_c >= 80,
                    cur.vram_used_pct >= 90.0,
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
