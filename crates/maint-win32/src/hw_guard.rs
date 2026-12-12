//! Hardware-safety OS primitives: background I/O thread throttling and TTL-cached NVMe temperature probe.

use crate::os_env::to_wide_nul;
#[cfg(feature = "win32-admin-com")]
use crate::wmi_storage::query_physical_disks_health;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileIoPriorityHintInfo, IoPriorityHintVeryLow, SetFileInformationByHandle,
    FILE_ATTRIBUTE_NORMAL, FILE_IO_PRIORITY_HINT_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme,
    StorageDeviceProtocolSpecificProperty, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
    STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, ProcessMemoryPriority,
    ProcessPowerThrottling, SetProcessInformation, SetThreadPriority, MEMORY_PRIORITY_INFORMATION,
    MEMORY_PRIORITY_LOW, MEMORY_PRIORITY_NORMAL, MEMORY_PRIORITY_VERY_LOW,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_SET_INFORMATION, THREAD_MODE_BACKGROUND_BEGIN,
    THREAD_MODE_BACKGROUND_END,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// Scoped RAII guard shifting the current worker thread into Windows background I/O & CPU scheduling mode.
/// `!Send + !Sync` because `THREAD_MODE_BACKGROUND_BEGIN` / `END` applies strictly to the calling thread.
pub struct BackgroundThreadPriorityGuard {
    active: bool,
    _not_send_sync: std::marker::PhantomData<*const ()>,
}

impl BackgroundThreadPriorityGuard {
    /// Enter `THREAD_MODE_BACKGROUND_BEGIN` on the current thread when `enabled` is true.
    #[must_use]
    pub fn enter(enabled: bool) -> Self {
        if !enabled {
            return Self {
                active: false,
                _not_send_sync: std::marker::PhantomData,
            };
        }
        // SAFETY: `GetCurrentThread()` returns a pseudo-handle valid for the calling thread; flag lowers only this thread's priority.
        let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
        Self {
            active: ok != 0,
            _not_send_sync: std::marker::PhantomData,
        }
    }
}

impl Drop for BackgroundThreadPriorityGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: restores thread priority changed by `THREAD_MODE_BACKGROUND_BEGIN` on this same thread.
            unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }
    }
}

/// Scoped RAII guard opting the current process into Windows 11 Efficiency Mode (EcoQoS)
/// (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`) for low-impact background polling.
pub struct ProcessEcoQosGuard {
    active: bool,
}

impl ProcessEcoQosGuard {
    #[must_use]
    pub fn enter(enabled: bool) -> Self {
        if !enabled {
            return Self { active: false };
        }
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        };
        // SAFETY: `GetCurrentProcess()` pseudo-handle + initialized `PROCESS_POWER_THROTTLING_STATE`.
        let ok = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                (&raw const state).cast(),
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            ) != 0
        };
        Self { active: ok }
    }
}

impl Drop for ProcessEcoQosGuard {
    fn drop(&mut self) {
        if self.active {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: 0,
            };
            // SAFETY: clears execution speed throttling bit on process exit/guard drop.
            unsafe {
                let _ = SetProcessInformation(
                    GetCurrentProcess(),
                    ProcessPowerThrottling,
                    (&raw const state).cast(),
                    std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                );
            }
        }
    }
}

/// Scoped RAII guard lowering Windows process memory priority (`MEMORY_PRIORITY_VERY_LOW`)
/// so background daemon/scanner page reads never evict active foreground IDE/app working sets.
pub struct ProcessMemoryPriorityGuard {
    active: bool,
}

impl ProcessMemoryPriorityGuard {
    #[must_use]
    pub fn enter(enabled: bool) -> Self {
        if !enabled {
            return Self { active: false };
        }
        let info = MEMORY_PRIORITY_INFORMATION {
            MemoryPriority: MEMORY_PRIORITY_VERY_LOW,
        };
        // SAFETY: `GetCurrentProcess()` pseudo-handle + initialized `MEMORY_PRIORITY_INFORMATION`.
        let ok = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessMemoryPriority,
                (&raw const info).cast(),
                std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
            ) != 0
        };
        Self { active: ok }
    }
}

impl Drop for ProcessMemoryPriorityGuard {
    fn drop(&mut self) {
        if self.active {
            let info = MEMORY_PRIORITY_INFORMATION {
                MemoryPriority: MEMORY_PRIORITY_NORMAL,
            };
            // SAFETY: restores normal process memory priority when guard drops.
            unsafe {
                let _ = SetProcessInformation(
                    GetCurrentProcess(),
                    ProcessMemoryPriority,
                    (&raw const info).cast(),
                    std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
                );
            }
        }
    }
}

/// Apply `IoPriorityHintVeryLow` on a raw Win32 `HANDLE`, yielding disk queue bandwidth to foreground I/O.
pub(crate) fn apply_handle_very_low_io_priority(h: HANDLE) -> bool {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return false;
    }
    let info = FILE_IO_PRIORITY_HINT_INFO {
        PriorityHint: IoPriorityHintVeryLow,
    };
    // SAFETY: `h` is a valid open handle and `info` is `#[repr(C)]` `FILE_IO_PRIORITY_HINT_INFO`.
    unsafe {
        SetFileInformationByHandle(
            h,
            FileIoPriorityHintInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_IO_PRIORITY_HINT_INFO>() as u32,
        ) != 0
    }
}

/// Apply `IoPriorityHintVeryLow` on an open file handle (`SetFileInformationByHandle`),
/// yielding disk queue bandwidth cleanly to foreground apps & builds. Best-effort no-op on unsupported handles.
pub fn apply_file_very_low_io_priority(file: &std::fs::File) -> bool {
    apply_handle_very_low_io_priority(file.as_raw_handle() as HANDLE)
}

struct OwnedProcHandle(HANDLE);

impl Drop for OwnedProcHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: closes handle opened via `OpenProcess`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Toggle Windows 11 Efficiency Mode (EcoQoS + `MEMORY_PRIORITY_LOW`) for an external background PID.
/// Returns `false` cleanly on protected/elevated processes without requesting elevated privileges.
#[must_use]
pub fn set_process_eco_qos_and_mem_priority(pid: u32, enable: bool) -> bool {
    if pid <= 4 {
        return false;
    }
    // SAFETY: `OpenProcess(PROCESS_SET_INFORMATION)` is scoped strictly to process QoS/memory hints.
    let h = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
    if h.is_null() {
        return false;
    }
    let _guard = OwnedProcHandle(h);
    let p_state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enable {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    // SAFETY: `h` is a valid handle opened with `PROCESS_SET_INFORMATION`; `p_state` is initialized.
    let qos_ok = unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            (&raw const p_state).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        ) != 0
    };
    let mem_info = MEMORY_PRIORITY_INFORMATION {
        MemoryPriority: if enable {
            MEMORY_PRIORITY_LOW
        } else {
            MEMORY_PRIORITY_NORMAL
        },
    };
    // SAFETY: best-effort memory priority hint paired with EcoQoS throttling.
    let mem_ok = unsafe {
        SetProcessInformation(
            h,
            ProcessMemoryPriority,
            (&raw const mem_info).cast(),
            std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
        ) != 0
    };
    qos_ok || mem_ok
}

static WIN32_MAX_SCAN_WORKERS: AtomicUsize = AtomicUsize::new(4);
static WIN32_BG_IO_PRIORITY: AtomicBool = AtomicBool::new(true);

/// Update shared lock-free scan concurrency and background I/O priority hints evaluated by `ComputeGuard`.
pub fn update_win32_scan_hints(max_workers: usize, bg_io_priority: bool) {
    WIN32_MAX_SCAN_WORKERS.store(max_workers.clamp(1, 8), Ordering::Relaxed);
    WIN32_BG_IO_PRIORITY.store(bg_io_priority, Ordering::Relaxed);
}

/// Read current shared `(max_workers, bg_io_priority)` hints for parallel Win32 directory walkers.
#[must_use]
pub fn win32_scan_hints() -> (usize, bool) {
    (
        WIN32_MAX_SCAN_WORKERS.load(Ordering::Relaxed).clamp(1, 8),
        WIN32_BG_IO_PRIORITY.load(Ordering::Relaxed),
    )
}

type NvmeTempCache = RwLock<Option<(Instant, Option<i64>)>>;
static NVME_TEMP_CACHE: OnceLock<NvmeTempCache> = OnceLock::new();
static NVME_REFRESH_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();

/// Direct NVMe SMART Health Log (Log Page `0x02`) snapshot via `IOCTL_STORAGE_QUERY_PROPERTY`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSmartHealthSample {
    pub temperature_c: Option<i64>,
    pub wear_pct: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub media_errors: Option<u64>,
}

/// Parse 512-byte NVMe SMART / Health Information Log (NVMe Spec Log Page `0x02`).
#[must_use]
pub fn parse_nvme_health_info_log(buf: &[u8]) -> Option<NvmeSmartHealthSample> {
    if buf.len() < 192 {
        return None;
    }
    let kelvin = u16::from_le_bytes([buf[1], buf[2]]);
    let temperature_c = if kelvin > 200 {
        let c = i64::from(kelvin) - 273;
        ((-20..=125).contains(&c) && c != 0).then_some(c)
    } else {
        None
    };
    let wear_pct = Some(u64::from(buf[5]));
    let mut poh_bytes = [0u8; 16];
    poh_bytes.copy_from_slice(&buf[128..144]);
    let poh_u128 = u128::from_le_bytes(poh_bytes);
    let power_on_hours = u64::try_from(poh_u128).ok();
    let mut err_bytes = [0u8; 16];
    err_bytes.copy_from_slice(&buf[160..176]);
    let err_u128 = u128::from_le_bytes(err_bytes);
    let media_errors = u64::try_from(err_u128).ok();
    Some(NvmeSmartHealthSample {
        temperature_c,
        wear_pct,
        power_on_hours,
        media_errors,
    })
}

/// Query NVMe SMART Health Log (`0x02`) directly over `\\.\PhysicalDrive{drive_idx}` without WMI overhead.
#[must_use]
pub fn probe_nvme_smart_ioctl_by_drive(drive_idx: u32) -> Option<NvmeSmartHealthSample> {
    #[repr(C)]
    struct NvmeLogQuery {
        query_prefix: [u32; 2], // PropertyId, QueryType matching STORAGE_PROPERTY_QUERY up to AdditionalParameters
        protocol: STORAGE_PROTOCOL_SPECIFIC_DATA,
        payload: [u8; 512],
    }

    let proto_sz = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>() as u32;
    let mut req = NvmeLogQuery {
        query_prefix: [
            StorageDeviceProtocolSpecificProperty as u32,
            PropertyStandardQuery as u32,
        ],
        protocol: STORAGE_PROTOCOL_SPECIFIC_DATA {
            ProtocolType: ProtocolTypeNvme,
            DataType: NVMeDataTypeLogPage as u32,
            ProtocolDataRequestValue: 2, // NVMe Log Page 0x02: SMART / Health Information
            ProtocolDataRequestSubValue: 0,
            ProtocolDataOffset: proto_sz,
            ProtocolDataLength: 512,
            FixedProtocolReturnData: 0,
            ProtocolDataRequestSubValue2: 0,
            ProtocolDataRequestSubValue3: 0,
            ProtocolDataRequestSubValue4: 0,
        },
        payload: [0u8; 512],
    };
    // Ensure compiler never trims unused `STORAGE_PROPERTY_QUERY` import mismatch.
    const _: () = assert!(
        std::mem::size_of::<STORAGE_PROPERTY_QUERY>() <= 16
            && std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters) == 8
    );

    let dev = format!(r"\\.\PhysicalDrive{drive_idx}");
    let w = to_wide_nul(std::path::Path::new(&dev));
    // SAFETY: metadata-only open (`dwDesiredAccess = 0`) on physical drive for read-only storage property query.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    let mut ret = 0u32;
    let req_sz = std::mem::size_of::<NvmeLogQuery>() as u32;
    // SAFETY: `req` holds contiguous `[PropertyId, QueryType, STORAGE_PROTOCOL_SPECIFIC_DATA, payload]`; in/out shares descriptor buffer.
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const req).cast(),
            req_sz,
            (&raw mut req).cast(),
            req_sz,
            &mut ret,
            std::ptr::null_mut(),
        ) != 0
    };
    // SAFETY: closes handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    if !ok {
        return None;
    }
    let desc_hdr = std::mem::offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
    let data_off = req.protocol.ProtocolDataOffset as usize;
    let data_len = req.protocol.ProtocolDataLength as usize;
    // SAFETY: `req` stays alive on stack and `ret` bounds populated buffer bytes.
    let raw_bytes = unsafe {
        std::slice::from_raw_parts(
            (&raw const req).cast::<u8>(),
            (ret as usize).min(req_sz as usize),
        )
    };
    let start = desc_hdr.saturating_add(data_off);
    let end = start.saturating_add(data_len);
    if data_len < 192 || end > raw_bytes.len() {
        return None;
    }
    parse_nvme_health_info_log(&raw_bytes[start..end])
}

/// Primary sub-millisecond NVMe/disk thermal probe using `IOCTL_STORAGE_QUERY_PROPERTY`
/// (`StorageDeviceTemperatureProperty = 49`) over `\\.\PhysicalDrive0..7` (no WMI overhead).
#[must_use]
pub fn probe_nvme_temp_ioctl() -> Option<i64> {
    #[repr(C)]
    struct StoragePropertyQueryTempRaw {
        property_id: u32,
        query_type: u32,
        additional: [u8; 4],
    }

    let query = StoragePropertyQueryTempRaw {
        property_id: 49, // StorageDeviceTemperatureProperty
        query_type: 0,   // PropertyStandardQuery
        additional: [0; 4],
    };
    let mut max_temp: Option<i64> = None;

    let mut consecutive_absent = 0u32;
    for idx in 0..64u32 {
        let dev = format!(r"\\.\PhysicalDrive{idx}");
        let w = to_wide_nul(std::path::Path::new(&dev));
        // SAFETY: NUL-terminated physical drive path opened metadata-only (`dwDesiredAccess = 0`) for read-only storage property query.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            consecutive_absent += 1;
            if idx >= 4 && consecutive_absent >= 4 {
                break;
            }
            continue;
        }
        consecutive_absent = 0;
        let mut buf = [0u8; 512];
        let mut ret = 0u32;
        // SAFETY: valid query & output byte buffer matching `STORAGE_TEMPERATURE_DATA_DESCRIPTOR`.
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const query).cast(),
                std::mem::size_of::<StoragePropertyQueryTempRaw>() as u32,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: closes valid handle opened above.
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok == 0 || (ret as usize) < 40 {
            continue;
        }
        let info_count = u16::from_le_bytes([buf[12], buf[13]]) as usize;
        let max_slots = ((ret as usize).saturating_sub(24) / 16).min(info_count);
        for slot in 0..max_slots {
            let off = 24 + slot * 16;
            if off + 4 <= buf.len() {
                let t = i64::from(i16::from_le_bytes([buf[off + 2], buf[off + 3]]));
                if (-20..=125).contains(&t) && t != 0 {
                    max_temp = Some(max_temp.map_or(t, |prev| prev.max(t)));
                }
            }
        }
    }
    max_temp
}

/// Query maximum physical disk temperature (Celsius) with a bounded TTL cache:
/// tries native `IOCTL_STORAGE_QUERY_PROPERTY` first (<1 ms) and falls back to WMI only when IOCTL yields `None`.
#[must_use]
pub fn query_max_nvme_temp_c_cached(ttl_sec: f64) -> Option<i64> {
    let cache = NVME_TEMP_CACHE.get_or_init(|| RwLock::new(None));
    let ttl = Duration::from_secs_f64(ttl_sec.clamp(0.0, 300.0));
    if ttl > Duration::ZERO {
        if let Ok(guard) = cache.read() {
            if let Some((ts, val)) = *guard {
                if ts.elapsed() <= ttl {
                    return val;
                }
            }
        }
    }
    let refresh_mtx = NVME_REFRESH_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _refresh_guard = refresh_mtx.lock().ok();
    if ttl > Duration::ZERO {
        if let Ok(guard) = cache.read() {
            if let Some((ts, val)) = *guard {
                if ts.elapsed() <= ttl {
                    return val;
                }
            }
        }
    }
    #[cfg(feature = "win32-admin-com")]
    let max_t = probe_nvme_temp_ioctl().or_else(|| {
        let disks = query_physical_disks_health();
        disks.iter().filter_map(|d| d.temperature_c).max()
    });
    #[cfg(not(feature = "win32-admin-com"))]
    let max_t = probe_nvme_temp_ioctl();
    if let Ok(mut guard) = cache.write() {
        *guard = Some((Instant::now(), max_t));
    }
    max_t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_thread_priority_guard_enters_and_drops_cleanly() {
        let _disabled = BackgroundThreadPriorityGuard::enter(false);
        let _enabled = BackgroundThreadPriorityGuard::enter(true);
        let _eco_off = ProcessEcoQosGuard::enter(false);
        let _eco_on = ProcessEcoQosGuard::enter(true);
        let _mem_off = ProcessMemoryPriorityGuard::enter(false);
        let _mem_on = ProcessMemoryPriorityGuard::enter(true);
        update_win32_scan_hints(2, true);
        assert_eq!(win32_scan_hints(), (2, true));
        update_win32_scan_hints(4, true);
    }

    #[test]
    fn apply_file_very_low_io_priority_handles_temp_file() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p = td.path().join("io_prio.bin");
        if std::fs::write(&p, b"maint-low-io-prio-test").is_ok() {
            if let Ok(f) = std::fs::File::open(&p) {
                let _ = apply_file_very_low_io_priority(&f);
            }
        }
    }

    #[test]
    fn nvme_health_log_parser_and_eco_qos_guard_reject_invalid_bounds() {
        let mut raw = [0u8; 512];
        // 318 K -> 45 C, wear 7%, 1234h power-on, 2 media errors.
        let k_bytes = 318u16.to_le_bytes();
        raw[1] = k_bytes[0];
        raw[2] = k_bytes[1];
        raw[5] = 7;
        raw[128..144].copy_from_slice(&1234u128.to_le_bytes());
        raw[160..176].copy_from_slice(&2u128.to_le_bytes());
        let parsed = parse_nvme_health_info_log(&raw);
        assert_eq!(
            parsed,
            Some(NvmeSmartHealthSample {
                temperature_c: Some(45),
                wear_pct: Some(7),
                power_on_hours: Some(1234),
                media_errors: Some(2),
            })
        );
        assert_eq!(parse_nvme_health_info_log(&raw[..64]), None);
        assert!(!set_process_eco_qos_and_mem_priority(0, true));
        assert!(!set_process_eco_qos_and_mem_priority(4, false));
        let self_pid = std::process::id();
        let _ = set_process_eco_qos_and_mem_priority(self_pid, false);
    }
}
