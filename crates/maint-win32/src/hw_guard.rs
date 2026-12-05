//! Hardware-safety OS primitives: background I/O thread throttling and TTL-cached NVMe temperature probe.

use crate::os_env::to_wide_nul;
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
use windows_sys::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, ProcessMemoryPriority, ProcessPowerThrottling,
    SetProcessInformation, SetThreadPriority, MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_NORMAL,
    MEMORY_PRIORITY_VERY_LOW, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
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

/// Apply `IoPriorityHintVeryLow` on an open file handle (`SetFileInformationByHandle`),
/// yielding disk queue bandwidth cleanly to foreground apps & builds. Best-effort no-op on unsupported handles.
pub fn apply_file_very_low_io_priority(file: &std::fs::File) -> bool {
    let info = FILE_IO_PRIORITY_HINT_INFO {
        PriorityHint: IoPriorityHintVeryLow,
    };
    let h = file.as_raw_handle() as HANDLE;
    // SAFETY: `h` is a valid open `File` handle and `info` is `#[repr(C)]` `FILE_IO_PRIORITY_HINT_INFO`.
    unsafe {
        SetFileInformationByHandle(
            h,
            FileIoPriorityHintInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_IO_PRIORITY_HINT_INFO>() as u32,
        ) != 0
    }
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
    let max_t = probe_nvme_temp_ioctl().or_else(|| {
        let disks = query_physical_disks_health();
        disks.iter().filter_map(|d| d.temperature_c).max()
    });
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
}
