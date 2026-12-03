//! Hardware-safety OS primitives: background I/O thread throttling and TTL-cached NVMe temperature probe.

use crate::wmi_storage::query_physical_disks_health;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, ProcessPowerThrottling, SetProcessInformation,
    SetThreadPriority, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
};

/// Scoped RAII guard shifting the current worker thread into Windows background I/O & CPU scheduling mode.
pub struct BackgroundThreadPriorityGuard {
    active: bool,
}

impl BackgroundThreadPriorityGuard {
    /// Enter `THREAD_MODE_BACKGROUND_BEGIN` on the current thread when `enabled` is true.
    #[must_use]
    pub fn enter(enabled: bool) -> Self {
        if !enabled {
            return Self { active: false };
        }
        // SAFETY: `GetCurrentThread()` returns a pseudo-handle valid for the calling thread; flag lowers only this thread's priority.
        let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
        Self { active: ok != 0 }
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

type NvmeTempCache = RwLock<Option<(Instant, Option<i64>)>>;
static NVME_TEMP_CACHE: OnceLock<NvmeTempCache> = OnceLock::new();

/// Query maximum physical disk temperature (Celsius) with a bounded TTL cache to avoid WMI polling overhead in loops.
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
    let disks = query_physical_disks_health();
    let max_t = disks.iter().filter_map(|d| d.temperature_c).max();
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
    }
}
