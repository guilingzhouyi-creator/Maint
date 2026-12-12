use crate::os_env::{to_wide_nul as to_wide_null, ScHandleGuard};
use crate::sync::NamedEvent;
use maint_core::error::{MaintError, Result};
use std::ffi::c_void;
use std::sync::Arc;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::System::Services::{
    ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    Missing,
    Other(u32),
}

impl WinServiceState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Stopped => "Stopped",
            Self::StartPending => "StartPending",
            Self::StopPending => "StopPending",
            Self::Missing => "Missing",
            Self::Other(_) => "Unknown",
        }
    }
}

/// Query Windows service / kernel driver (`WinDivert`, `SysMain`) status natively via SCM without CIM/sc.exe.
#[must_use]
pub fn query_service_state(service_name: &str) -> WinServiceState {
    // SAFETY: connects to local SCM with `SC_MANAGER_CONNECT`.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        return WinServiceState::Missing;
    }
    let wname = to_wide_null(service_name);
    // SAFETY: `scm.0` valid; queries status only.
    let svc = ScHandleGuard(unsafe { OpenServiceW(scm.0, wname.as_ptr(), SERVICE_QUERY_STATUS) });
    if svc.0.is_null() {
        return WinServiceState::Missing;
    }
    // SAFETY: `SERVICE_STATUS_PROCESS` is POD C struct zero-initialized prior to SCM query.
    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    // SAFETY: `svc.0` valid; buffer sized cleanly to `SERVICE_STATUS_PROCESS`.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ) != 0
    };
    if !ok {
        return WinServiceState::Missing;
    }
    match ssp.dwCurrentState {
        SERVICE_RUNNING => WinServiceState::Running,
        SERVICE_STOPPED => WinServiceState::Stopped,
        SERVICE_START_PENDING => WinServiceState::StartPending,
        SERVICE_STOP_PENDING => WinServiceState::StopPending,
        other => WinServiceState::Other(other),
    }
}

/// Attempt to start a Windows service/driver via SCM (requires admin rights for kernel drivers).
pub fn start_service_by_name(service_name: &str) -> Result<()> {
    // SAFETY: connects to local SCM.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        // SAFETY: error lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenSCManagerW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let wname = to_wide_null(service_name);
    // SAFETY: requests `SERVICE_START | SERVICE_QUERY_STATUS`.
    let svc = ScHandleGuard(unsafe {
        OpenServiceW(scm.0, wname.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS)
    });
    if svc.0.is_null() {
        // SAFETY: error lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenServiceW",
            code,
            detail: service_name.to_owned(),
        });
    }
    // SAFETY: starts service with zero extra CLI args.
    if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
        // SAFETY: error lookup (note ERROR_SERVICE_ALREADY_RUNNING = 1056 is non-fatal).
        let code = unsafe { GetLastError() };
        if code != 1056 {
            return Err(MaintError::Win32 {
                api: "StartServiceW",
                code,
                detail: service_name.to_owned(),
            });
        }
    }
    Ok(())
}

const PAUSABLE_MAINT_SERVICES: &[&str] = &["wuauserv", "DoSvc", "bits"];

/// RAII guard temporarily stopping an allowlisted Windows update/delivery service during elevated cache cleanup
/// and automatically restarting it on `Drop` if it was originally running.
pub struct ScopedServicePauseGuard {
    service_name: String,
    was_running: bool,
}

impl ScopedServicePauseGuard {
    /// Stop `service_name` if it is in `PAUSABLE_MAINT_SERVICES` and currently `Running`.
    #[must_use]
    pub fn pause_allowlisted(
        service_name: &str,
        wait_timeout: std::time::Duration,
    ) -> Option<Self> {
        let trimmed = service_name.trim();
        if !PAUSABLE_MAINT_SERVICES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(trimmed))
        {
            return None;
        }
        if !matches!(
            query_service_state(trimmed),
            WinServiceState::Running | WinServiceState::StartPending
        ) {
            return Some(Self {
                service_name: trimmed.to_owned(),
                was_running: false,
            });
        }
        // SAFETY: connects to local SCM.
        let scm = ScHandleGuard(unsafe {
            OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
        });
        if scm.0.is_null() {
            return None;
        }
        let wname = to_wide_null(trimmed);
        // SAFETY: requests `SERVICE_STOP | SERVICE_QUERY_STATUS` on allowlisted update service.
        let svc = ScHandleGuard(unsafe {
            OpenServiceW(scm.0, wname.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS)
        });
        if svc.0.is_null() {
            return None;
        }
        let mut st = SERVICE_STATUS::default();
        // SAFETY: valid service handle and stack `SERVICE_STATUS`.
        let ok = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) != 0 };
        if !ok {
            return None;
        }
        let deadline =
            std::time::Instant::now() + wait_timeout.min(std::time::Duration::from_secs(10));
        while std::time::Instant::now() < deadline {
            let mut ssp = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            // SAFETY: polls state directly on open `svc.0` handle (`SERVICE_QUERY_STATUS`).
            let q_ok = unsafe {
                QueryServiceStatusEx(
                    svc.0,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                ) != 0
            };
            if q_ok && ssp.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
        Some(Self {
            service_name: trimmed.to_owned(),
            was_running: true,
        })
    }
}

impl Drop for ScopedServicePauseGuard {
    fn drop(&mut self) {
        if self.was_running {
            let _ = start_service_by_name(&self.service_name);
        }
    }
}

/// RAII IP interface change subscription using `iphlpapi::NotifyIpInterfaceChange`.
/// Signals `wake_event` whenever Windows adds, removes, or changes network interfaces.
pub struct IpInterfaceWatcher {
    handle: HANDLE,
    ctx_raw: *mut Arc<NamedEvent>,
}

impl IpInterfaceWatcher {
    pub fn register(wake_event: Arc<NamedEvent>) -> Result<Self> {
        let boxed = Box::new(wake_event);
        let ctx_raw = Box::into_raw(boxed);

        unsafe extern "system" fn cb(
            ctx: *const c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _notify_type: MIB_NOTIFICATION_TYPE,
        ) {
            if !ctx.is_null() {
                // SAFETY: `ctx` is `Arc<NamedEvent>` owned by `IpInterfaceWatcher` until after `CancelMibChangeNotify2`.
                let ev_ref = unsafe { &*(ctx.cast::<Arc<NamedEvent>>()) };
                let _ = ev_ref.signal();
            }
        }

        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `cb` handles interface change callbacks safely; initial notification skipped (`0`).
        let rc = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(cb), ctx_raw.cast(), false, &mut handle)
        };
        if rc != 0 || handle.is_null() {
            // SAFETY: recover leaked `Box` because callback registration failed.
            unsafe {
                drop(Box::from_raw(ctx_raw));
            }
            return Err(MaintError::Win32 {
                api: "NotifyIpInterfaceChange",
                code: rc,
                detail: "failed to register interface watcher".to_owned(),
            });
        }
        Ok(Self { handle, ctx_raw })
    }
}

impl Drop for IpInterfaceWatcher {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `CancelMibChangeNotify2` guarantees no further callbacks invoke `cb` after return.
            unsafe {
                let _ = CancelMibChangeNotify2(self.handle);
            }
        }
        if !self.ctx_raw.is_null() {
            // SAFETY: notification canceled above, safe to reclaim `Box<Arc<NamedEvent>>`.
            unsafe {
                drop(Box::from_raw(self.ctx_raw));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_state_labels_and_allowlist_fail_closed() {
        assert_eq!(WinServiceState::Running.as_str(), "Running");
        assert_eq!(WinServiceState::Stopped.as_str(), "Stopped");
        assert_eq!(WinServiceState::StartPending.as_str(), "StartPending");
        assert_eq!(WinServiceState::StopPending.as_str(), "StopPending");
        assert_eq!(WinServiceState::Missing.as_str(), "Missing");
        assert_eq!(WinServiceState::Other(99).as_str(), "Unknown");

        assert_eq!(
            query_service_state("MaintNonExistentServiceTest123"),
            WinServiceState::Missing
        );
        assert!(ScopedServicePauseGuard::pause_allowlisted(
            "non_allowlisted_service_name",
            std::time::Duration::from_millis(50)
        )
        .is_none());
    }
}
