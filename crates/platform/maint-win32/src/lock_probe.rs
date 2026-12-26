use crate::os_env::to_wide_nul;
use maint_core::CompactName;
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};

/// Process/service holding an open file handle as reported by Windows Restart Manager (`rstrtmgr.dll`).
#[derive(Debug, Clone)]
pub struct LockingProcessInfo {
    pub pid: u32,
    pub app_name: CompactName,
    pub service_name: CompactName,
    pub app_type: i32,
    pub restartable: bool,
}

struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        // SAFETY: closes Restart Manager session handle returned by `RmStartSession`.
        unsafe {
            let _ = RmEndSession(self.0);
        }
    }
}

fn wide_z_to_compact(buf: &[u16]) -> CompactName {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return CompactName::default();
    }
    crate::simd_utf16::utf16_decode_compact(&buf[..end])
}

/// Structured error returned by Windows Restart Manager lock probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockProbeError {
    SessionStartFailed(u32),
    RegisterFailed(u32),
    ProbeFailed(u32),
    ListFailed(u32),
}

/// Query active processes/services locking `path` via Windows Restart Manager (`RmGetList`),
/// surfacing session/registration/query error codes instead of silently returning empty.
pub fn try_query_locking_processes(
    path: &Path,
    max_results: usize,
) -> Result<Vec<LockingProcessInfo>, LockProbeError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut session = 0u32;
    let mut sess_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    // SAFETY: valid mutable session handle & `CCH_RM_SESSION_KEY + 1` buffer.
    let rc = unsafe { RmStartSession(&mut session, 0, sess_key.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return Err(LockProbeError::SessionStartFailed(rc));
    }
    let _guard = RmSessionGuard(session);

    let wide_path = to_wide_nul(path);
    let resources = [wide_path.as_ptr()];
    // SAFETY: `session` active, single NUL-terminated UTF-16 resource path.
    let reg_rc = unsafe {
        RmRegisterResources(
            session,
            1,
            resources.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_rc != ERROR_SUCCESS {
        return Err(LockProbeError::RegisterFailed(reg_rc));
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reboot_reasons = 0u32;
    // SAFETY: first call probes required `RM_PROCESS_INFO` count (`ERROR_MORE_DATA`).
    let probe_rc = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };
    if probe_rc != ERROR_MORE_DATA && probe_rc != ERROR_SUCCESS {
        return Err(LockProbeError::ProbeFailed(probe_rc));
    }
    if needed == 0 {
        return Ok(Vec::new());
    }

    // Clamp BEFORE allocating to prevent unbounded host memory allocation when many lockers exist.
    let cap = (needed as usize).min(max_results.clamp(1, 64));
    let mut infos = vec![RM_PROCESS_INFO::default(); cap];
    count = cap as u32;
    // SAFETY: `infos` has exactly `count` zeroed elements bounded by `max_results.clamp(1, 64)`.
    let list_rc = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            infos.as_mut_ptr(),
            &mut reboot_reasons,
        )
    };
    if list_rc != ERROR_SUCCESS && list_rc != ERROR_MORE_DATA {
        return Err(LockProbeError::ListFailed(list_rc));
    }

    Ok(infos
        .into_iter()
        .take((count as usize).min(cap))
        .map(|info| LockingProcessInfo {
            pid: info.Process.dwProcessId,
            app_name: wide_z_to_compact(&info.strAppName),
            service_name: wide_z_to_compact(&info.strServiceShortName),
            app_type: info.ApplicationType,
            restartable: info.bRestartable != 0,
        })
        .collect())
}

/// Query active processes/services locking `path` via Windows Restart Manager (`RmGetList`).
#[must_use]
pub fn query_locking_processes(path: &Path, max_results: usize) -> Vec<LockingProcessInfo> {
    try_query_locking_processes(path, max_results).unwrap_or_default()
}

/// Query active locking processes via Restart Manager, falling back to the Job-isolated
/// `maint --internal-handle-scan` worker when Restart Manager fails or reports no owners.
pub fn try_query_locking_processes_with_fallback(
    path: &Path,
    max_results: usize,
    scan_exe: Option<&Path>,
) -> Result<Vec<LockingProcessInfo>, LockProbeError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let rm_res = try_query_locking_processes(path, max_results);
    match rm_res {
        Ok(ref list) if !list.is_empty() => return rm_res,
        _ => {}
    }
    let Some(exe) = scan_exe.filter(|p| p.is_file()) else {
        return rm_res;
    };
    let cap = max_results.clamp(1, 64);
    let cfg = maint_core::HandleScanConfig {
        max_entries: cap,
        ..Default::default()
    };
    match crate::handle_scan_host::scan_locking_handles_isolated(exe, &[path], &cfg) {
        Ok(outcome) => {
            let mut seen = Vec::new();
            let mut out = Vec::new();
            for hit in outcome.hits {
                if seen.contains(&hit.pid) {
                    continue;
                }
                seen.push(hit.pid);
                let name = crate::memory_pdh::query_pid_exe_path(hit.pid)
                    .and_then(|p| {
                        Path::new(&p)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned())
                    })
                    .unwrap_or_default();
                out.push(LockingProcessInfo {
                    pid: hit.pid,
                    app_name: CompactName::from_str_slice(&name),
                    service_name: CompactName::default(),
                    app_type: 0,
                    restartable: false,
                });
                if out.len() >= cap {
                    break;
                }
            }
            if out.is_empty() { rm_res } else { Ok(out) }
        }
        Err(_) => rm_res,
    }
}
