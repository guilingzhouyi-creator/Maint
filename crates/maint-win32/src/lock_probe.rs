use crate::os_env::to_wide_nul;
use maint_core::CompactName;
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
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
    let (s, _) = crate::simd_utf16::utf16_decode_with_lower(&buf[..end]);
    CompactName::from(s)
}

/// Query active processes/services locking `path` via Windows Restart Manager (`RmGetList`).
#[must_use]
pub fn query_locking_processes(path: &Path, max_results: usize) -> Vec<LockingProcessInfo> {
    if !path.exists() {
        return Vec::new();
    }
    let mut session = 0u32;
    let mut sess_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    // SAFETY: valid mutable session handle & `CCH_RM_SESSION_KEY + 1` buffer.
    let rc = unsafe { RmStartSession(&mut session, 0, sess_key.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return Vec::new();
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
        return Vec::new();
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
    if (probe_rc != ERROR_MORE_DATA && probe_rc != ERROR_SUCCESS) || needed == 0 {
        return Vec::new();
    }

    let cap = (needed as usize).min(max_results.clamp(1, 64));
    let mut infos = vec![RM_PROCESS_INFO::default(); needed as usize];
    count = infos.len() as u32;
    // SAFETY: `infos` has `count` zeroed elements matching `needed`.
    let list_rc = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            infos.as_mut_ptr(),
            &mut reboot_reasons,
        )
    };
    if list_rc != ERROR_SUCCESS {
        return Vec::new();
    }

    infos
        .into_iter()
        .take((count as usize).min(cap))
        .map(|info| LockingProcessInfo {
            pid: info.Process.dwProcessId,
            app_name: wide_z_to_compact(&info.strAppName),
            service_name: wide_z_to_compact(&info.strServiceShortName),
            app_type: info.ApplicationType,
            restartable: info.bRestartable != 0,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn restart_manager_identifies_live_file_handle_owner() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let fp = td.path().join("locked_sample.dat");
        {
            let Ok(_locked) = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&fp)
            else {
                return;
            };
            let owners = query_locking_processes(&fp, 8);
            assert!(
                owners.iter().any(|o| o.pid == std::process::id()),
                "expected self PID in Restart Manager list, got: {owners:?}"
            );
        }
        let after = query_locking_processes(&fp, 8);
        assert!(after.is_empty());
    }
}
