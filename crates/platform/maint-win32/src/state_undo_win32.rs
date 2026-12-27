//! Native Win32/SCM reversible state snapshot and idempotent restore primitives.
//!
//! Uses `winreg` and direct SCM APIs (`advapi32.dll` via `raw-dylib +verbatim`) with zero
//! `reg.exe` / `sc.exe` child shell-outs.

use crate::os_env::{ScHandleGuard, with_wide_nul};
use maint_core::error::{MaintError, Result};
use maint_core::{
    RegistryHive, RegistryValueSnapshot, ServiceStartMode, StateRestoreStatus, StateUndoEntry,
};
use std::io::ErrorKind;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO,
    SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, RegType};
use winreg::{RegKey, RegValue};

use crate::nt_constants::ERROR_SERVICE_DOES_NOT_EXIST_U32;

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented Windows `advapi32.dll` SCM API ABIs.
#[link(name = "advapi32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn QueryServiceConfigW(
        h_service: windows_sys::Win32::System::Services::SC_HANDLE,
        lp_service_config: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> windows_sys::core::BOOL;
    fn QueryServiceConfig2W(
        h_service: windows_sys::Win32::System::Services::SC_HANDLE,
        dw_info_level: u32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> windows_sys::core::BOOL;
    fn ChangeServiceConfig2W(
        h_service: windows_sys::Win32::System::Services::SC_HANDLE,
        dw_info_level: u32,
        lp_info: *const core::ffi::c_void,
    ) -> windows_sys::core::BOOL;
}

fn root_key(hive: RegistryHive) -> RegKey {
    match hive {
        RegistryHive::CurrentUser => RegKey::predef(HKEY_CURRENT_USER),
        RegistryHive::LocalMachine => RegKey::predef(HKEY_LOCAL_MACHINE),
    }
}

fn decode_utf16_reg_string(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn encode_utf16_reg_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(core::iter::once(0)) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Read the current typed snapshot of a Windows registry value (`Absent` if key or value is missing).
pub fn snapshot_registry_value(
    hive: RegistryHive,
    subkey: &str,
    value_name: &str,
) -> Result<RegistryValueSnapshot> {
    let root = root_key(hive);
    let key = match root.open_subkey_with_flags(subkey, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(RegistryValueSnapshot::Absent),
        Err(e) => {
            return Err(MaintError::IoPath {
                path: subkey.into(),
                source: e,
            });
        }
    };
    let raw = match key.get_raw_value(value_name) {
        Ok(v) => v,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(RegistryValueSnapshot::Absent),
        Err(e) => {
            return Err(MaintError::IoPath {
                path: subkey.into(),
                source: e,
            });
        }
    };
    match raw.vtype {
        RegType::REG_SZ => Ok(RegistryValueSnapshot::Sz(decode_utf16_reg_string(
            &raw.bytes,
        ))),
        RegType::REG_EXPAND_SZ => Ok(RegistryValueSnapshot::ExpandSz(decode_utf16_reg_string(
            &raw.bytes,
        ))),
        RegType::REG_DWORD if raw.bytes.len() >= 4 => {
            Ok(RegistryValueSnapshot::Dword(u32::from_le_bytes([
                raw.bytes[0],
                raw.bytes[1],
                raw.bytes[2],
                raw.bytes[3],
            ])))
        }
        RegType::REG_QWORD if raw.bytes.len() >= 8 => {
            Ok(RegistryValueSnapshot::Qword(u64::from_le_bytes([
                raw.bytes[0],
                raw.bytes[1],
                raw.bytes[2],
                raw.bytes[3],
                raw.bytes[4],
                raw.bytes[5],
                raw.bytes[6],
                raw.bytes[7],
            ])))
        }
        other => Err(MaintError::InvalidConfig(format!(
            "unsupported registry value type for state undo: {other:?}"
        ))),
    }
}

/// Idempotently restore a Windows registry value to its recorded snapshot (preserving `REG_EXPAND_SZ`).
pub fn restore_registry_value(
    hive: RegistryHive,
    subkey: &str,
    value_name: &str,
    old_value: &RegistryValueSnapshot,
) -> Result<StateRestoreStatus> {
    let root = root_key(hive);
    if matches!(old_value, RegistryValueSnapshot::Absent) {
        let key = match root.open_subkey_with_flags(subkey, KEY_READ | KEY_WRITE) {
            Ok(k) => k,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(StateRestoreStatus::AlreadyRestored);
            }
            Err(e) => {
                return Err(MaintError::IoPath {
                    path: subkey.into(),
                    source: e,
                });
            }
        };
        if key.get_raw_value(value_name).is_err() {
            return Ok(StateRestoreStatus::AlreadyRestored);
        }
        return match key.delete_value(value_name) {
            Ok(()) => Ok(StateRestoreStatus::Restored),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(StateRestoreStatus::AlreadyRestored),
            Err(e) => Err(MaintError::IoPath {
                path: subkey.into(),
                source: e,
            }),
        };
    }

    if let Ok(cur) = snapshot_registry_value(hive, subkey, value_name)
        && &cur == old_value
    {
        return Ok(StateRestoreStatus::AlreadyRestored);
    }

    let (key, _disp) = root
        .create_subkey_with_flags(subkey, KEY_READ | KEY_WRITE)
        .map_err(|e| MaintError::IoPath {
            path: subkey.into(),
            source: e,
        })?;
    let write_res = match old_value {
        RegistryValueSnapshot::Absent => Ok(()),
        RegistryValueSnapshot::Sz(s) => key.set_value(value_name, s),
        RegistryValueSnapshot::ExpandSz(s) => key.set_raw_value(
            value_name,
            &RegValue {
                vtype: RegType::REG_EXPAND_SZ,
                bytes: encode_utf16_reg_bytes(s).into(),
            },
        ),
        RegistryValueSnapshot::Dword(v) => key.set_value(value_name, v),
        RegistryValueSnapshot::Qword(v) => key.set_value(value_name, v),
    };
    write_res.map_err(|e| MaintError::IoPath {
        path: subkey.into(),
        source: e,
    })?;
    Ok(StateRestoreStatus::Restored)
}

/// Query a Windows service's startup mode natively via SCM (`Ok(None)` if service does not exist).
pub fn query_service_start_mode(service_name: &str) -> Result<Option<ServiceStartMode>> {
    // SAFETY: connects read-only to local SCM database.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        // SAFETY: reads error code immediately after failed SCM open.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenSCManagerW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let svc = ScHandleGuard(with_wide_nul(service_name, |w| {
        // SAFETY: `w` is NUL-terminated UTF-16 service name.
        unsafe { OpenServiceW(scm.0, w, SERVICE_QUERY_CONFIG) }
    }));
    if svc.0.is_null() {
        // SAFETY: reads error code immediately after failed service open.
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_DOES_NOT_EXIST_U32 {
            return Ok(None);
        }
        return Err(MaintError::Win32 {
            api: "OpenServiceW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let mut needed = 0u32;
    // SAFETY: probes required buffer size for `QUERY_SERVICE_CONFIGW`.
    unsafe {
        let _ = QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut needed);
    }
    if !(8..=65_536).contains(&needed) {
        // SAFETY: immediate error code inspection.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "QueryServiceConfigW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` matches probed byte size for `QUERY_SERVICE_CONFIGW`.
    if unsafe { QueryServiceConfigW(svc.0, buf.as_mut_ptr(), needed, &mut needed) } == 0 {
        // SAFETY: immediate error code inspection.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "QueryServiceConfigW",
            code,
            detail: service_name.to_owned(),
        });
    }
    // `dwStartType` is at offset 4 (`dwServiceType: u32, dwStartType: u32`).
    let start_type = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mode = match start_type {
        SERVICE_AUTO_START => {
            let mut delayed = SERVICE_DELAYED_AUTO_START_INFO {
                fDelayedAutostart: 0,
            };
            let mut d_needed = 0u32;
            // SAFETY: reads `SERVICE_DELAYED_AUTO_START_INFO` into initialized stack struct.
            let ok = unsafe {
                QueryServiceConfig2W(
                    svc.0,
                    SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                    (&raw mut delayed).cast(),
                    core::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>() as u32,
                    &mut d_needed,
                ) != 0
            };
            if ok && delayed.fDelayedAutostart != 0 {
                ServiceStartMode::DelayedAuto
            } else {
                ServiceStartMode::Auto
            }
        }
        SERVICE_DEMAND_START => ServiceStartMode::Demand,
        SERVICE_DISABLED => ServiceStartMode::Disabled,
        other => ServiceStartMode::Other(other),
    };
    Ok(Some(mode))
}

/// Idempotently restore a Windows service's startup mode via SCM (`AbsentSkipped` if error 1060).
pub fn restore_service_start_mode(
    service_name: &str,
    old_mode: ServiceStartMode,
) -> Result<StateRestoreStatus> {
    if !old_mode.is_mutable_user_mode() {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to restore non-standard service start mode for `{service_name}`"
        )));
    }
    if let Some(cur) = query_service_start_mode(service_name)?
        && cur == old_mode
    {
        return Ok(StateRestoreStatus::AlreadyRestored);
    }
    // SAFETY: connects to local SCM database.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        // SAFETY: reads error code immediately after failed SCM open.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenSCManagerW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let svc = ScHandleGuard(with_wide_nul(service_name, |w| {
        // SAFETY: `w` is NUL-terminated UTF-16 service name.
        unsafe { OpenServiceW(scm.0, w, SERVICE_CHANGE_CONFIG) }
    }));
    if svc.0.is_null() {
        // SAFETY: reads error code immediately after failed service open.
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_DOES_NOT_EXIST_U32 {
            return Ok(StateRestoreStatus::AbsentSkipped);
        }
        return Err(MaintError::Win32 {
            api: "OpenServiceW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let win_start = match old_mode {
        ServiceStartMode::Auto | ServiceStartMode::DelayedAuto => SERVICE_AUTO_START,
        ServiceStartMode::Demand => SERVICE_DEMAND_START,
        ServiceStartMode::Disabled => SERVICE_DISABLED,
        ServiceStartMode::Other(_) => SERVICE_NO_CHANGE,
    };
    // SAFETY: changes only `dwStartType`; all other params are `SERVICE_NO_CHANGE` or null.
    if unsafe {
        ChangeServiceConfigW(
            svc.0,
            SERVICE_NO_CHANGE,
            win_start,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    } == 0
    {
        // SAFETY: reads error code immediately after `ChangeServiceConfigW`.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "ChangeServiceConfigW",
            code,
            detail: service_name.to_owned(),
        });
    }
    if matches!(
        old_mode,
        ServiceStartMode::Auto | ServiceStartMode::DelayedAuto
    ) {
        let info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: i32::from(matches!(old_mode, ServiceStartMode::DelayedAuto)),
        };
        // SAFETY: explicitly sets or clears delayed-auto flag so `Auto` never retains a stale delay.
        if unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                (&raw const info).cast(),
            )
        } == 0
        {
            // SAFETY: reads error code immediately after `ChangeServiceConfig2W`.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "ChangeServiceConfig2W",
                code,
                detail: service_name.to_owned(),
            });
        }
    }
    Ok(StateRestoreStatus::Restored)
}

/// Dispatch replay of a validated [`StateUndoEntry`] natively via `winreg` or SCM.
pub fn replay_state_undo_entry(entry: &StateUndoEntry) -> Result<StateRestoreStatus> {
    entry
        .validate()
        .map_err(|msg| MaintError::InvalidConfig(msg.to_owned()))?;
    match entry {
        StateUndoEntry::Registry {
            hive,
            subkey,
            value_name,
            old_value,
        } => restore_registry_value(*hive, subkey, value_name, old_value),
        StateUndoEntry::ServiceStart {
            service_name,
            old_mode,
        } => restore_service_start_mode(service_name, *old_mode),
    }
}
