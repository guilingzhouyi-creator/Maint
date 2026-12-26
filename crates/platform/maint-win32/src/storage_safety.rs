//! Win11 storage controller safety gate (Storport BSOD 0x139 guard) and zero-wake dGPU D-state probe.
//!
//! Queries PnP parent controller `DEVPKEY_Device_Service` before issuing raw NVMe/temperature IOCTLs
//! so unsupported RAID/VMD controllers (such as Intel RST `iaStorVD`) are blocked fail-closed.

use maint_primitives::{GpuPowerState, StorageDriverSafety, classify_storage_driver};
use std::collections::BTreeMap;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Parent, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW,
};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
};
use windows_sys::core::GUID;

/// Neutral default Windows inbox allowlist for raw NVMe protocol IOCTLs.
pub const DEFAULT_ALLOWED_NVME_DRIVERS: &[&str] = &["stornvme"];
/// Neutral default Windows inbox allowlist for storage temperature IOCTLs.
pub const DEFAULT_ALLOWED_TEMP_DRIVERS: &[&str] =
    &["stornvme", "storahci", "atapi", "usbstor", "uaspstor"];

use crate::constants::DEFAULT_GPU_DRIVER_CACHE_TTL_SEC;
use crate::nt_constants::{
    CM_DRP_SERVICE_PROP, CR_SUCCESS_U32, DEVPKEY_DEVICE_POWER_DATA_FMTID,
    DEVPKEY_DEVICE_POWER_DATA_PID, DISPLAY_ADAPTER_CLASS_GUID,
};
const DRIVER_CACHE_TTL: Duration = Duration::from_secs(DEFAULT_GPU_DRIVER_CACHE_TTL_SEC);

#[repr(C)]
struct RawDevPropKey {
    fmtid: GUID,
    pid: u32,
}

const DEVPKEY_DEVICE_POWER_DATA: RawDevPropKey = RawDevPropKey {
    fmtid: DEVPKEY_DEVICE_POWER_DATA_FMTID,
    pid: DEVPKEY_DEVICE_POWER_DATA_PID,
};

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented Windows `cfgmgr32.dll` DevNode API ABIs.
#[link(name = "cfgmgr32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn CM_Get_DevNode_Registry_PropertyW(
        dn_dev_inst: u32,
        ul_property: u32,
        pul_reg_data_type: *mut u32,
        buffer: *mut core::ffi::c_void,
        pul_length: *mut u32,
        ul_flags: u32,
    ) -> u32;
    fn CM_Get_DevNode_PropertyW(
        dn_dev_inst: u32,
        property_key: *const RawDevPropKey,
        property_type: *mut u32,
        property_buffer: *mut u8,
        property_buffer_size: *mut u32,
        ul_flags: u32,
    ) -> u32;
}

struct DevInfoGuard(HDEVINFO);

impl Drop for DevInfoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned valid by `SetupDiGetClassDevsW`.
        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

type DriveServiceCache = RwLock<Option<(Instant, BTreeMap<u32, String>)>>;
static DRIVE_SERVICE_CACHE: OnceLock<DriveServiceCache> = OnceLock::new();

fn wide_nul_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

fn read_controller_service(dev_inst: u32) -> Option<String> {
    let mut parent: u32 = 0;
    // SAFETY: `dev_inst` comes from SetupAPI `SP_DEVINFO_DATA.DevInst`; `parent` is initialized stack storage.
    if unsafe { CM_Get_Parent(&mut parent, dev_inst, 0) } != CR_SUCCESS_U32 || parent == 0 {
        return None;
    }
    let mut reg_type = 0u32;
    let mut buf = [0u16; 128];
    let mut byte_len = (buf.len() * 2) as u32;
    // SAFETY: `parent` is a valid devnode and `buf` holds `byte_len` writable bytes.
    let rc = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            parent,
            CM_DRP_SERVICE_PROP,
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
            0,
        )
    };
    if rc != CR_SUCCESS_U32 || byte_len < 2 {
        return None;
    }
    let units = ((byte_len as usize) / 2).min(buf.len());
    let name = wide_nul_to_string(&buf[..units]);
    (!name.is_empty()).then_some(name)
}

fn enumerate_drive_controller_services() -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    // SAFETY: enumerates active present disk interfaces into a RAII-guarded HDEVINFO list.
    let h_dev = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if h_dev == -1 || h_dev == 0 {
        return map;
    }
    let _guard = DevInfoGuard(h_dev);

    let mut idx = 0u32;
    let mut detail_buf = vec![0u8; 1024];
    loop {
        let mut if_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `h_dev` is valid and `if_data.cbSize` is initialized.
        if unsafe {
            SetupDiEnumDeviceInterfaces(
                h_dev,
                std::ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                idx,
                &mut if_data,
            )
        } == 0
        {
            break;
        }
        idx += 1;

        let mut needed = 0u32;
        // SAFETY: probes required byte size for `SP_DEVICE_INTERFACE_DETAIL_DATA_W`.
        unsafe {
            let _ = SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                std::ptr::null_mut(),
                0,
                &mut needed,
                std::ptr::null_mut(),
            );
        }
        let need_sz = needed as usize;
        if need_sz < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() || need_sz > 16_384 {
            continue;
        }
        if detail_buf.len() < need_sz {
            detail_buf.resize(need_sz, 0);
        }
        let detail_ptr = detail_buf
            .as_mut_ptr()
            .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        // SAFETY: `detail_buf` spans `need_sz >= size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()` bytes.
        unsafe {
            (*detail_ptr).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        }
        let mut dev_info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `detail_buf` and `dev_info` are properly sized and initialized.
        if unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                detail_ptr,
                need_sz as u32,
                &mut needed,
                &mut dev_info,
            )
        } == 0
        {
            continue;
        }
        let path_off = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
        if path_off >= need_sz {
            continue;
        }
        // SAFETY: `DevicePath` is a NUL-terminated UTF-16 tail inside `detail_buf[path_off..need_sz]`.
        let path_ptr = unsafe { detail_buf.as_ptr().add(path_off).cast::<u16>() };
        // SAFETY: zero-access metadata open to read `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
        let h_disk = unsafe {
            CreateFileW(
                path_ptr,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h_disk == INVALID_HANDLE_VALUE || h_disk.is_null() {
            continue;
        }
        let mut dev_num = STORAGE_DEVICE_NUMBER::default();
        let mut ret = 0u32;
        // SAFETY: `dev_num` is valid stack output storage for `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
        let ok = unsafe {
            DeviceIoControl(
                h_disk,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                std::ptr::null(),
                0,
                (&raw mut dev_num).cast(),
                std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            ) != 0
        };
        crate::handles::close_raw_handle(h_disk);
        if !ok {
            continue;
        }
        if let Some(svc) = read_controller_service(dev_info.DevInst) {
            map.insert(dev_num.DeviceNumber, svc);
        }
    }
    map
}

/// Resolve the parent PnP controller service name for `\\.\PhysicalDrive{drive_idx}` (60 s TTL cache).
#[must_use]
pub fn query_physical_drive_controller_service(drive_idx: u32) -> Option<String> {
    let cache = DRIVE_SERVICE_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read()
        && let Some((ts, ref map)) = *guard
        && ts.elapsed() <= DRIVER_CACHE_TTL
    {
        return map.get(&drive_idx).cloned();
    }
    let fresh = enumerate_drive_controller_services();
    let hit = fresh.get(&drive_idx).cloned();
    if let Ok(mut guard) = cache.write() {
        *guard = Some((Instant::now(), fresh));
    }
    hit
}

/// Check whether `\\.\PhysicalDrive{drive_idx}` sits behind a controller service permitted by `allowlist`.
#[must_use]
pub fn query_drive_driver_safety(drive_idx: u32, allowlist: &[&str]) -> StorageDriverSafety {
    let svc = query_physical_drive_controller_service(drive_idx);
    classify_storage_driver(svc.as_deref(), allowlist)
}

/// Zero-wake PnP D-state query for present display adapters via `DEVPKEY_Device_PowerData` (~0.2 ms).
///
/// Prevents polling invasive telemetry APIs (e.g. NVML/ADL/D3DKMT perf) while a hybrid dGPU sleeps in D1..=D3.
#[must_use]
pub fn query_gpu_power_states() -> Vec<(String, GpuPowerState)> {
    let mut out = Vec::new();
    // SAFETY: enumerates present display-class devnodes without waking GPU hardware.
    let h_dev = unsafe {
        SetupDiGetClassDevsW(
            &DISPLAY_ADAPTER_CLASS_GUID,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT,
        )
    };
    if h_dev == -1 || h_dev == 0 {
        return out;
    }
    let _guard = DevInfoGuard(h_dev);

    let mut idx = 0u32;
    loop {
        let mut dev_info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `h_dev` valid and `dev_info.cbSize` initialized.
        if unsafe { SetupDiEnumDeviceInfo(h_dev, idx, &mut dev_info) } == 0 {
            break;
        }
        idx += 1;

        let mut name_buf = [0u16; 256];
        let mut reg_ty = 0u32;
        let mut needed = 0u32;
        // SAFETY: reads `SPDRP_DEVICEDESC` (0) into stack buffer.
        let got_name = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                h_dev,
                &dev_info,
                0,
                &mut reg_ty,
                name_buf.as_mut_ptr().cast(),
                (name_buf.len() * 2) as u32,
                &mut needed,
            ) != 0
        };
        let desc = if got_name {
            wide_nul_to_string(&name_buf)
        } else {
            format!("DisplayAdapter#{idx}")
        };

        let mut prop_ty = 0u32;
        let mut power_buf = [0u8; 64];
        let mut power_len = power_buf.len() as u32;
        // SAFETY: reads `CM_POWER_DATA` binary property; `PD_MostRecentPowerState` resides at offset 4.
        let rc = unsafe {
            CM_Get_DevNode_PropertyW(
                dev_info.DevInst,
                &DEVPKEY_DEVICE_POWER_DATA,
                &mut prop_ty,
                power_buf.as_mut_ptr(),
                &mut power_len,
                0,
            )
        };
        let state = if rc == CR_SUCCESS_U32 && power_len >= 8 {
            let most_recent_d =
                u32::from_le_bytes([power_buf[4], power_buf[5], power_buf[6], power_buf[7]]);
            match most_recent_d {
                1 => GpuPowerState::ActiveD0,
                2..=4 => GpuPowerState::LowPowerSleep,
                _ => GpuPowerState::Unknown,
            }
        } else {
            GpuPowerState::Unknown
        };
        out.push((desc, state));
    }
    out
}
