use super::com_helpers::{
    connect_wmi_namespace, get_prop_i64, get_prop_str, init_com_security_guard,
};
use super::{PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo};
use std::path::Path;
use windows::Win32::System::Wmi::{
    IWbemClassObject, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};
use windows::core::BSTR;

/// Query hardware storage health from `root\Microsoft\Windows\Storage` (`MSFT_PhysicalDisk`).
/// Uses direct `IOCTL_STORAGE_QUERY_PROPERTY` NVMe SMART Health Logs first, falling back to
/// `MSFT_StorageReliabilityCounter` WMI only for drives without native NVMe telemetry (SATA/USB/Virtual).
#[must_use]
pub fn query_physical_disks_health() -> Vec<PhysicalDiskHealth> {
    let _com = init_com_security_guard();
    let mut out = Vec::new();
    let Ok(svc) = connect_wmi_namespace(r"root\Microsoft\Windows\Storage") else {
        return out;
    };
    #[derive(Clone, Copy, Default)]
    struct DiskSmartMetrics {
        temperature_c: Option<i64>,
        wear_pct: Option<u64>,
        read_errors_uncorrected: Option<u64>,
        power_on_hours: Option<u64>,
    }
    // Query MSFT_PhysicalDisk first so NVMe drives can fetch SMART metrics directly via IOCTL without WMI counter query overhead.
    // SAFETY: scoped WMI COM calls strictly read-only with bounded enumerator iteration.
    unsafe {
        let wql = BSTR::from("WQL");
        let q = BSTR::from(
            "SELECT DeviceId, FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk",
        );
        let Ok(enm) = svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        ) else {
            return out;
        };
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut ret = 0u32;
            if enm
                .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                .is_err()
                || ret == 0
            {
                break;
            }
            if let Some(obj) = &objs[0] {
                let id = get_prop_str(obj, "DeviceId");
                let name = get_prop_str(obj, "FriendlyName");
                let media_num = get_prop_i64(obj, "MediaType", 0);
                let bus_num = get_prop_i64(obj, "BusType", 0);
                let size_b = get_prop_i64(obj, "Size", 0).max(0) as f64;
                let hs_num = get_prop_i64(obj, "HealthStatus", 5);
                let health = match hs_num {
                    0 => "Healthy",
                    1 => "Warning",
                    2 => "Unhealthy",
                    _ => "Unknown",
                }
                .to_owned();
                let media = match media_num {
                    3 => "HDD",
                    4 => "SSD",
                    5 => "SCM",
                    _ => "Unspecified",
                }
                .to_owned();
                let bus = match bus_num {
                    7 => "USB",
                    11 => "SATA",
                    14 => "Virtual",
                    15 => "FileBackedVirtual",
                    17 => "NVMe",
                    _ => "Other",
                }
                .to_owned();
                let ioctl_smart = if bus == "NVMe" {
                    id.trim()
                        .parse::<u32>()
                        .ok()
                        .and_then(crate::hw_guard::probe_nvme_smart_ioctl_by_drive)
                } else {
                    None
                };
                out.push(PhysicalDiskHealth {
                    id,
                    name,
                    media,
                    bus,
                    size_gb: (size_b / 1073741824.0 * 10.0).round() / 10.0,
                    health,
                    temperature_c: ioctl_smart.and_then(|s| s.temperature_c),
                    wear_pct: ioctl_smart.and_then(|s| s.wear_pct),
                    read_errors_uncorrected: ioctl_smart.and_then(|s| s.media_errors),
                    power_on_hours: ioctl_smart.and_then(|s| s.power_on_hours),
                });
            }
        }
    }

    let need_wmi_reliability = out.iter().any(|d| {
        d.bus != "Virtual"
            && d.bus != "FileBackedVirtual"
            && (d.temperature_c.is_none() || d.wear_pct.is_none())
    });
    if need_wmi_reliability {
        let mut smart_by_id: std::collections::HashMap<String, DiskSmartMetrics> =
            std::collections::HashMap::new();
        // SAFETY: optional fallback WMI reliability query only for non-NVMe drives or when IOCTL lacked coverage.
        unsafe {
            let wql = BSTR::from("WQL");
            let rq = BSTR::from(
                "SELECT DeviceId, Temperature, Wear, ReadErrorsUncorrected, PowerOnHours FROM MSFT_StorageReliabilityCounter",
            );
            if let Ok(enm) = svc.ExecQuery(
                &wql,
                &rq,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            ) {
                loop {
                    let mut objs: [Option<IWbemClassObject>; 1] = [None];
                    let mut ret = 0u32;
                    if enm
                        .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                        .is_err()
                        || ret == 0
                    {
                        break;
                    }
                    if let Some(obj) = &objs[0] {
                        let did = get_prop_str(obj, "DeviceId");
                        if !did.is_empty() {
                            let temperature_c = {
                                let t = get_prop_i64(obj, "Temperature", -999);
                                (t > -100 && t < 200).then_some(t)
                            };
                            let wear_pct = u64::try_from(get_prop_i64(obj, "Wear", -1)).ok();
                            let read_errors_uncorrected =
                                u64::try_from(get_prop_i64(obj, "ReadErrorsUncorrected", -1)).ok();
                            let power_on_hours =
                                u64::try_from(get_prop_i64(obj, "PowerOnHours", -1)).ok();
                            smart_by_id.insert(
                                did,
                                DiskSmartMetrics {
                                    temperature_c,
                                    wear_pct,
                                    read_errors_uncorrected,
                                    power_on_hours,
                                },
                            );
                        }
                    }
                }
            }
        }
        for d in &mut out {
            if let Some(smart) = smart_by_id.get(&d.id) {
                if d.temperature_c.is_none() {
                    d.temperature_c = smart.temperature_c;
                }
                if d.wear_pct.is_none() {
                    d.wear_pct = smart.wear_pct;
                }
                if d.read_errors_uncorrected.is_none() {
                    d.read_errors_uncorrected = smart.read_errors_uncorrected;
                }
                if d.power_on_hours.is_none() {
                    d.power_on_hours = smart.power_on_hours;
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Query GPU display adapter status from `root\cimv2` (`Win32_VideoController`).
#[must_use]
pub fn query_video_controllers() -> Vec<VideoAdapterStatus> {
    let _com = init_com_security_guard();
    let mut out = Vec::new();
    let Ok(svc) = connect_wmi_namespace(r"root\cimv2") else {
        return out;
    };
    // SAFETY: scoped read-only WMI COM query on local CIMv2 namespace.
    unsafe {
        let wql = BSTR::from("WQL");
        let q =
            BSTR::from("SELECT Name, DriverVersion, Status, AdapterRAM FROM Win32_VideoController");
        let Ok(enm) = svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        ) else {
            return out;
        };
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut ret = 0u32;
            if enm
                .Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
                .is_err()
                || ret == 0
            {
                break;
            }
            if let Some(obj) = &objs[0] {
                let ram = get_prop_i64(obj, "AdapterRAM", 0).max(0) as u64;
                out.push(VideoAdapterStatus {
                    name: get_prop_str(obj, "Name"),
                    driver: get_prop_str(obj, "DriverVersion"),
                    status: get_prop_str(obj, "Status"),
                    vram_mb: (ram as f64 / 1_048_576.0).round() as u64,
                    vram_used_mb: None,
                    vram_budget_mb: None,
                });
            }
        }
    }
    let _ = Path::new("");
    out
}

/// Query mounted fixed volumes via pure Win32 (`GetLogicalDriveStringsW` + `GetVolumeInformationByHandleW`),
/// avoiding slow `MSFT_Volume` WMI COM roundtrips.
#[must_use]
pub fn query_volumes_devdrive_info() -> Vec<VolumeDevDriveInfo> {
    let mut out = Vec::new();
    for vol in crate::filesystem_ntfs::query_fixed_volumes() {
        let Some(ch) = vol.drive.chars().find(|c| c.is_ascii_alphabetic()) else {
            continue;
        };
        let drive_letter = format!("{}:", ch.to_ascii_uppercase());
        let root_str = format!("{drive_letter}\\");
        let root_path = Path::new(&root_str);
        let (fs_handle, volume_flags) =
            crate::wof::query_volume_fs_flags_by_handle(root_path).unwrap_or((vol.fs, 0));
        let filesystem = fs_handle;
        let file_system_type = if filesystem.eq_ignore_ascii_case("ReFS") {
            15
        } else if filesystem.eq_ignore_ascii_case("NTFS") {
            14
        } else {
            0
        };
        let dev_volume_flag = crate::wof::query_is_persistent_dev_volume(root_path);
        let is_dev_drive = dev_volume_flag == Some(true)
            || file_system_type == 15
            || filesystem.eq_ignore_ascii_case("ReFS");
        let defender_async_filter = is_dev_drive.then(|| {
            let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
            let pol_dis: u32 = hklm
                .open_subkey(crate::constants::REG_DEFENDER_POLICIES_RTP_SUBKEY)
                .and_then(|k| k.get_value::<u32, _>("DisableAsyncScanOnDevDrive"))
                .unwrap_or(0);
            let rtp = hklm
                .open_subkey(crate::constants::REG_DEFENDER_RTP_SUBKEY)
                .ok();
            let rtp_dis: u32 = rtp
                .as_ref()
                .and_then(|k| k.get_value::<u32, _>("DisableAsyncScanOnDevDrive").ok())
                .unwrap_or(0);
            let dev_prot = rtp
                .as_ref()
                .and_then(|k| k.get_value::<u32, _>("EnableDevDriveProtection").ok())
                .unwrap_or(1);
            dev_prot != 0 && pol_dis == 0 && rtp_dis == 0
        });
        out.push(VolumeDevDriveInfo {
            drive_letter,
            filesystem,
            file_system_type,
            volume_flags,
            health_status: 0,
            is_dev_drive,
            dev_volume_flag,
            defender_async_filter,
        });
    }
    out.sort_by(|a, b| a.drive_letter.cmp(&b.drive_letter));
    out
}
