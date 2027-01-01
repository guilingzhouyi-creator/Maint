#[cfg(unix)]
mod linux_network;
#[cfg(unix)]
pub use linux_network::{LinuxNetworkSample, sample_linux_network};

use crate::POSIX_PLATFORM_IDENTITY;
#[cfg(unix)]
use crate::proc_probes;
#[cfg(unix)]
use maint_core::{AcceleratorOrPciSummary, BlockDeviceSummary, SystemBoardIdentity};
use maint_core::{HostHardwareQuick, NetworkProbeAndConfigPort, PortOutcome, TcpListenerRow};
#[cfg(unix)]
use std::path::Path;

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixHostTelemetryPort;

impl maint_core::HostTelemetryPort for PosixHostTelemetryPort {
    fn is_supported(&self) -> bool {
        cfg!(unix)
    }

    fn supports_probe(&self, probe: maint_core::probes::Probe) -> bool {
        cfg!(target_os = "linux")
            && matches!(
                probe,
                maint_core::probes::Probe::Memory | maint_core::probes::Probe::Uptime
            )
    }
    fn physical_memory(&self) -> PortOutcome<maint_core::probes::PhysicalMemory> {
        #[cfg(unix)]
        match std::fs::read_to_string("/proc/meminfo")
            .and_then(|s| proc_probes::parse_physical_memory(&s))
        {
            Ok(m) => return PortOutcome::Ok(m),
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return PortOutcome::Err(err.into());
            }
            Err(_) => {}
        }
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.physical_memory",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/meminfo not available on this host".to_owned(),
        })
    }

    fn query_os_memory_quick(&self) -> PortOutcome<maint_core::OsMemoryQuick> {
        let m = match self.physical_memory() {
            PortOutcome::Ok(m) => m,
            PortOutcome::Unsupported(reason) => return PortOutcome::Unsupported(reason),
            PortOutcome::Err(e) => return PortOutcome::Err(e),
        };
        const GIB: f64 = (1u64 << 30) as f64;
        PortOutcome::Ok(maint_core::OsMemoryQuick {
            total_gb: m.total_bytes as f64 / GIB,
            available_gb: m.available_bytes as f64 / GIB,
            used_gb: (m.total_bytes - m.available_bytes) as f64 / GIB,
            ..Default::default()
        })
    }

    fn query_uptime_secs(&self) -> maint_core::PortOutcome<u64> {
        #[cfg(unix)]
        match std::fs::read_to_string("/proc/uptime")
            .and_then(|s| proc_probes::parse_uptime_seconds(&s))
        {
            Ok(secs) => return PortOutcome::Ok(secs),
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return PortOutcome::Err(err.into());
            }
            Err(_) => {}
        }
        maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.uptime",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/uptime not available on this host".to_owned(),
        })
    }

    fn query_host_hardware_quick(&self) -> maint_core::PortOutcome<HostHardwareQuick> {
        #[cfg(unix)]
        {
            let cpu_info = std::fs::read_to_string("/proc/cpuinfo")
                .map(|t| proc_probes::parse_proc_cpuinfo_ext(&t))
                .unwrap_or_default();
            let (load_avg_1m, load_avg_5m, load_avg_15m) = std::fs::read_to_string("/proc/loadavg")
                .map(|t| proc_probes::parse_proc_loadavg(&t))
                .unwrap_or((0.0, 0.0, 0.0));
            let cpu_busy_pct = std::fs::read_to_string("/proc/stat")
                .ok()
                .and_then(|t| proc_probes::parse_proc_stat_cpu_totals(&t))
                .map_or(0.0, |cur| {
                    static LAST_CPU_TICKS: std::sync::OnceLock<
                        std::sync::Mutex<Option<(u64, u64)>>,
                    > = std::sync::OnceLock::new();
                    let cell = LAST_CPU_TICKS.get_or_init(|| std::sync::Mutex::new(None));
                    let mut guard = cell.lock().ok();
                    let prev = guard.as_ref().and_then(|g| **g);
                    if let Some(ref mut slot) = guard {
                        **slot = Some(cur);
                    }
                    proc_probes::compute_cpu_busy_pct_delta(prev, cur)
                });
            let LinuxNetworkSample {
                rx_bytes: net_rx_bytes,
                tx_bytes: net_tx_bytes,
                interfaces: network_interfaces,
            } = linux_network::read_network_sample();
            let uptime_secs = match self.query_uptime_secs() {
                PortOutcome::Ok(v) => v,
                _ => 0,
            };
            let temp_celsius = read_linux_hwmon_max_celsius();
            let cpu_mhz = read_linux_cpu_mhz(cpu_info.mhz);
            let numa_nodes = scan_linux_numa_nodes();
            let system = scan_linux_system_identity();
            let block_devices = scan_linux_block_devices();
            let accelerators = scan_linux_accelerators();
            PortOutcome::Ok(HostHardwareQuick {
                cpu_model: cpu_info.model,
                logical_cores: cpu_info.logical_cores,
                physical_cores: cpu_info.physical_cores,
                cpu_arch: Some(std::env::consts::ARCH.to_owned()),
                cpu_mhz,
                numa_nodes,
                load_avg_1m,
                load_avg_5m,
                load_avg_15m,
                cpu_busy_pct,
                temp_celsius,
                net_rx_bytes,
                net_tx_bytes,
                uptime_secs,
                system,
                block_devices,
                network_interfaces,
                accelerators,
            })
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.hardware",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc hardware telemetry requires Unix host".to_owned(),
        })
    }
}

#[cfg(unix)]
fn read_sysfs_clean(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    proc_probes::sanitize_sysfs_text(&raw)
}

#[cfg(unix)]
fn read_linux_cpu_mhz(proc_mhz: Option<f64>) -> Option<f64> {
    for rel in [
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
    ] {
        if let Some(txt) = read_sysfs_clean(Path::new(rel))
            && let Ok(khz) = txt.parse::<f64>()
            && khz.is_finite()
            && khz > 0.0
        {
            return Some(khz / 1000.0);
        }
    }
    proc_mhz
}

#[cfg(unix)]
fn scan_linux_numa_nodes() -> Option<u32> {
    let entries = std::fs::read_dir("/sys/devices/system/node").ok()?;
    let mut cnt = 0u32;
    for ent in entries.flatten().take(1024) {
        let name = ent.file_name();
        if proc_probes::is_numa_node_dir_name(&name.to_string_lossy()) && ent.path().is_dir() {
            cnt = cnt.saturating_add(1);
        }
    }
    (cnt > 0).then_some(cnt)
}

#[cfg(unix)]
fn scan_linux_system_identity() -> Option<SystemBoardIdentity> {
    let dmi = Path::new("/sys/class/dmi/id");
    let vendor = read_sysfs_clean(&dmi.join("sys_vendor"));
    let product_name = read_sysfs_clean(&dmi.join("product_name"))
        .or_else(|| read_sysfs_clean(Path::new("/proc/device-tree/model")));
    let bios_version = read_sysfs_clean(&dmi.join("bios_version"));
    if vendor.is_none() && product_name.is_none() && bios_version.is_none() {
        return None;
    }
    Some(SystemBoardIdentity {
        vendor,
        product_name,
        bios_version,
        arch: Some(std::env::consts::ARCH.to_owned()),
    })
}

#[cfg(unix)]
fn read_sysfs_dir_max_temp_c(hwmon_root: &Path) -> Option<f64> {
    let mut best: Option<f64> = None;
    let dirs = std::fs::read_dir(hwmon_root).ok()?;
    for dir in dirs.flatten() {
        let Ok(files) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        for f in files.flatten() {
            let name_s = f.file_name();
            let name = name_s.to_string_lossy();
            if !(name.starts_with("temp") && name.ends_with("_input")) {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(f.path())
                && let Ok(milli_c) = raw.trim().parse::<i64>()
                && (-40_000..=150_000).contains(&milli_c)
            {
                let c = (milli_c as f64) / 1000.0;
                best = Some(best.map_or(c, |cur| cur.max(c)));
            }
        }
    }
    best
}

#[cfg(unix)]
fn scan_linux_block_devices() -> Vec<BlockDeviceSummary> {
    const MAX_BLOCK_DEVICES: usize = 32;
    let Ok(rd) = std::fs::read_dir("/sys/class/block") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        // Kernel creates `partition` sysfs attribute for slice nodes; skip slices cleanly without name prefixes.
        if path.join("partition").exists() {
            continue;
        }
        let Some(sectors) =
            read_sysfs_clean(&path.join("size")).and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        if sectors == 0 {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let dev_dir = path.join("device");
        let model = read_sysfs_clean(&dev_dir.join("model"))
            .or_else(|| read_sysfs_clean(&path.join("model")));
        let bus = read_sysfs_clean(&dev_dir.join("transport")).or_else(|| {
            std::fs::read_link(dev_dir.join("subsystem"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        });
        let rotational =
            read_sysfs_clean(&path.join("queue/rotational")).and_then(|v| match v.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let removable = read_sysfs_clean(&path.join("removable")).and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
        let temp_celsius = read_sysfs_dir_max_temp_c(&dev_dir.join("hwmon"))
            .or_else(|| read_sysfs_dir_max_temp_c(&path.join("hwmon")));
        let size_gb = (sectors as f64) * 512.0 / (1024.0 * 1024.0 * 1024.0);
        out.push(BlockDeviceSummary {
            name,
            model,
            bus,
            size_gb,
            rotational,
            removable,
            temp_celsius,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.truncate(MAX_BLOCK_DEVICES);
    out
}

#[cfg(unix)]
fn scan_linux_accelerators() -> Vec<AcceleratorOrPciSummary> {
    const MAX_PCI_DEVICES: usize = 48;
    let mut drm_vram_by_slot: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    if let Ok(drm_rd) = std::fs::read_dir("/sys/class/drm") {
        for ent in drm_rd.flatten() {
            let dev_dir = ent.path().join("device");
            let Ok(uevent) = std::fs::read_to_string(dev_dir.join("uevent")) else {
                continue;
            };
            let kvs = proc_probes::parse_sysfs_uevent_kv(&uevent);
            let slot_opt = kvs
                .iter()
                .find(|(k, _)| *k == "PCI_SLOT_NAME")
                .map(|(_, v)| (*v).to_owned());
            if let Some(slot) = slot_opt
                && let Some(bytes_str) = read_sysfs_clean(&dev_dir.join("mem_info_vram_total"))
                && let Ok(bytes) = bytes_str.parse::<u64>()
                && bytes > 0
            {
                drm_vram_by_slot.insert(slot, bytes / (1024 * 1024));
            }
        }
    }
    let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        let slot = ent.file_name().to_string_lossy().into_owned();
        let class_code = read_sysfs_clean(&path.join("class"));
        let vendor_id = read_sysfs_clean(&path.join("vendor"));
        let device_id = read_sysfs_clean(&path.join("device"));
        let driver = std::fs::read_to_string(path.join("uevent"))
            .ok()
            .and_then(|u| {
                proc_probes::parse_sysfs_uevent_kv(&u)
                    .into_iter()
                    .find(|(k, _)| *k == "DRIVER")
                    .map(|(_, v)| v.to_owned())
            });
        let memory_mb = drm_vram_by_slot.get(&slot).copied();
        out.push(AcceleratorOrPciSummary {
            slot,
            class_code,
            vendor_id,
            device_id,
            driver,
            name: None,
            memory_mb,
        });
    }
    out.sort_by(|a, b| a.slot.cmp(&b.slot));
    out.truncate(MAX_PCI_DEVICES);
    out
}

#[cfg(unix)]
fn read_linux_hwmon_max_celsius() -> Option<f64> {
    read_sysfs_dir_max_temp_c(Path::new("/sys/class/hwmon"))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixNetworkProbeAndConfigPort;

mod tz_bias;
pub use tz_bias::parse_posix_tz_offset_minutes;
#[cfg(unix)]
use tz_bias::read_etc_localtime_posix_tz_footer;

impl NetworkProbeAndConfigPort for PosixNetworkProbeAndConfigPort {
    fn is_supported(&self) -> bool {
        cfg!(unix)
    }

    fn current_tz_utc_bias_minutes(&self) -> PortOutcome<i32> {
        if let Ok(tz_env) = std::env::var("TZ")
            && let Some(mins) = parse_posix_tz_offset_minutes(&tz_env)
        {
            return PortOutcome::Ok(mins);
        }
        #[cfg(unix)]
        {
            if let Some(footer) = read_etc_localtime_posix_tz_footer()
                && let Some(mins) = parse_posix_tz_offset_minutes(&footer)
            {
                return PortOutcome::Ok(mins);
            }
            PortOutcome::Ok(0)
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "network.tz_utc_bias",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/etc/localtime requires Unix host".to_owned(),
        })
    }

    #[cfg(target_os = "linux")]
    fn query_network_traffic(&self) -> PortOutcome<maint_core::NetworkTrafficCounters> {
        match linux_network::read_traffic() {
            Ok(counters) => PortOutcome::Ok(counters),
            Err(error) => PortOutcome::Err(error.into()),
        }
    }

    fn query_tcp_listeners(&self) -> PortOutcome<Vec<TcpListenerRow>> {
        #[cfg(unix)]
        {
            let mut rows = Vec::new();
            if let Ok(t4) = std::fs::read_to_string("/proc/net/tcp") {
                rows.extend(proc_probes::parse_proc_net_tcp(&t4, false));
            }
            if let Ok(t6) = std::fs::read_to_string("/proc/net/tcp6") {
                rows.extend(proc_probes::parse_proc_net_tcp(&t6, true));
            }
            PortOutcome::Ok(rows)
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "network.tcp_listeners",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/net/tcp requires Unix host".to_owned(),
        })
    }
}
