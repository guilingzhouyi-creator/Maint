//! Join Linux interface metadata with byte counters without retaining the full table.

use super::read_sysfs_clean;
use crate::proc_probes;
use maint_core::NetworkInterfaceSummary;
use std::path::Path;

const ARPHRD_LOOPBACK: &str = "772";
const MAX_NET_IFACES: usize = 32;

const NET_DEV: &str = "/proc/net/dev";
const SYS_NET: &str = "/sys/class/net";

#[cfg(target_os = "linux")]
pub(super) fn read_traffic() -> std::io::Result<maint_core::NetworkTrafficCounters> {
    use std::io::{Error, ErrorKind, Read};
    // Limit temporary memory per HTTP request and reject oversized snapshots in full.
    const MAX_SAMPLE_BYTES: u64 = 1024 * 1024;
    let mut text = String::new();
    std::fs::File::open(NET_DEV)?
        .take(MAX_SAMPLE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_SAMPLE_BYTES || !text.ends_with('\n') {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "incomplete network sample",
        ));
    }
    let root = Path::new(SYS_NET);
    let loopback = if read_sysfs_clean(&root.join(proc_probes::DEFAULT_LOOPBACK).join("type"))
        .as_deref()
        == Some(ARPHRD_LOOPBACK)
    {
        None
    } else {
        select_interface_names(root).1
    };
    proc_probes::checked_network_traffic(
        &text,
        loopback.as_deref().unwrap_or(proc_probes::DEFAULT_LOOPBACK),
    )
    .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid network counters"))
}

pub(super) fn read_network_sample() -> LinuxNetworkSample {
    let net_raw = std::fs::read_to_string(NET_DEV).unwrap_or_default();
    sample_linux_network(&net_raw, Path::new(SYS_NET))
}

/// A Linux network snapshot with aggregate counters and bounded interface details.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LinuxNetworkSample {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub interfaces: Vec<NetworkInterfaceSummary>,
}

/// Join a `/proc/net/dev` snapshot with a trusted `/sys/class/net` directory.
/// Totals cover every valid non-loopback row, even without sysfs. Only the first
/// 32 names in lexical order receive details. Missing counters stay unknown.
#[must_use]
pub fn sample_linux_network(net_raw: &str, sys_class_net: &Path) -> LinuxNetworkSample {
    let (names, loopback) = select_interface_names(sys_class_net);
    let mut interfaces: Vec<_> = names
        .into_iter()
        .map(|name| read_interface(sys_class_net, name))
        .collect();
    let (rx_bytes, tx_bytes) = proc_probes::visit_net_dev_full(
        net_raw,
        loopback.as_deref().unwrap_or(proc_probes::DEFAULT_LOOPBACK),
        |name, c| {
            if let Ok(index) = interfaces.binary_search_by(|nic| nic.name.as_str().cmp(name)) {
                let nic = &mut interfaces[index];
                nic.rx_bytes = Some(c.rx_bytes);
                nic.tx_bytes = Some(c.tx_bytes);
                nic.rx_packets = Some(c.rx_packets);
                nic.tx_packets = Some(c.tx_packets);
                nic.rx_errors = Some(c.rx_errors);
                nic.tx_errors = Some(c.tx_errors);
                nic.rx_drops = Some(c.rx_drops);
                nic.tx_drops = Some(c.tx_drops);
            }
        },
    );
    LinuxNetworkSample {
        rx_bytes,
        tx_bytes,
        interfaces,
    }
}

fn select_interface_names(sys_class_net: &Path) -> (Vec<String>, Option<String>) {
    let mut names = Vec::new();
    let mut loopback = None;
    if let Ok(entries) = std::fs::read_dir(sys_class_net) {
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let kind = read_sysfs_clean(&entry.path().join("type"));
            if kind.as_deref() == Some(ARPHRD_LOOPBACK) {
                // Linux has one loopback device per network namespace. It may be renamed.
                loopback = Some(name);
                continue;
            }
            if name == proc_probes::DEFAULT_LOOPBACK && kind.is_none() {
                continue;
            }
            let index = names.partition_point(|n| n < &name);
            if index < MAX_NET_IFACES {
                if names.len() == MAX_NET_IFACES {
                    names.pop();
                }
                names.insert(index, name);
            }
        }
    }
    (names, loopback)
}

fn read_interface(sys_class_net: &Path, name: String) -> NetworkInterfaceSummary {
    let path = sys_class_net.join(&name);
    let state = read_sysfs_clean(&path.join("operstate")).unwrap_or_else(|| "unknown".into());
    let mac = read_sysfs_clean(&path.join("address"))
        .and_then(|s| proc_probes::normalize_non_zero_mac(&s));
    let speed_mbps = read_sysfs_clean(&path.join("speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());
    let is_virtual = Some(!path.join("device").exists());
    NetworkInterfaceSummary {
        name,
        state,
        mac,
        speed_mbps,
        rx_bytes: None,
        tx_bytes: None,
        rx_packets: None,
        tx_packets: None,
        rx_errors: None,
        tx_errors: None,
        rx_drops: None,
        tx_drops: None,
        is_virtual,
    }
}
