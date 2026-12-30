//! Pure, zero-unsafe parsers for Linux `/proc`, `/sys`, and mount tables.
//!
//! Kept OS-callable (no `#[cfg(unix)]` gating on pure string parsers) so both Windows and Linux
//! CI verify every parser deterministically against fixture snapshots.

use maint_core::TcpListenerRow;
use std::collections::BTreeSet;

/// Parsed non-virtual mount entry from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcMountEntry {
    pub dev_id: String,
    pub mount_point: String,
    pub fs_type: String,
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if oct.bytes().all(|b| (b'0'..=b'7').contains(&b))
                && let Ok(val) = u8::from_str_radix(oct, 8)
            {
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_virtual_fs_type(fs: &str) -> bool {
    matches!(
        fs,
        "proc"
            | "sysfs"
            | "tmpfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "configfs"
            | "fusectl"
            | "hugetlbfs"
            | "mqueue"
            | "ramfs"
            | "autofs"
            | "rpc_pipefs"
            | "squashfs"
            | "nsfs"
            | "efivarfs"
            | "binfmt_misc"
            | "fuse.gvfsd-fuse"
            | "fuse.portal"
    )
}

/// Parse `/proc/self/mountinfo` keeping real filesystems and deduplicating bind mounts by `dev_id`
/// (preferring the shortest canonical mount point, e.g. `/`).
#[must_use]
pub fn parse_proc_mountinfo(text: &str) -> Vec<ProcMountEntry> {
    let mut by_dev: Vec<ProcMountEntry> = Vec::new();
    for line in text.lines() {
        let Some((lhs, rhs)) = line.split_once(" - ") else {
            continue;
        };
        let lhs_cols: Vec<&str> = lhs.split_whitespace().collect();
        let rhs_cols: Vec<&str> = rhs.split_whitespace().collect();
        if lhs_cols.len() < 5 || rhs_cols.is_empty() {
            continue;
        }
        let dev_id = lhs_cols[2];
        let mount_point = unescape_mountinfo_field(lhs_cols[4]);
        let fs_type = rhs_cols[0];
        if mount_point.is_empty() || is_virtual_fs_type(fs_type) {
            continue;
        }
        if let Some(existing) = by_dev.iter_mut().find(|e| e.dev_id == dev_id) {
            if mount_point.len() < existing.mount_point.len() {
                existing.mount_point = mount_point;
                existing.fs_type = fs_type.to_owned();
            }
        } else {
            by_dev.push(ProcMountEntry {
                dev_id: dev_id.to_owned(),
                mount_point,
                fs_type: fs_type.to_owned(),
            });
        }
    }
    by_dev.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    by_dev
}

/// Parsed `/proc/cpuinfo` architecture-neutral summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcCpuInfoSummary {
    pub model: String,
    pub logical_cores: u32,
    pub physical_cores: u32,
    pub mhz: Option<f64>,
}

const CPU_MODEL_KEYS: &[&str] = &["model name", "Processor", "Hardware", "uarch", "cpu"];

/// Clean raw sysfs / device-tree string (strips NUL terminators and ASCII control bytes).
#[must_use]
pub fn sanitize_sysfs_text(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim_matches(|c: char| c == '\0' || c.is_control() || c.is_whitespace())
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// True when `name` matches Linux NUMA topology node directory (`node0`, `node1`, ...).
#[must_use]
pub fn is_numa_node_dir_name(name: &str) -> bool {
    name.strip_prefix("node")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse sysfs `KEY=VALUE` lines from `uevent` files neutrally.
#[must_use]
pub fn parse_sysfs_uevent_kv(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            let kt = k.trim();
            let vt = v.trim();
            (!kt.is_empty() && !vt.is_empty()).then_some((kt, vt))
        })
        .collect()
}

/// Validate MAC address string from `/sys/class/net/*/address`, dropping all-zero virtual placeholders.
#[must_use]
pub fn normalize_non_zero_mac(raw: &str) -> Option<String> {
    let clean = sanitize_sysfs_text(raw)?;
    let has_non_zero_hex = clean.bytes().any(|b| b.is_ascii_hexdigit() && b != b'0');
    has_non_zero_hex.then_some(clean)
}

/// Architecture-neutral `/proc/cpuinfo` parser handling x86 (`model name`, `cpu MHz`),
/// ARM (`Processor`, `Hardware`), and RISC-V (`uarch`, `hart`) formats uniformly.
#[must_use]
pub fn parse_proc_cpuinfo_ext(text: &str) -> ProcCpuInfoSummary {
    let mut model = String::new();
    let mut logical = 0u32;
    let mut cur_phys_id: Option<String> = None;
    let mut cur_core_id: Option<String> = None;
    let mut cur_hart: Option<String> = None;
    let mut mhz_sum = 0.0_f64;
    let mut mhz_cnt = 0u32;
    let mut unique_cores: BTreeSet<(String, String)> = BTreeSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let (Some(pid), Some(cid)) = (cur_phys_id.take(), cur_core_id.take()) {
                unique_cores.insert((pid, cid));
            } else if let Some(hart) = cur_hart.take() {
                unique_cores.insert(("0".to_owned(), hart));
            } else {
                cur_phys_id = None;
                cur_core_id = None;
                cur_hart = None;
            }
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        if key == "processor" {
            logical = logical.saturating_add(1);
        } else if CPU_MODEL_KEYS.contains(&key) && model.is_empty() && !val.is_empty() {
            model = val.to_owned();
        } else if key == "physical id" {
            cur_phys_id = Some(val.to_owned());
        } else if key == "core id" {
            cur_core_id = Some(val.to_owned());
        } else if key == "hart" {
            cur_hart = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("cpu mhz")
            && let Ok(v) = val.parse::<f64>()
            && v.is_finite()
            && v > 0.0
        {
            mhz_sum += v;
            mhz_cnt = mhz_cnt.saturating_add(1);
        }
    }
    if let (Some(pid), Some(cid)) = (cur_phys_id, cur_core_id) {
        unique_cores.insert((pid, cid));
    } else if let Some(hart) = cur_hart {
        unique_cores.insert(("0".to_owned(), hart));
    }
    let physical = if unique_cores.is_empty() {
        logical
    } else {
        u32::try_from(unique_cores.len()).unwrap_or(u32::MAX)
    };
    let mhz = (mhz_cnt > 0).then(|| mhz_sum / f64::from(mhz_cnt));
    ProcCpuInfoSummary {
        model,
        logical_cores: logical,
        physical_cores: physical,
        mhz,
    }
}

/// Parse `/proc/cpuinfo` returning `(cpu_model, logical_cores, physical_cores)`.
#[must_use]
pub fn parse_proc_cpuinfo(text: &str) -> (String, u32, u32) {
    let s = parse_proc_cpuinfo_ext(text);
    (s.model, s.logical_cores, s.physical_cores)
}

/// Parse `/proc/loadavg` returning `(1m, 5m, 15m)` load averages.
#[must_use]
pub fn parse_proc_loadavg(text: &str) -> (f64, f64, f64) {
    let mut it = text.split_whitespace();
    let l1 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l5 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l15 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    (
        if l1.is_finite() && l1 >= 0.0 { l1 } else { 0.0 },
        if l5.is_finite() && l5 >= 0.0 { l5 } else { 0.0 },
        if l15.is_finite() && l15 >= 0.0 {
            l15
        } else {
            0.0
        },
    )
}

/// Parse `/proc/stat` aggregate `cpu ` jiffies line into `(busy_ticks, total_ticks)`.
#[must_use]
pub fn parse_proc_stat_cpu_totals(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let mut cols = line.split_whitespace().skip(1);
    let user = cols.next()?.parse::<u64>().ok()?;
    let nice = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let system = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let idle = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let iowait = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let irq = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let softirq = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let steal = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let busy = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    let total = busy.saturating_add(idle).saturating_add(iowait);
    Some((busy, total))
}

/// Compute `cpu_busy_pct` from two monotonic `(busy, total)` samples (falling back to cumulative
/// ratio when `prev` is `None` or counter wrapped).
#[must_use]
pub fn compute_cpu_busy_pct_delta(prev: Option<(u64, u64)>, cur: (u64, u64)) -> f64 {
    let (busy_delta, total_delta) = match prev {
        Some((pb, pt)) if cur.1 > pt && cur.0 >= pb => (cur.0 - pb, cur.1 - pt),
        _ => cur,
    };
    if total_delta == 0 {
        return 0.0;
    }
    ((busy_delta as f64) * 100.0 / (total_delta as f64)).clamp(0.0, 100.0)
}

/// Linux exposes eight receive fields before the transmit fields in /proc/net/dev.
fn net_dev_row(line: &str) -> Option<(&str, u64, u64)> {
    const RX_FIELDS: usize = 8;
    let (iface, stats) = line.rsplit_once(':')?;
    let name = iface.trim();
    if name.is_empty() {
        return None;
    }
    let mut fields = stats.split_ascii_whitespace();
    let rx = fields.next()?.parse().ok()?;
    let tx = fields.nth(RX_FIELDS - 1)?.parse().ok()?;
    Some((name, rx, tx))
}

fn net_dev_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().skip(2).filter(|line| !line.trim().is_empty())
}

fn net_dev_rows(text: &str) -> impl Iterator<Item = (&str, u64, u64)> {
    net_dev_lines(text).filter_map(net_dev_row)
}

/// Require a complete table for the live API. A partial sample cannot establish zero traffic.
#[must_use]
pub fn checked_network_traffic(
    text: &str,
    loopback: &str,
) -> Option<maint_core::NetworkTrafficCounters> {
    let mut totals = maint_core::NetworkTrafficCounters::default();
    if !text.ends_with('\n') {
        return None;
    }
    let mut saw_loopback = false;
    for line in net_dev_lines(text) {
        let (name, stats) = line.rsplit_once(':')?;
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        // /proc/net/dev has two groups of eight counters. Validate the entire
        // record, including the tail after tx_bytes, before accepting a row.
        let mut fields = stats.split_ascii_whitespace();
        let mut group = || {
            let bytes = fields.next()?.parse::<u64>().ok()?;
            for _ in 1..8 {
                fields.next()?.parse::<u64>().ok()?;
            }
            Some(bytes)
        };
        let (rx, tx) = (group()?, group()?);
        if fields.next().is_some() {
            return None;
        }
        if name == loopback {
            if saw_loopback {
                return None;
            }
            saw_loopback = true;
        } else {
            totals = totals.checked_add_interface(rx, tx)?;
        }
    }
    saw_loopback.then_some(totals)
}

/// Return valid rows in source order, including loopback. Skip malformed counter pairs.
#[must_use]
pub fn parse_proc_net_dev_entries(text: &str) -> Vec<(String, u64, u64)> {
    net_dev_rows(text)
        .map(|(name, rx, tx)| (name.to_owned(), rx, tx))
        .collect()
}

pub(crate) const DEFAULT_LOOPBACK: &str = "lo";

/// Fold the entire table, even when the visitor only retains a bounded subset.
pub(crate) fn visit_net_dev(
    text: &str,
    loopback: &str,
    mut visit: impl FnMut(&str, u64, u64),
) -> (u64, u64) {
    let mut totals = maint_core::NetworkTrafficCounters::default();
    for (name, rx, tx) in net_dev_rows(text) {
        if name != loopback {
            totals.add_interface(rx, tx);
            visit(name, rx, tx);
        }
    }
    (totals.rx_bytes, totals.tx_bytes)
}

/// Sum valid RX and TX counters across all interfaces except the default loopback.
#[must_use]
pub fn parse_proc_net_dev(text: &str) -> (u64, u64) {
    visit_net_dev(text, DEFAULT_LOOPBACK, |_, _, _| {})
}

fn decode_proc_ip(hex_ip: &str, ipv6: bool) -> Option<String> {
    if !ipv6 {
        let raw = u32::from_str_radix(hex_ip, 16).ok()?;
        let [a, b, c, d] = raw.to_le_bytes();
        return Some(format!("{a}.{b}.{c}.{d}"));
    }
    if hex_ip.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for word_idx in 0..4 {
        let start = word_idx * 8;
        let word = u32::from_str_radix(&hex_ip[start..start + 8], 16).ok()?;
        let le = word.to_le_bytes();
        let out_off = word_idx * 4;
        octets[out_off] = le[0];
        octets[out_off + 1] = le[1];
        octets[out_off + 2] = le[2];
        octets[out_off + 3] = le[3];
    }
    Some(std::net::Ipv6Addr::from(octets).to_string())
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` extracting listening (`st == 0A`) endpoints.
#[must_use]
pub fn parse_proc_net_tcp(text: &str, ipv6: bool) -> Vec<TcpListenerRow> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(endpoint) = cols.nth(1) else {
            continue;
        };
        if cols.nth(1) != Some("0A") {
            continue;
        }
        let Some((hex_ip, hex_port)) = endpoint.split_once(':') else {
            continue;
        };
        let Ok(local_port) = u16::from_str_radix(hex_port, 16) else {
            continue;
        };
        let Some(local_addr) = decode_proc_ip(hex_ip, ipv6) else {
            continue;
        };
        rows.push(TcpListenerRow {
            local_addr,
            local_port,
            pid: 0,
        });
    }
    rows
}

mod physical;
pub use physical::{parse_physical_memory, parse_uptime_seconds};
