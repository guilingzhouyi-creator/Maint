//! Zero-heap typed SDK decoder for Ring 1 clustered service (`svc.list`) & process (`proc.list`)
//! IDL tables (`os-user-rt`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Provides a stable, strongly-typed contract for the future modern graphical console and AI-Agent
//! monitors without parsing free-form prose or hardcoding `.ELF` filenames.

use os_abi::idl::{IdlCell, IdlResultTable};
use os_abi::service_identity::{
    ServiceCluster, UNIT_HEALTH_DEGRADED, UNIT_HEALTH_LEAK_SUSPECT, UNIT_HEALTH_READ_ONLY,
    UNIT_HEALTH_WRITER_ACTIVE,
};

/// Decoded single row from `svc.list` (`CLUSTER|UNIT|PID|GEN|STATE|WGEN|MEM|HEALTH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceClusterRow<'a> {
    pub cluster: ServiceCluster,
    pub unit_name: &'a str,
    pub pid: u16,
    pub instance_gen: u32,
    pub state: &'a str,
    pub write_gen: u32,
    pub mem_bytes: u64,
    pub health_flags: u8,
    pub health_label: &'a str,
}

fn parse_cluster_label(s: &str) -> ServiceCluster {
    if s.eq_ignore_ascii_case("core") {
        ServiceCluster::Core
    } else if s.eq_ignore_ascii_case("daemon") {
        ServiceCluster::Daemon
    } else if s.eq_ignore_ascii_case("driver") {
        ServiceCluster::Driver
    } else if s.eq_ignore_ascii_case("session") {
        ServiceCluster::Session
    } else if s.eq_ignore_ascii_case("app") {
        ServiceCluster::App
    } else {
        ServiceCluster::Unknown
    }
}

fn parse_health_flags(s: &str) -> u8 {
    let mut flags = 0u8;
    for tok in s.split(',') {
        if tok.eq_ignore_ascii_case("writer") {
            flags |= UNIT_HEALTH_WRITER_ACTIVE;
        } else if tok.eq_ignore_ascii_case("ro") {
            flags |= UNIT_HEALTH_READ_ONLY;
        } else if tok.eq_ignore_ascii_case("leak") {
            flags |= UNIT_HEALTH_LEAK_SUSPECT;
        } else if tok.eq_ignore_ascii_case("degraded") {
            flags |= UNIT_HEALTH_DEGRADED;
        }
    }
    flags
}

fn cell_u64(cell: IdlCell) -> Option<u64> {
    match cell {
        IdlCell::U64(v) | IdlCell::Bytes(v) => Some(v),
        _ => None,
    }
}

/// Zero-heap decode of row `row_idx` from a `svc.list` [`IdlResultTable`].
#[must_use]
pub fn decode_svc_list_row<'a>(
    table: &'a IdlResultTable,
    row_idx: usize,
) -> Option<ServiceClusterRow<'a>> {
    let cells = table.row_slice(row_idx)?;
    if cells.len() < 8 {
        return None;
    }
    let cluster = parse_cluster_label(cells[0].as_text()?);
    let unit_name = cells[1].as_text()?;
    let pid = cell_u64(cells[2])?.min(u64::from(u16::MAX)) as u16;
    let instance_gen = cell_u64(cells[3])?.min(u64::from(u32::MAX)) as u32;
    let state = cells[4].as_text()?;
    let write_gen = cell_u64(cells[5])?.min(u64::from(u32::MAX)) as u32;
    let mem_bytes = cell_u64(cells[6])?;
    let health_label = cells[7].as_text()?;
    Some(ServiceClusterRow {
        cluster,
        unit_name,
        pid,
        instance_gen,
        state,
        write_gen,
        mem_bytes,
        health_flags: parse_health_flags(health_label),
        health_label,
    })
}
