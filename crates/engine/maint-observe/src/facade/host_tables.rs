//! Pure read-only relational host table projections (`osquery`-style, zero SQL engine, zero shell spawns).
//!
//! Exposes bounded, OS-neutral typed views built strictly from [`maint_core::PlatformPorts`] and
//! caller-supplied snapshots so `maint-observe` stays `#![forbid(unsafe_code)]`, read-only, and
//! compatible with `--no-default-features --features telemetry-digest` (`maintd-user.exe`).

use maint_core::PortOutcome;
use maint_core::platform_dto::{TcpListenerRow, VolumeSpaceInfo};
use serde::Serialize;

/// Supported canonical read-only host table identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTableId {
    Volumes,
    ListeningPorts,
    PlatformSummary,
    Worktrees,
    CargoTargets,
    Tasks,
    Daemons,
    Processes,
}

impl HostTableId {
    pub const ALL: [Self; 8] = [
        Self::Volumes,
        Self::ListeningPorts,
        Self::PlatformSummary,
        Self::Worktrees,
        Self::CargoTargets,
        Self::Tasks,
        Self::Daemons,
        Self::Processes,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Volumes => "volumes",
            Self::ListeningPorts => "listening_ports",
            Self::PlatformSummary => "platform_summary",
            Self::Worktrees => "worktrees",
            Self::CargoTargets => "cargo_targets",
            Self::Tasks => "tasks",
            Self::Daemons => "daemons",
            Self::Processes => "processes",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "volumes" => Some(Self::Volumes),
            "listening_ports" => Some(Self::ListeningPorts),
            "platform_summary" => Some(Self::PlatformSummary),
            "worktrees" => Some(Self::Worktrees),
            "cargo_targets" => Some(Self::CargoTargets),
            "tasks" => Some(Self::Tasks),
            "daemons" => Some(Self::Daemons),
            "processes" => Some(Self::Processes),
            _ => None,
        }
    }
}

/// Static column descriptor for one read-only host table.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTableSpec {
    pub id: &'static str,
    pub read_only: bool,
    pub portable: bool,
    pub otel_entity_type: &'static str,
    pub columns: &'static [&'static str],
}

/// Canonical table schema catalog shared by MCP discovery, OpenAPI, and `/v1/otlp/entities`.
pub const HOST_TABLE_SPECS: &[HostTableSpec] = &[
    HostTableSpec {
        id: "volumes",
        read_only: true,
        portable: true,
        otel_entity_type: "host.filesystem",
        columns: &[
            "mount",
            "label",
            "fsType",
            "totalBytes",
            "freeBytes",
            "usedPercent",
        ],
    },
    HostTableSpec {
        id: "listening_ports",
        read_only: true,
        portable: true,
        otel_entity_type: "host.network.socket",
        columns: &["localAddr", "localPort", "pid", "processName", "isLoopback"],
    },
    HostTableSpec {
        id: "platform_summary",
        read_only: true,
        portable: true,
        otel_entity_type: "host",
        columns: &[
            "platformId",
            "family",
            "isNative",
            "elevated",
            "uptimeSecs",
            "cpuCores",
            "memoryTotalBytes",
            "memoryAvailableBytes",
        ],
    },
    HostTableSpec {
        id: "worktrees",
        read_only: true,
        portable: true,
        otel_entity_type: "vcs.worktree",
        columns: &[
            "path",
            "branch",
            "repo",
            "stale",
            "dirty",
            "lastModifiedUtc",
        ],
    },
    HostTableSpec {
        id: "cargo_targets",
        read_only: true,
        portable: true,
        otel_entity_type: "build.cache",
        columns: &["path", "physicalBytes", "idleDays", "status"],
    },
    HostTableSpec {
        id: "tasks",
        read_only: true,
        portable: false,
        otel_entity_type: "os.scheduled_task",
        columns: &["name", "state", "lastRunUtc", "lastResult"],
    },
    HostTableSpec {
        id: "daemons",
        read_only: true,
        portable: true,
        otel_entity_type: "service.instance",
        columns: &["name", "alive", "pid", "configGeneration", "hotReloadLkg"],
    },
    HostTableSpec {
        id: "processes",
        read_only: true,
        portable: false,
        otel_entity_type: "process",
        columns: &["pid", "name", "workingSetBytes", "cpuSeconds"],
    },
];

/// Flat typed projection row for `platform_summary` aligned with OpenTelemetry System SemConv.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSummaryRow {
    pub platform_id: &'static str,
    pub family: &'static str,
    pub is_native: bool,
    pub elevated: bool,
    pub uptime_secs: Option<u64>,
    pub cpu_logical_cores: Option<u32>,
    pub memory_total_gb: Option<f64>,
    pub memory_available_gb: Option<f64>,
    pub volume_count: usize,
    pub listener_count: usize,
}

/// Typed read-only projection snapshot over portable host tables (`volumes`, `listening_ports`, `platform_summary`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableHostTablesSnapshot {
    pub schema: &'static str,
    pub read_only: bool,
    pub truncated: bool,
    pub platform_summary: PlatformSummaryRow,
    pub volumes: Vec<VolumeSpaceInfo>,
    pub listening_ports: Vec<TcpListenerRow>,
    pub available_tables: &'static [HostTableSpec],
}

/// Bounded read-only host table snapshot builder over [`maint_core::PlatformPorts`].
///
/// Caps returned rows at `max_rows_per_table.clamp(1, 512)` to keep MCP/HTTP payloads deterministic.
#[must_use]
pub fn query_portable_host_tables(max_rows_per_table: usize) -> PortableHostTablesSnapshot {
    let cap = max_rows_per_table.clamp(1, 512);
    let ports = maint_core::platform_ports();
    let mut volumes = match ports.fs_volume.query_fixed_volumes() {
        PortOutcome::Ok(rows) => rows,
        _ => Vec::new(),
    };
    let mut listening_ports = match ports.network_probe.query_tcp_listeners() {
        PortOutcome::Ok(rows) => rows,
        _ => Vec::new(),
    };
    let total_vols = volumes.len();
    let total_ports = listening_ports.len();
    let truncated = total_vols > cap || total_ports > cap;
    volumes.truncate(cap);
    listening_ports.truncate(cap);

    let uptime_secs = match ports.host_telemetry.query_uptime_secs() {
        PortOutcome::Ok(s) => Some(s),
        _ => None,
    };
    let mem_opt = match ports.host_telemetry.query_os_memory_quick() {
        PortOutcome::Ok(m) => Some(m),
        _ => None,
    };
    let hw_opt = match ports.host_telemetry.query_host_hardware_quick() {
        PortOutcome::Ok(hw) => Some(hw),
        _ => None,
    };

    PortableHostTablesSnapshot {
        schema: "maint.host_tables.v1",
        read_only: true,
        truncated,
        platform_summary: PlatformSummaryRow {
            platform_id: ports.identity.id,
            family: ports.identity.family,
            is_native: ports.identity.is_native,
            elevated: ports.privilege.is_elevated(),
            uptime_secs,
            cpu_logical_cores: hw_opt.as_ref().map(|h| h.logical_cores),
            memory_total_gb: mem_opt.as_ref().map(|m| m.total_gb),
            memory_available_gb: mem_opt.as_ref().map(|m| m.available_gb),
            volume_count: total_vols,
            listener_count: total_ports,
        },
        volumes,
        listening_ports,
        available_tables: HOST_TABLE_SPECS,
    }
}

/// Select a single table specification by canonical id (or common alias).
#[must_use]
pub fn lookup_host_table_spec(table_id: &str) -> Option<&'static HostTableSpec> {
    let parsed = HostTableId::parse(table_id)?;
    let key = parsed.as_str();
    HOST_TABLE_SPECS.iter().find(|s| s.id == key)
}
