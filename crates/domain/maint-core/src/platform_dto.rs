//! Shared OS-agnostic platform DTOs promoted out of OS adapter crates (`maint-win32` / `maint-posix`).
//!
//! Enables `maint-observe`, `maint-remediate`, `maint-ops`, and future custom Rust-OS adapters
//! to exchange typed storage, telemetry, network, and scheduling snapshots without coupling to
//! any concrete OS FFI crate.

use serde::{Deserialize, Serialize};

/// Traversal backend selector for volume/directory scanning (`Auto` selects the fastest OS-native
/// index such as NTFS MFT FRN when privileged, transparently falling back to `WorkstealDirWalk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeScanBackend {
    #[default]
    Auto,
    MftUsnEnum,
    WorkstealDirWalk,
}

/// OS-neutral mounted volume / drive capacity summary (`drive` holds `"C:"` on Windows,
/// `"/"` / `"/home"` on POSIX, or `"sys://"` on custom Rust OSes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSpaceInfo {
    pub drive: String,
    pub fs: String,
    pub size_gb: f64,
    pub free_gb: f64,
    pub free_pct: f64,
    pub used_pct: f64,
}

/// OS-neutral volume capacity runway forecast replacing drive-letter-hardcoded fields (`C_Gb`/`R_Gb`/`Other_Gb`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct VolumeForecast {
    pub volume_id: String,
    pub role: String,
    pub free_gib: f64,
    pub daily_burn_gib: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runway_days: Option<f64>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub by_volume_gib: std::collections::BTreeMap<String, f64>,
}

/// OS-neutral fast memory & commit telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsMemoryQuick {
    pub total_gb: f64,
    pub available_gb: f64,
    pub used_gb: f64,
    pub commit_gb: f64,
    pub commit_limit_gb: f64,
    pub commit_peak_gb: f64,
    pub commit_pct: f64,
    pub non_paged_gb: f64,
    pub paged_gb: f64,
    pub kernel_total_gb: f64,
    pub system_cache_gb: f64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub pagefile_alloc_mb: u64,
    pub pagefile_used_mb: u64,
}

/// OS-neutral self-process memory and kernel handle snapshot for steady-state leak & Private Bytes telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfProcessResourceSnapshot {
    pub private_bytes: u64,
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub page_fault_count: u64,
    pub handle_count: u32,
}

/// OS-neutral listening TCP socket entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpListenerRow {
    pub local_addr: String,
    pub local_port: u16,
    pub pid: u32,
}

/// Transparent file compression capability state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCompressionState {
    Uncompressed,
    Compressed,
    Unsupported,
}

/// Audit execution scope selector shared across CLI, MCP, and read-only audit runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl AuditScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "Quick",
            Self::Full => "Full",
            Self::Security => "Security",
            Self::Network => "Network",
            Self::Context => "Context",
        }
    }
}

/// Remediation plan generation target selector shared across CLI, MCP, and `plan_engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanTarget {
    Clean,
    Autogc,
    Dedup,
    Sessions,
    All,
}

impl PlanTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Autogc => "autogc",
            Self::Dedup => "dedup",
            Self::Sessions => "sessions",
            Self::All => "all",
        }
    }
}

/// Result row for isolated process-alias synchronization (portable DTO shared with OS adapters).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessAliasSyncItem {
    pub source_exe: String,
    pub alias_exe: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// OS-neutral host firmware / board identity (populated from DMI/DT on POSIX or Registry on Win32).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct SystemBoardIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bios_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

/// OS-neutral block storage device descriptor (de-coupled from OS drive letters or `/dev/` paths).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct BlockDeviceSummary {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bus: Option<String>,
    pub size_gb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotational: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_celsius: Option<f64>,
}

/// Cumulative interface octets, summed across non-loopback links of the current host view.
/// Virtual interfaces can count the same packet at several layers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkTrafficCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl NetworkTrafficCounters {
    /// Strict aggregation for live sampling. Never publish a saturated counter as exact.
    #[must_use]
    pub fn checked_add_interface(self, rx: u64, tx: u64) -> Option<Self> {
        Some(Self {
            rx_bytes: self.rx_bytes.checked_add(rx)?,
            tx_bytes: self.tx_bytes.checked_add(tx)?,
        })
    }

    /// Best-effort display summaries retain their historical saturating behavior.
    pub fn add_interface(&mut self, rx_bytes: u64, tx_bytes: u64) {
        self.rx_bytes = self.rx_bytes.saturating_add(rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(tx_bytes);
    }
}

/// No subtraction across counter decreases, zero-duration reads or stale baselines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficChange {
    Baseline,
    Gap,
    CounterDecrease,
    Delta {
        interval_ns: u64,
        bytes: NetworkTrafficCounters,
    },
}

impl NetworkTrafficCounters {
    /// Compare aggregate counters from a single probe history using monotonic time.
    #[must_use]
    pub fn change_since(
        self,
        previous: Self,
        elapsed: std::time::Duration,
        max_interval_ms: u32,
    ) -> TrafficChange {
        if elapsed.is_zero() || elapsed > std::time::Duration::from_millis(max_interval_ms.into()) {
            return TrafficChange::Gap;
        }
        let (Some(rx_bytes), Some(tx_bytes)) = (
            self.rx_bytes.checked_sub(previous.rx_bytes),
            self.tx_bytes.checked_sub(previous.tx_bytes),
        ) else {
            return TrafficChange::CounterDecrease;
        };
        TrafficChange::Delta {
            // Bounded above by u32::MAX milliseconds.
            interval_ns: elapsed.as_nanos() as u64,
            bytes: Self { rx_bytes, tx_bytes },
        }
    }
}

/// OS-neutral network interface descriptor with link state, MAC/speed, and traffic counters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkInterfaceSummary {
    pub name: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_errors: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_errors: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_drops: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_drops: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_virtual: Option<bool>,
}

/// OS-neutral PCI / GPU / accelerator descriptor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct AcceleratorOrPciSummary {
    pub slot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
}

/// OS-neutral fast CPU, load, thermal, network interface, and generalized hardware inventory snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct HostHardwareQuick {
    pub cpu_model: String,
    pub logical_cores: u32,
    pub physical_cores: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_mhz: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub numa_nodes: Option<u32>,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub cpu_busy_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_celsius: Option<f64>,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub uptime_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemBoardIdentity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_devices: Vec<BlockDeviceSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_interfaces: Vec<NetworkInterfaceSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accelerators: Vec<AcceleratorOrPciSummary>,
}

/// Role-scoped workspace capability profile enforcing non-bypassable separation between
/// production source authoring sessions and adversarial test/verification sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRoleScope {
    #[default]
    Full,
    /// Production implementation session: `src/` writes allowed, test/formal-proof paths read-only.
    ProdSrcOnly,
    /// Independent test & verification session: test/formal-proof writes allowed, `src/` read-only.
    TestsVerifyOnly,
}

impl WorkspaceRoleScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::ProdSrcOnly => "prod_src_only",
            Self::TestsVerifyOnly => "tests_verify_only",
        }
    }

    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Some(Self::Full),
            "prod_src_only" | "prod-src-only" | "src" => Some(Self::ProdSrcOnly),
            "tests_verify_only" | "tests-verify-only" | "tests" => Some(Self::TestsVerifyOnly),
            _ => None,
        }
    }

    /// Evaluate whether a normalized workspace-relative path may be mutated under this role.
    /// Rejects path traversal (`..`), NUL/control bytes, and out-of-role targets fail-closed.
    #[must_use]
    pub fn allows_write_path(self, rel_or_abs_path: &str) -> bool {
        if self == Self::Full {
            return true;
        }
        let norm = rel_or_abs_path.replace('\\', "/");
        if norm.is_empty() || norm.contains('\0') || norm.split('/').any(|seg| seg == "..") {
            return false;
        }
        let lower = norm.to_ascii_lowercase();
        let is_test_or_proof = lower.contains("/tests/")
            || lower.starts_with("tests/")
            || lower.ends_with("_test.rs")
            || lower.contains("/benches/")
            || lower.starts_with("benches/")
            || lower.contains("/fuzz/")
            || lower.starts_with("fuzz/")
            || lower.contains("maint-formal-proofs")
            || lower.contains("maint-testkit");
        let is_prod_src = !is_test_or_proof
            && (lower.contains("/src/") || lower.starts_with("src/") || lower.ends_with(".rs"));
        match self {
            Self::Full => true,
            Self::ProdSrcOnly => is_prod_src && !is_test_or_proof,
            Self::TestsVerifyOnly => is_test_or_proof,
        }
    }
}

/// Federated remote Maint peer node hardware telemetry snapshot returned via zero-SSH `/mcp`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PeerNodeTelemetrySnapshot {
    pub peer_id: String,
    pub endpoint_url: String,
    pub reachable: bool,
    pub platform_id: String,
    pub rtt_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<OsMemoryQuick>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<HostHardwareQuick>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeSpaceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// OS-neutral quick memory cache regime classifier when only instantaneous memory telemetry
/// (`available_gb`, `commit_pct`) is sampled without an active kernel counter delta window.
#[must_use]
pub fn quick_mem_cache_regime(
    available_gb: f64,
    cfg: &crate::config::RuntimeMonCfg,
) -> (bool, &'static str) {
    let nz = |v: f64, d: f64| if v > 0.0 { v } else { d };
    let sb_warn = nz(cfg.standby_warn_gb, 4.0);
    let sb_max_fz = nz(cfg.standby_squeeze_max_free_zero_gb, 2.0);
    let sb_max_av = nz(cfg.standby_squeeze_max_avail_gb, 8.0);
    let standby_squeezed = 0.0 < sb_warn && 0.0 < sb_max_fz && available_gb < sb_max_av;
    (standby_squeezed, "IDLE_NO_COPYREAD")
}
