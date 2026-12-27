//! Cross-ring zero-cost static-dispatch port traits (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Defines clean interface contracts separating hardware enumeration, heterogeneous CPU/HFI
//! scheduling, GPU/accelerator submission, dual-backend render presentation, scan-resistant block
//! caching, storage purpose enforcement, page-table inspection, and dual-tier system logging.

pub mod driver_host_port;
pub mod sys_ports;
pub use driver_host_port::{
    DRIVER_HOST_KIND_BLOCK, DRIVER_HOST_KIND_GPU, DRIVER_HOST_KIND_INPUT, DriverHealthDigest,
    DriverHostPort, DriverHostState,
};
pub use sys_ports::{
    CompositorPartitionPort, ExposedPartitionDamage, HistoryArchivePort, MemMonitorSourcePort,
    MemoryGovernancePort, MemoryGovernanceSnapshot, RenderBufferGcPort, RenderBufferGcStats,
    SessionLifecyclePort, SurfaceAppearancePort, SystemConfigSourcePort,
};

use crate::device_abi::{BusKind, DeviceDesc};
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;
use crate::thread_abi::TaskPlacementClass;
use crate::topology::CpuCoreDesc;

/// Hardware topology and bus enumeration contract implemented by arch/firmware probes and
/// consumed by Ring 0 boot inventory and Ring 1 device manager without hardcoded bus branches.
pub trait HardwareEnumeratorPort {
    /// Bus family serviced by this enumerator (`PciEcam`, `AcpiPlatform`, etc.).
    fn bus_kind(&self) -> BusKind;

    /// Monotonic topology epoch bumped whenever hotplug, power state, or bus topology shifts.
    fn topology_epoch(&self) -> u32;

    /// Emit discovered devices into `out`, returning the number of descriptors written.
    fn enumerate_devices(&self, out: &mut [DeviceDesc]) -> usize;
}

/// Architecture-neutral CPU topology and dynamic HFI (Hardware Feedback Interface) capability probe.
pub trait CpuTopologyProbePort {
    /// Number of online logical CPUs visible to the kernel.
    fn online_cpu_count(&self) -> usize;

    /// Snapshot static + dynamic performance/efficiency descriptors into `out`.
    fn probe_core_descs(&self, out: &mut [CpuCoreDesc]) -> usize;

    /// Poll updated HFI `(perf_cap_1024, eff_cap_1024)` for `cpu_id`; returns `None` when
    /// hardware feedback is absent or unchanged since the last sample.
    fn poll_hfi_capacity(&self, cpu_id: u16) -> Option<(u16, u16)>;
}

/// Static scheduling policy contract separating placement heuristics from hardware context switch.
pub trait SchedulerPolicyPort {
    /// Select optimal online CPU for a runnable thread given its placement class, affinity mask,
    /// and last-executed CPU (cache warmth hint).
    fn select_target_cpu(
        &self,
        class: TaskPlacementClass,
        affinity_mask: u64,
        last_cpu: u16,
    ) -> Result<u16, KernelErrorCode>;

    /// Notify policy layer of dynamic core capacity shift (e.g. thermal/HFI feedback).
    fn on_capacity_shift(&mut self, cpu_id: u16, perf_cap_1024: u16, eff_cap_1024: u16) -> u32;
}

/// Accelerator / GPU multi-engine submission contract implemented by isolated Tier 1 GPU drivers.
pub trait GpuQueuePort {
    /// Submit an opaque command buffer descriptor bound to `domain_id` and `pasid`, returning
    /// the monotonic timeline fence sequence assigned to this submission.
    fn submit_command_batch(
        &mut self,
        domain_id: u32,
        engine_class: u8,
        pasid: u32,
        vram_bytes: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode>;

    /// Poll completed timeline fence sequence and check TDR hang timeout against `now_tick`.
    fn poll_completions(&mut self, now_tick: u64) -> Result<u64, KernelErrorCode>;

    /// Poison and reset a hung or revoked accelerator context without disturbing sibling domains.
    fn reset_context(&mut self, domain_id: u32, pasid: u32) -> Result<(), KernelErrorCode>;
}

/// Dual-backend display scanout contract (`GopLinearFb` WC-RAM fastpath or isolated `VirtioGpu2d`).
pub trait RenderBackendPort {
    /// Stable backend identifier (`0 = GOP Linear FB`, `1 = VirtIO-GPU 2D`).
    fn backend_kind(&self) -> u8;

    /// Present a list of clipped dirty rectangles from a band or surface pixel slice.
    fn present_dirty_rects(
        &mut self,
        band_y_origin: u16,
        stride_px: u16,
        pixels: &[u32],
        rects: &[DirtyRect],
    ) -> Result<u64, KernelErrorCode>;

    /// Flush queued GPU/scanout transfers to display output for the current frame epoch.
    fn flush_frame(&mut self, frame_seq: u64) -> Result<(), KernelErrorCode>;
}

/// Memory pressure watermark level driving cache shrinkage and background throttling.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum MemoryPressureLevel {
    #[default]
    Normal = 0,
    Elevated = 1,
    Critical = 2,
}

/// Scan-resistant block/object cache contract (e.g. zero-heap S3-FIFO).
pub trait BlockCachePort {
    /// Lookup cached 4 KiB block by logical key; increments hit frequency on hit.
    fn lookup_block(&mut self, block_key: u64) -> Option<usize>;

    /// Insert or update a block entry tagged with `purpose_tier` and `dirty` flag, returning
    /// `(slot_index, evicted_dirty_key_if_any)`.
    fn insert_block(
        &mut self,
        block_key: u64,
        purpose_tier: u8,
        dirty: bool,
    ) -> Result<(usize, Option<u64>), KernelErrorCode>;

    /// Reclaim up to `target_slots` clean entries according to `pressure` watermark.
    fn reclaim_under_pressure(
        &mut self,
        pressure: MemoryPressureLevel,
        target_slots: usize,
    ) -> usize;
}

/// First-write storage purpose enforcement contract separating content digest from write policy.
pub trait PurposeEnforcerPort {
    /// Authorize a write of `write_blocks` under `purpose_id`, returning the resolved replica
    /// tier (`1 = R1Single`, `2 = R2Dual`) or failing closed on quota/tier violation.
    fn authorize_write(
        &self,
        purpose_id: u16,
        current_used_blocks: u64,
        write_blocks: u64,
        trusted_now_tick: u64,
    ) -> Result<(u8, u64), KernelErrorCode>;
}

/// Read-only 4-level translation-table walk summary emitted by architecture ports for `#PF` X-Ray triage.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PageTableWalkTrace {
    /// Raw root-to-leaf hardware translation entries (`[L4, L3, L2, L1]`).
    pub level_entries: [u64; 4],
    /// Level where walk stopped (`4 = root`, `3 = upper`, `2 = middle`, `1 = leaf`, `0 = invalid root`).
    pub stop_level: u8,
    pub leaf_present: u8,
    pub leaf_writable: u8,
    pub leaf_user: u8,
    pub leaf_no_exec: u8,
    pub reserved: [u8; 3],
}

impl PageTableWalkTrace {
    pub const ZERO: Self = Self {
        level_entries: [0; 4],
        stop_level: 0,
        leaf_present: 0,
        leaf_writable: 0,
        leaf_user: 0,
        leaf_no_exec: 0,
        reserved: [0; 3],
    };
}

/// Architecture-neutral read-only page-table inspector for AI-native fault root-cause localization.
pub trait PageTableInspectorPort {
    /// Walk translation tables rooted at `root_table_phys` for `vaddr` without mutating any entry or TLB.
    fn inspect_translation(&self, root_table_phys: u64, vaddr: u64) -> PageTableWalkTrace;
}

/// Severity classification routing events between ephemeral normal ring and sticky anomaly vault.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum LogSeverity {
    Trace = 0,
    Debug = 1,
    #[default]
    Info = 2,
    Warn = 3,
    Error = 4,
    Critical = 5,
    Fatal = 6,
}

impl LogSeverity {
    #[inline(always)]
    #[must_use]
    pub const fn is_anomaly(self) -> bool {
        (self as u8) >= (Self::Warn as u8)
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            4 => Self::Error,
            5 => Self::Critical,
            _ => Self::Fatal,
        }
    }
}

/// Dual-tier structured log sink contract (ephemeral normal logs + sticky deduplicated anomalies).
pub trait EventLogSinkPort {
    /// Emit a structured event; `Info/Debug/Trace` route to the naturally-evicting normal ring,
    /// while `Warn..=Fatal` route to the sticky deduplicated anomaly vault.
    // ALLOW_REASON: zero-heap bare-metal log sink takes scalar fields directly without heap structs.
    #[allow(clippy::too_many_arguments)]
    fn record_event(
        &mut self,
        severity: LogSeverity,
        subsystem_id: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        detail_addr: u64,
        now_tick: u64,
    );

    /// Expire normal log entries older than `ttl_ticks` without touching the anomaly vault.
    fn expire_normal_before(&mut self, cutoff_tick: u64) -> u32;
}
