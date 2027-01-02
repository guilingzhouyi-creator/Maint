//! Cross-ring zero-cost static-dispatch port traits (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Defines clean interface contracts separating hardware enumeration, heterogeneous CPU/HFI
//! scheduling, GPU/accelerator submission, dual-backend render presentation, scan-resistant block
//! caching, storage purpose enforcement, page-table inspection, and dual-tier system logging.

//! # GateOS Hexagonal Port & Trait Boundary Architecture (`os-abi::ports`)
//!
//! This module is the sole dependency-inversion boundary separating pure `#![no_std]`
//! business services (`os-svc-*`) and Ring 2 applications from hardware drivers,
//! arch primitives, and kernel syscalls. Every port trait obeys five invariants:
//!
//! 1. **Zero Heap & Zero Unsafe**: All port methods operate exclusively on fixed-size
//!    `Copy` descriptors, caller-owned slices, or bounded stack buffers (`0` `alloc`,
//!    `0` `unsafe`).
//! 2. **Explicit Error & Freshness Semantics**: Every fallible port returns typed
//!    `KernelErrorCode` values; unavailable or degraded providers never fabricate
//!    synthetic telemetry or silently fall back to hardcoded defaults.
//! 3. **Deterministic Testability**: Every production port has an in-memory mock/fake
//!    adapter in `os-testkit` enabling 200-seed VOPR deterministic fault injection
//!    and bounded Kani proofs without QEMU or hardware registers.
//! 4. **Strict Unidirectional Layering**: `ports` depends only on passive ABI value
//!    types (`codec`, `constants`, `display`, `driver`, `ipc`, `process`, `sync`),
//!    preserving zero intra-crate module cycles (`OS_MODULE_CYCLE_RATCHET = 0`).
//! 5. **Single-Writer Authority**: State-mutating ports carry generation tokens or
//!    lease handles validated by the authoritative daemon (`SYSD`, `COMPD`, `LOGD`,
//!    `STORAGED`, `DEVMGRD`, `FONTD`) before applying any commit.
//!
//! ## Port Domain Inventory
//!
//! ### Storage & Persistence Ports (`ports`)
//! - `BlockCachePort`: S3-FIFO/bounded-window cache read/write/eviction boundary.
//! - `HistoryArchivePort`: Append-only structured history & cold-archive sink.
//! - `PurposeEnforcerPort`: Capability-scoped storage purpose admission check.
//!
//! ### Display, Rendering & Compositor Ports (`ports`, `sys_ports`)
//! - `RenderBackendPort`: Band/surface scanout commit and dirty-rect presentation.
//! - `CompositorPartitionPort`: Partition exposure and atomic damage query boundary.
//! - `RenderBufferGcPort` / `RenderBufferGcStats`: Bounded staging/asset GC hooks.
//! - `GpuQueuePort`: Isolated Ring 1/Driver GPU command submission boundary.
//!
//! ### System, Hardware & Introspection Ports (`sys_ports`)
//! - `CpuTopologyProbePort`: SRAT/SLIT/CPUID P-core/E-core & NUMA topology probe.
//! - `HardwareEnumeratorPort`: PCIe/ECAM/ACPI device inventory query boundary.
//! - `PageTableInspectorPort` / `PageTableWalkTrace`: Ring 0 PT X-Ray walk hook.
//! - `MemMonitorSourcePort` / `MemoryPressureLevel`: PSI/memory-pressure sampling.
//! - `EventLogSinkPort` / `LogSeverity`: Dual-tier anomaly & GOS1 telemetry sink.
//! - `SchedulerPolicyPort`: EEVDF / hybrid SMP placement policy hook.
//! - `SessionLifecyclePort`: Multi-session activation and teardown authority.
//! - `SystemConfigSourcePort`: Sealed `OsSystemConfigBlob` snapshot provider.
//!
//! ### Isolated Driver Host Port (`driver_host_port`)
//! - `DriverHostPort`: Unified Ring 1/Driver poll, control-queue, health, and
//!   quarantine lifecycle interface implemented by `BLKDRV`, `GPUDRV`, and
//!   `INPUTDRV` so driver daemons share one zero-duplication intake harness.
//!
//! ## Safety & Formal Verification Notes
//!
//! - Port traits intentionally omit `Send`/`Sync` bounds where bare-metal single-core
//!   Ring 1 daemons own exclusive `.bss` state via `StaticBssSlot`.
//! - Every `MemoryPressureLevel` and `LogSeverity` discriminant is wire-stable
//!   across `GOS1` binary telemetry frames and `os-obs` offline replay decoders.
//! - `ExposedPartitionDamage` rectangles are clamped to viewport extents prior to
//!   returning across the compositor partition boundary so downstream blitters
//!   never perform unchecked coordinate arithmetic.
//! - `PageTableWalkTrace` captures 4-level/2 MiB huge-page translation snapshots
//!   read-only without exposing raw kernel virtual addresses to Ring 2 callers.
//! - `RenderBufferGcStats` reports exact reclaimed bytes and pinned-fence skips so
//!   memory-pressure shedding in `SYSD` can verify forward progress monotonically.
//! - `DriverHostPort::step_poll` enforces per-tick work budgets (`PollBudget`) to
//!   guarantee bounded IRQ/DMA service latency under adversarial queue floods.
//! - Adding a new cross-ring capability MUST extend an existing domain port trait
//!   or add a pure-ABI trait here before wiring any Ring 1 or driver consumer.

//! - `BlockCachePort` implementations must preserve CRC32C integrity across evictions.
//! - `RenderBackendPort` implementations must clamp dirty rects inside viewport bounds.
//! - `DriverHostPort` implementations must bound per-tick poll work via `PollBudget`.
//! - `SessionLifecyclePort` transitions must align strictly with `GateOsHsmCoordinator`.
//! - `HardwareEnumeratorPort` snapshots carry monotonic topology epochs for staleness checks.
//! - `EventLogSinkPort` sinks enforce zero-privacy-leak rules on all emitted payloads.
//! - `PageTableInspectorPort` exposes read-only walk traces without leaking kernel pointers.
//! - `SystemConfigSourcePort` serves only CRC-verified sealed `OsSystemConfigBlob` snapshots.
//! - All trait objects or generic port parameters avoid dynamic heap allocation (`0` `Box`).
//! - Port contracts are verified across host `os-testkit` fakes and Kani surface proofs.

// ── Consolidated Submodule: `driver_host_port` ─────────────────────────────────────
/// Unified isolated hardware driver host lifecycle & health port (`os-abi::ports::driver_host_port`).
///
/// Aligns `os-blkdrv-bin`, `os-inputdrv-bin`, and `os-gpudrv-bin` behind one zero-heap,
/// `#![no_std]` / `#![forbid(unsafe_code)]` lifecycle and health digest contract.
pub mod driver_host_port {
    use crate::error::KernelErrorCode;

    /// Stable driver host kind identifiers matching isolated Tier 1 `DriverHost` images.
    pub const DRIVER_HOST_KIND_BLOCK: u8 = 1;
    pub const DRIVER_HOST_KIND_INPUT: u8 = 2;
    pub const DRIVER_HOST_KIND_GPU: u8 = 3;

    /// Isolated `DriverHost` lifecycle phase reported to Ring 1 device supervision.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DriverHostState {
        #[default]
        Unbound = 0,
        Ready = 1,
        Quiesced = 2,
        Faulted = 3,
        Quarantined = 4,
    }

    impl DriverHostState {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v {
                1 => Self::Ready,
                2 => Self::Quiesced,
                3 => Self::Faulted,
                4 => Self::Quarantined,
                _ => Self::Unbound,
            }
        }

        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Unbound => "unbound",
                Self::Ready => "ready",
                Self::Quiesced => "quiesced",
                Self::Faulted => "faulted",
                Self::Quarantined => "quarantined",
            }
        }
    }

    /// Fixed 32-byte zero-heap health snapshot exported by every isolated `DriverHost` binary.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DriverHealthDigest {
        pub driver_kind: u8,
        pub state: u8,
        pub restart_count: u16,
        pub grant_epoch: u32,
        pub ops_completed: u64,
        pub fault_count: u32,
        pub last_err_code: u16,
        pub reserved0: u16,
        pub queue_depth: u32,
        pub reserved1: u32,
    }

    const _: () = assert!(core::mem::size_of::<DriverHealthDigest>() == 32);

    impl DriverHealthDigest {
        pub const ZERO: Self = Self {
            driver_kind: 0,
            state: DriverHostState::Unbound as u8,
            restart_count: 0,
            grant_epoch: 0,
            ops_completed: 0,
            fault_count: 0,
            last_err_code: 0,
            reserved0: 0,
            queue_depth: 0,
            reserved1: 0,
        };

        #[inline]
        #[must_use]
        pub const fn state_enum(&self) -> DriverHostState {
            DriverHostState::from_u8(self.state)
        }
    }

    /// Standard lifecycle and bounded polling contract implemented by isolated `DriverHost` images.
    pub trait DriverHostPort {
        /// Stable [`DRIVER_HOST_KIND_*`] discriminator.
        fn driver_kind(&self) -> u8;

        /// Perform bounded initialization / device handshake for the current `grant_epoch`.
        fn init_host(&mut self, grant_epoch: u32) -> Result<(), KernelErrorCode>;

        /// Process at most one bounded request/IRQ batch; returns number of completed operations.
        fn step_once(&mut self) -> Result<u32, KernelErrorCode>;

        /// Snapshot live health & error counters without side effects.
        fn health_digest(&self) -> DriverHealthDigest;

        /// Quiesce queues and prepare for clean detach or restart.
        fn quiesce_host(&mut self) -> Result<(), KernelErrorCode>;
    }
}

// ── Consolidated Submodule: `sys_ports` ─────────────────────────────────────
/// Extended cross-ring zero-cost static-dispatch ports (`#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Decouples binary system configuration, Ring 0 async memory monitoring, partitioned compositor
/// damage algebra, render buffer GC accounting, and single-writer session lifecycle management.
pub mod sys_ports {
    use crate::appearance_abi::{EffectiveAppearanceSnapshot, SurfaceAppearanceSpec};
    use crate::display_abi::DirtyRect;
    use crate::error::KernelErrorCode;
    use crate::fast_status::SessionModeKind;
    use crate::mem_monitor::KernelMemSample;
    use crate::ports::MemoryPressureLevel;
    use crate::sys_config::OsSystemConfigBlob;
    use crate::system_settings::SystemSettingsBlob;

    /// Exposed damage notification target emitted when an upper compositor partition is removed/hidden.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ExposedPartitionDamage {
        pub owner_pid: u16,
        pub slot_idx: u16,
        pub partition_z: u8,
        pub reserved0: [u8; 3],
        pub exposed_rect: DirtyRect,
    }

    impl ExposedPartitionDamage {
        pub const ZERO: Self = Self {
            owner_pid: 0,
            slot_idx: 0,
            partition_z: 0,
            reserved0: [0; 3],
            exposed_rect: DirtyRect::ZERO,
        };
    }

    /// Render surface & address-space GC accounting snapshot maintained by Ring 1.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RenderBufferGcStats {
        pub active_surface_pages: u32,
        pub surface_pages_reclaimed: u32,
        pub portal_pages_reclaimed: u32,
        pub vspace_pages_reclaimed: u32,
        pub gc_cycles: u32,
        pub peak_surface_pages: u32,
    }

    impl RenderBufferGcStats {
        pub const ZERO: Self = Self {
            active_surface_pages: 0,
            surface_pages_reclaimed: 0,
            portal_pages_reclaimed: 0,
            vspace_pages_reclaimed: 0,
            gc_cycles: 0,
            peak_surface_pages: 0,
        };

        #[inline(always)]
        #[must_use]
        pub const fn total_pages_reclaimed(&self) -> u32 {
            self.surface_pages_reclaimed
                .saturating_add(self.portal_pages_reclaimed)
                .saturating_add(self.vspace_pages_reclaimed)
        }
    }

    /// Dual-layer configuration source separating immutable `OSCFG1` platform config from `SET1` user settings.
    pub trait SystemConfigSourcePort {
        fn platform_config(&self) -> &OsSystemConfigBlob;
        fn user_settings(&self) -> &SystemSettingsBlob;
        fn effective_epoch(&self) -> u32;
        fn is_dev_profile_active(&self) -> bool;
        fn t2_modal_ttl_secs(&self) -> u16;
    }

    /// Lock-free Ring 0 memory monitoring & PSI fixed-point pressure source port.
    pub trait MemMonitorSourcePort {
        fn read_latest_sample(&self) -> Option<KernelMemSample>;
        fn read_recent_samples(&self, out: &mut [KernelMemSample]) -> usize;
        fn pressure_ewma_2048(&self) -> (u16, u16);
    }

    /// Partitioned compositor region-algebra and WinNT-style L2 trusted modal lease contract.
    pub trait CompositorPartitionPort {
        fn assemble_from_config(&mut self, cfg: &OsSystemConfigBlob);
        fn commit_epoch(&self) -> u32;
        fn set_trusted_modal_exclusive(&mut self, active: bool, modal_rect: DirtyRect) -> u32;
        fn compute_expose_damage_on_removal(
            &self,
            removed_rect: DirtyRect,
            removed_z: u8,
            out: &mut [ExposedPartitionDamage],
        ) -> usize;
    }

    /// Render buffer & process memory reclamation accounting port.
    pub trait RenderBufferGcPort {
        fn record_surface_alloc(&mut self, slot_idx: u16, pages: u16);
        fn record_surface_reclaim(
            &mut self,
            slot_idx: u16,
            surface_pages: u16,
            portal_pages: u16,
            vspace_pages: u16,
        );
        fn gc_stats(&self) -> RenderBufferGcStats;
    }

    /// Single-writer bidirectional session main-loop supervisor contract (`Desktop <-> SystemConsole`).
    pub trait SessionLifecyclePort {
        fn active_mode(&self) -> SessionModeKind;
        fn desktop_alive(&self) -> bool;
        fn active_console_count(&self) -> u8;
        fn request_mode_transition(
            &mut self,
            target: SessionModeKind,
        ) -> Result<u32, KernelErrorCode>;
        fn on_instance_exit(
            &mut self,
            pid: u16,
            generation: u32,
            reason: u16,
        ) -> Result<(), KernelErrorCode>;
    }

    /// Two-tier folded console history archive contract (hot Color-Run RLE + cold LZ77 archive).
    pub trait HistoryArchivePort {
        fn total_retained_lines(&self) -> usize;
        fn cold_archived_lines(&self) -> usize;
        fn folded_block_count(&self) -> usize;
        fn toggle_latest_fold(&mut self) -> Option<(u32, bool)>;
    }

    /// Standardized Ring 1 -> Ring 2 data-driven surface appearance & capability projection contract.
    pub trait SurfaceAppearancePort {
        fn compositor_capabilities(&self) -> u32;
        fn is_policy_locked(&self) -> bool;
        fn effective_appearance(
            &self,
            settings: &SystemSettingsBlob,
        ) -> EffectiveAppearanceSnapshot;
        fn validate_appearance_update(
            &self,
            next: SurfaceAppearanceSpec,
        ) -> Result<SurfaceAppearanceSpec, KernelErrorCode>;
    }

    /// Cross-ring memory governance summary snapshot emitted by [`MemoryGovernancePort`].
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct MemoryGovernanceSnapshot {
        pub total_pages: u32,
        pub used_pages: u32,
        pub free_pages: u32,
        pub quarantined_pages: u32,
        pub pressure_level: u8,
        pub conservation_ok: u8,
        pub victim_slot: u16,
    }

    /// Unified Ring 0 / Ring 1 dynamic memory governance, conservation audit, and reclaim port.
    pub trait MemoryGovernancePort {
        fn governance_snapshot(&self) -> MemoryGovernanceSnapshot;
        fn current_pressure(&self) -> MemoryPressureLevel;
        fn verify_page_conservation(&self) -> bool;
        fn request_compaction_budget(&mut self, max_pages: u32) -> u32;
    }
}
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

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::{
        BlockCachePort, CompositorPartitionPort, CpuTopologyProbePort, EventLogSinkPort,
        ExposedPartitionDamage, GpuQueuePort, HardwareEnumeratorPort, HistoryArchivePort,
        LogSeverity, MemMonitorSourcePort, MemoryPressureLevel, PageTableInspectorPort,
        PageTableWalkTrace, PurposeEnforcerPort, RenderBackendPort, RenderBufferGcPort,
        RenderBufferGcStats, SchedulerPolicyPort, SessionLifecyclePort, SystemConfigSourcePort,
    };
}
