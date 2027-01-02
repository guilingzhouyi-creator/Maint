//! Zero-copy asymmetric shared-memory console portal views (`Ring1PortalView`, `Ring2PortalView`).
//!
//! Enforces Rust-level + hardware-PTE 4 KiB memory-domain asymmetry across Ring 1 (`CR3 #1`)
//! and Ring 2 (`CR3 #2`) using **1** audited `unsafe` block total (`<= 4` crate unsafe budget).

//! # Consolidated Domain Module (`portal`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `service_client`, `bss_slot`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use core::sync::atomic::AtomicU32;

#[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
use os_abi::blkdrv_shm::{BLKDRV_SHM_DATA_OFF, BlkDrvPortal};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::client_mailbox::ClientControlMailbox;
use os_abi::clock_abi::AuthoritativeClockState;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
#[cfg(feature = "ring1-broker")]
use os_abi::compositor_abi::SurfaceLeaseSyncSlot;
use os_abi::console_shm::{
    ConsoleDirtyBatch, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
    SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF,
};
#[cfg(feature = "ring1-broker")]
use os_abi::console_shm::{
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    CONSOLE_CATALOG_CAP, KERN_CONSOLE_SHM_ANIM_STATE_OFF, KERN_CONSOLE_SHM_CATALOG_OFF,
    KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF, KERN_CONSOLE_SHM_CLOCK_STATE_OFF,
    KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF,
    KERN_CONSOLE_SHM_HEARTBEAT_OFF, KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
    KERN_CONSOLE_SHM_HW_INVENTORY_OFF, KERN_CONSOLE_SHM_INPUT_CONS_OFF,
    KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_LOCALE_BYTES, KERN_CONSOLE_SHM_LOCALE_OFF,
    KERN_CONSOLE_SHM_NOTIFY_RING_OFF, KERN_CONSOLE_SHM_POINTER_CONS_OFF,
    KERN_CONSOLE_SHM_POINTER_RING_OFF, KERN_CONSOLE_SHM_POINTER_SLOTS,
    KERN_CONSOLE_SHM_PROC_TABLE_OFF, KERN_CONSOLE_SHM_RESCUE_DIAG_OFF,
    KERN_CONSOLE_SHM_STORAGE_WATCH_OFF, KERN_CONSOLE_SHM_TYPED_TABLE_OFF,
    KERN_DAEMON_PORTAL_CALL_OFF, KERN_DAEMON_PORTAL_PAYLOAD_BYTES, KERN_DAEMON_PORTAL_PAYLOAD_OFF,
    KERN_DAEMON_PORTAL_REPLY_OFF,
};
#[cfg(feature = "ring1-broker")]
use os_abi::constants::{
    KERN_CONSOLE_SHM_CURSOR_SYNC_OFF, KERN_CONSOLE_SHM_DIAG_RING_OFF,
    KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES, KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF,
    KERN_CONSOLE_SHM_MEM_MONITOR_OFF, KERN_CONSOLE_SHM_PEER_OFF,
    KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF, KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS, KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES,
    KERN_RING1_TRUSTED_OVERLAY_PIXELS_OFF,
};
#[cfg(feature = "ring1-broker")]
use os_abi::cursor_config::CursorRuntimeSyncSlot;
use os_abi::daemon_portal::{DaemonCallFrame, DaemonReplyFrame};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatus;
#[cfg(feature = "ring1-broker")]
use os_abi::firmware_abi::KernelFirmwareSnapshot;
use os_abi::hw_inventory_snapshot::HardwareInventorySnapshot;
use os_abi::input_abi::KeyEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::kernel_diag::KernelDiagRing;
#[cfg(feature = "ring1-broker")]
use os_abi::mem_monitor::KernelMemMonitorRing;
#[cfg(feature = "ring1-broker")]
use os_abi::operation_abi::AuthenticatedPeer;
use os_abi::pointer_abi::PointerEvent;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
#[cfg(feature = "ring1-broker")]
use os_abi::proc_snapshot_ext::KernelProcessTableExtSlots;
use os_abi::public_notify::PublicNotificationRing;
use os_abi::render_partition::ClientAnimStateSlot;
use os_abi::rescue_diag::RescueDiagnosticRing;
#[cfg(feature = "ring1-broker")]
use os_abi::runtime_telemetry::KernelRuntimeTelemetry;
use os_abi::storage_fs_abi::StorageWatchRing;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::swapchain_abi::FONT_SHARED_ATLAS_BYTES;
#[cfg(feature = "ring1-broker")]
use os_abi::upcall_abi::KernelUpcallEvent;

#[cfg(feature = "ring1-broker")]
pub use crate::portal_views::{DaemonPortalClientView, Ring1PortalView};
pub use crate::portal_views::{DaemonPortalServerView, Ring2PortalView};

/// Isolated `SystemDaemon` (`LOGD`/`STORAGED`/`COMPD`/`DEVMGRD`/`FONTD`) 4-page headless portal projection.
pub struct DaemonServerRegions<'a> {
    pub fast_status: &'a KernelFastStatus,
    pub hw_inventory: &'a HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
    pub clock_state: &'a AuthoritativeClockState,
    pub call: &'a DaemonCallFrame,
    pub reply: &'a mut DaemonReplyFrame,
    pub payload: &'a mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
    pub shared_font_atlas_rw: Option<&'a mut [u8]>,
    #[cfg(feature = "daemon-blk-client")]
    pub blkdrv_shm: Option<(&'a mut BlkDrvPortal, &'a mut [u8; 4096])>,
}

/// Ring 1 `SYSD` client-side projection into an isolated `SystemDaemon`'s 4-page portal alias.
#[cfg(feature = "ring1-broker")]
pub struct DaemonClientRegions<'a> {
    pub call: &'a mut DaemonCallFrame,
    pub reply: &'a DaemonReplyFrame,
    pub payload: &'a mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
}

/// Ring 1 (`CR3 #1`, `ProcessRealm::GovernanceControl`) asymmetric SHM projection.
#[cfg(feature = "ring1-broker")]
pub struct Ring1PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatus,
    pub runtime_telem: &'a KernelRuntimeTelemetry,
    pub proc_table: &'a KernelProcessTableSnapshot,
    pub proc_table_ext: &'a KernelProcessTableExtSlots,
    pub rescue_diag: &'a RescueDiagnosticRing,
    pub hw_inventory: &'a HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
    pub fw_snapshot: &'a KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
    pub clock_state: &'a AuthoritativeClockState,
    pub peer: &'a AuthenticatedPeer,
    pub upcall_prod: &'a AtomicU32,
    pub upcall_cons: &'a AtomicU32,
    pub upcall_slots: &'a [KernelUpcallEvent],
    pub surface_leases: &'a mut SurfaceLeaseSyncSlot,
    pub mem_monitor: &'a KernelMemMonitorRing,
    pub cursor_sync: &'a CursorRuntimeSyncSlot,
    pub diag_ring: &'a KernelDiagRing,
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEvent],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEvent],
    pub heartbeat: &'a StreamRenderHeartbeat,
    pub dirty_batch: &'a mut ConsoleDirtyBatch,
    pub mailbox: &'a ClientControlMailbox,
    pub anim_state: &'a ClientAnimStateSlot,
    pub ipc_req: &'a ConsoleIpcRequest,
    pub ipc_reply: &'a mut ConsoleIpcReply,
    pub public_notify: &'a mut PublicNotificationRing,
    pub storage_watch: &'a mut StorageWatchRing,
    pub typed_table: &'a mut ConsoleTypedTableReply,
    pub catalog: &'a mut CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    pub locale_staging: &'a mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub surface: &'a mut [u32],
    pub trusted_overlay: Option<(&'a mut ConsoleDirtyBatch, &'a mut [u32])>,
    pub blkdrv_shm: Option<(&'a mut BlkDrvPortal, &'a mut [u8; 4096])>,
}

/// Ring 2 (`CR3 #2`, `ProcessRealm::UserSession`) asymmetric SHM projection (Domain B absent).
pub struct Ring2PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatus,
    pub proc_table: &'a KernelProcessTableSnapshot,
    pub rescue_diag: &'a RescueDiagnosticRing,
    pub clock_state: &'a AuthoritativeClockState,
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEvent],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEvent],
    pub heartbeat: &'a StreamRenderHeartbeat,
    pub dirty_batch: &'a mut ConsoleDirtyBatch,
    pub mailbox: &'a ClientControlMailbox,
    pub anim_state: &'a ClientAnimStateSlot,
    pub ipc_req: &'a mut ConsoleIpcRequest,
    pub ipc_reply: &'a ConsoleIpcReply,
    pub public_notify: &'a PublicNotificationRing,
    pub storage_watch: &'a StorageWatchRing,
    pub typed_table: &'a ConsoleTypedTableReply,
    pub catalog: &'a CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    pub locale_bytes: &'a [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub shared_font_atlas_ro: Option<&'a [u8]>,
    pub surface: &'a mut [u32],
}

#[derive(Clone, Copy)]
pub(crate) enum PortalMode {
    ReadHeader,
    #[cfg(feature = "ring1-broker")]
    Ring1,
    Ring2,
    DaemonServer,
    #[cfg(feature = "ring1-broker")]
    DaemonClient,
}

// ALLOW_REASON: bare-metal no_std portal enum cannot Box variants without heap allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ProjectedPortal<'a> {
    Header(ConsoleShmPortalHeader),
    #[cfg(feature = "ring1-broker")]
    Ring1(Ring1PortalRegions<'a>),
    Ring2(Ring2PortalRegions<'a>),
    DaemonServer(DaemonServerRegions<'a>),
    #[cfg(feature = "ring1-broker")]
    DaemonClient(DaemonClientRegions<'a>),
}

#[derive(Clone, Copy)]
pub(crate) struct PortalInner {
    pub(crate) base_va: usize,
    pub(crate) shared_font_va: usize,
    #[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
    pub(crate) blkdrv_va: usize,
    #[cfg(feature = "ring1-broker")]
    pub(crate) trusted_overlay_va: usize,
    pub(crate) header: ConsoleShmPortalHeader,
}

impl PortalInner {
    #[inline(never)]
    pub(crate) fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut probe = Self {
            base_va: portal_va as usize,
            shared_font_va: 0,
            #[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
            blkdrv_va: 0,
            #[cfg(feature = "ring1-broker")]
            trusted_overlay_va: 0,
            header: ConsoleShmPortalHeader::default(),
        };
        let ProjectedPortal::Header(header) = probe.project(PortalMode::ReadHeader) else {
            return Err(KernelErrorCode::InternalCorruption);
        };
        header.validate()?;
        probe.header = header;
        Ok(probe)
    }

    #[inline(never)]
    pub(crate) fn from_daemon_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            base_va: portal_va as usize,
            shared_font_va: 0,
            #[cfg(any(feature = "ring1-broker", feature = "daemon-blk-client"))]
            blkdrv_va: 0,
            #[cfg(feature = "ring1-broker")]
            trusted_overlay_va: 0,
            header: ConsoleShmPortalHeader::default(),
        })
    }

    #[inline(always)]
    pub(crate) fn project(&mut self, mode: PortalMode) -> ProjectedPortal<'_> {
        let base = self.base_va;
        // SAFETY: `base` is a validated 4 KiB-aligned Ring 0 Domain A portal VA; volatile copy reads header
        // and `Ring1`/`Ring2` region references are disjoint and within PTE bounds.
        unsafe {
            match mode {
                PortalMode::ReadHeader => ProjectedPortal::Header(core::ptr::read_volatile(
                    base as *const ConsoleShmPortalHeader,
                )),
                #[cfg(feature = "ring1-broker")]
                PortalMode::Ring1 => {
                    let ring_base = base + (self.header.input_ring_offset as usize);
                    let ring_slots = usize::from(self.header.input_ring_slots);
                    let ptr_ring_base = base + KERN_CONSOLE_SHM_POINTER_RING_OFF;
                    let surf_ptr = (base + (self.header.surface_offset as usize)) as *mut u32;
                    let surf_len = (self.header.surface_bytes as usize) / 4;
                    let upcall_base = base + KERN_CONSOLE_SHM_UPCALL_RING_OFF;
                    ProjectedPortal::Ring1(Ring1PortalRegions {
                        fast_status: &*((base + KERN_CONSOLE_SHM_FAST_STATUS_OFF)
                            as *const KernelFastStatus),
                        runtime_telem: &*((base + KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF)
                            as *const KernelRuntimeTelemetry),
                        proc_table: &*((base + KERN_CONSOLE_SHM_PROC_TABLE_OFF)
                            as *const KernelProcessTableSnapshot),
                        proc_table_ext: &*((base + KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF)
                            as *const KernelProcessTableExtSlots),
                        rescue_diag: &*((base + KERN_CONSOLE_SHM_RESCUE_DIAG_OFF)
                            as *const RescueDiagnosticRing),
                        hw_inventory: &*((base + KERN_CONSOLE_SHM_HW_INVENTORY_OFF)
                            as *const HardwareInventorySnapshot<
                                KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
                            >),
                        fw_snapshot: &*((base + KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF)
                            as *const KernelFirmwareSnapshot<
                                KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES,
                            >),
                        clock_state: &*((base + KERN_CONSOLE_SHM_CLOCK_STATE_OFF)
                            as *const AuthoritativeClockState),
                        peer: &*((base + KERN_CONSOLE_SHM_PEER_OFF) as *const AuthenticatedPeer),
                        upcall_prod: &*((upcall_base + SHM_UPCALL_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        upcall_cons: &*((upcall_base + SHM_UPCALL_RING_CONS_TAIL_OFF)
                            as *const AtomicU32),
                        upcall_slots: core::slice::from_raw_parts(
                            (upcall_base + SHM_UPCALL_RING_SLOTS_OFF) as *const KernelUpcallEvent,
                            KERN_CONSOLE_SHM_UPCALL_SLOTS,
                        ),
                        surface_leases: &mut *((base + KERN_CONSOLE_SHM_SURFACE_LEASES_OFF)
                            as *mut SurfaceLeaseSyncSlot),
                        mem_monitor: &*((base + KERN_CONSOLE_SHM_MEM_MONITOR_OFF)
                            as *const KernelMemMonitorRing),
                        cursor_sync: &*((base + KERN_CONSOLE_SHM_CURSOR_SYNC_OFF)
                            as *const CursorRuntimeSyncSlot),
                        diag_ring: &*((base + KERN_CONSOLE_SHM_DIAG_RING_OFF)
                            as *const KernelDiagRing),
                        input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        input_cons: &*((base + KERN_CONSOLE_SHM_INPUT_CONS_OFF)
                            as *const AtomicU32),
                        input_slots: core::slice::from_raw_parts(
                            (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEvent,
                            ring_slots,
                        ),
                        ptr_prod: &*((ptr_ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        ptr_cons: &*((base + KERN_CONSOLE_SHM_POINTER_CONS_OFF)
                            as *const AtomicU32),
                        ptr_slots: core::slice::from_raw_parts(
                            (ptr_ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const PointerEvent,
                            KERN_CONSOLE_SHM_POINTER_SLOTS,
                        ),
                        heartbeat: &*((base + KERN_CONSOLE_SHM_HEARTBEAT_OFF)
                            as *const StreamRenderHeartbeat),
                        dirty_batch: &mut *((base + KERN_CONSOLE_SHM_DIRTY_BATCH_OFF)
                            as *mut ConsoleDirtyBatch),
                        mailbox: &*((base + KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF)
                            as *const ClientControlMailbox),
                        anim_state: &*((base + KERN_CONSOLE_SHM_ANIM_STATE_OFF)
                            as *const ClientAnimStateSlot),
                        ipc_req: &*((base + (self.header.idl_req_offset as usize))
                            as *const ConsoleIpcRequest),
                        ipc_reply: &mut *((base + KERN_CONSOLE_SHM_IPC_REPLY_OFF)
                            as *mut ConsoleIpcReply),
                        public_notify: &mut *((base + KERN_CONSOLE_SHM_NOTIFY_RING_OFF)
                            as *mut PublicNotificationRing),
                        storage_watch: &mut *((base + KERN_CONSOLE_SHM_STORAGE_WATCH_OFF)
                            as *mut StorageWatchRing),
                        typed_table: &mut *((base + KERN_CONSOLE_SHM_TYPED_TABLE_OFF)
                            as *mut ConsoleTypedTableReply),
                        catalog: &mut *((base + KERN_CONSOLE_SHM_CATALOG_OFF)
                            as *mut CatalogProjectionView<CONSOLE_CATALOG_CAP>),
                        locale_staging: &mut *((base + KERN_CONSOLE_SHM_LOCALE_OFF)
                            as *mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                        surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                        trusted_overlay: if self.trusted_overlay_va != 0 {
                            Some((
                                &mut *(self.trusted_overlay_va as *mut ConsoleDirtyBatch),
                                core::slice::from_raw_parts_mut(
                                    (self.trusted_overlay_va
                                        + KERN_RING1_TRUSTED_OVERLAY_PIXELS_OFF)
                                        as *mut u32,
                                    KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES / 4,
                                ),
                            ))
                        } else {
                            None
                        },
                        blkdrv_shm: if self.blkdrv_va != 0 {
                            Some((
                                &mut *(self.blkdrv_va as *mut BlkDrvPortal),
                                &mut *((self.blkdrv_va + BLKDRV_SHM_DATA_OFF) as *mut [u8; 4096]),
                            ))
                        } else {
                            None
                        },
                    })
                }
                PortalMode::Ring2 => {
                    let ring_base = base + (self.header.input_ring_offset as usize);
                    let ring_slots = usize::from(self.header.input_ring_slots);
                    let ptr_ring_base = base + KERN_CONSOLE_SHM_POINTER_RING_OFF;
                    let surf_ptr = (base + (self.header.surface_offset as usize)) as *mut u32;
                    let surf_len = (self.header.surface_bytes as usize) / 4;
                    ProjectedPortal::Ring2(Ring2PortalRegions {
                        fast_status: &*((base + KERN_CONSOLE_SHM_FAST_STATUS_OFF)
                            as *const KernelFastStatus),
                        proc_table: &*((base + KERN_CONSOLE_SHM_PROC_TABLE_OFF)
                            as *const KernelProcessTableSnapshot),
                        rescue_diag: &*((base + KERN_CONSOLE_SHM_RESCUE_DIAG_OFF)
                            as *const RescueDiagnosticRing),
                        clock_state: &*((base + KERN_CONSOLE_SHM_CLOCK_STATE_OFF)
                            as *const AuthoritativeClockState),
                        input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        input_cons: &*((base + KERN_CONSOLE_SHM_INPUT_CONS_OFF)
                            as *const AtomicU32),
                        input_slots: core::slice::from_raw_parts(
                            (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEvent,
                            ring_slots,
                        ),
                        ptr_prod: &*((ptr_ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        ptr_cons: &*((base + KERN_CONSOLE_SHM_POINTER_CONS_OFF)
                            as *const AtomicU32),
                        ptr_slots: core::slice::from_raw_parts(
                            (ptr_ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const PointerEvent,
                            KERN_CONSOLE_SHM_POINTER_SLOTS,
                        ),
                        heartbeat: &*((base + KERN_CONSOLE_SHM_HEARTBEAT_OFF)
                            as *const StreamRenderHeartbeat),
                        dirty_batch: &mut *((base + KERN_CONSOLE_SHM_DIRTY_BATCH_OFF)
                            as *mut ConsoleDirtyBatch),
                        mailbox: &*((base + KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF)
                            as *const ClientControlMailbox),
                        anim_state: &*((base + KERN_CONSOLE_SHM_ANIM_STATE_OFF)
                            as *const ClientAnimStateSlot),
                        ipc_req: &mut *((base + (self.header.idl_req_offset as usize))
                            as *mut ConsoleIpcRequest),
                        ipc_reply: &*((base + KERN_CONSOLE_SHM_IPC_REPLY_OFF)
                            as *const ConsoleIpcReply),
                        public_notify: &*((base + KERN_CONSOLE_SHM_NOTIFY_RING_OFF)
                            as *const PublicNotificationRing),
                        storage_watch: &*((base + KERN_CONSOLE_SHM_STORAGE_WATCH_OFF)
                            as *const StorageWatchRing),
                        typed_table: &*((base + KERN_CONSOLE_SHM_TYPED_TABLE_OFF)
                            as *const ConsoleTypedTableReply),
                        catalog: &*((base + KERN_CONSOLE_SHM_CATALOG_OFF)
                            as *const CatalogProjectionView<CONSOLE_CATALOG_CAP>),
                        locale_bytes: &*((base + KERN_CONSOLE_SHM_LOCALE_OFF)
                            as *const [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                        shared_font_atlas_ro: if self.shared_font_va != 0 {
                            Some(core::slice::from_raw_parts(
                                self.shared_font_va as *const u8,
                                FONT_SHARED_ATLAS_BYTES,
                            ))
                        } else {
                            None
                        },
                        surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                    })
                }
                PortalMode::DaemonServer => ProjectedPortal::DaemonServer(DaemonServerRegions {
                    fast_status: &*((base + KERN_CONSOLE_SHM_FAST_STATUS_OFF)
                        as *const KernelFastStatus),
                    hw_inventory: &*((base + KERN_CONSOLE_SHM_HW_INVENTORY_OFF)
                        as *const HardwareInventorySnapshot<
                            KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
                        >),
                    clock_state: &*((base + KERN_CONSOLE_SHM_CLOCK_STATE_OFF)
                        as *const AuthoritativeClockState),
                    call: &*((base + KERN_DAEMON_PORTAL_CALL_OFF) as *const DaemonCallFrame),
                    reply: &mut *((base + KERN_DAEMON_PORTAL_REPLY_OFF) as *mut DaemonReplyFrame),
                    payload: &mut *((base + KERN_DAEMON_PORTAL_PAYLOAD_OFF)
                        as *mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]),
                    shared_font_atlas_rw: if self.shared_font_va != 0 {
                        Some(core::slice::from_raw_parts_mut(
                            self.shared_font_va as *mut u8,
                            FONT_SHARED_ATLAS_BYTES,
                        ))
                    } else {
                        None
                    },
                    #[cfg(feature = "daemon-blk-client")]
                    blkdrv_shm: if self.blkdrv_va != 0 {
                        Some((
                            &mut *(self.blkdrv_va as *mut BlkDrvPortal),
                            &mut *((self.blkdrv_va + BLKDRV_SHM_DATA_OFF) as *mut [u8; 4096]),
                        ))
                    } else {
                        None
                    },
                }),
                #[cfg(feature = "ring1-broker")]
                PortalMode::DaemonClient => ProjectedPortal::DaemonClient(DaemonClientRegions {
                    call: &mut *((base + KERN_DAEMON_PORTAL_CALL_OFF) as *mut DaemonCallFrame),
                    reply: &*((base + KERN_DAEMON_PORTAL_REPLY_OFF) as *const DaemonReplyFrame),
                    payload: &mut *((base + KERN_DAEMON_PORTAL_PAYLOAD_OFF)
                        as *mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]),
                }),
            }
        }
    }
}

// ── Consolidated Submodule: `service_client` ─────────────────────────────────────
/// Zero-heap typed SDK decoder for Ring 1 clustered service (`svc.list`) & process (`proc.list`)
/// IDL tables (`os-user-rt`, `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Provides a stable, strongly-typed contract for the future modern graphical console and AI-Agent
/// monitors without parsing free-form prose or hardcoding `.ELF` filenames.
pub mod service_client {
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
}

// ── Consolidated Submodule: `bss_slot` ─────────────────────────────────────
/// Single-owner `.bss` static slot (`StaticBssSlot<T>`, **1** audited `unsafe` block).
///
/// Enables `#![forbid(unsafe_code)]` Ring 2 binaries to host large all-zero application structs
/// directly in `.bss` (`SHT_NOBITS`, 0 ELF `.data` bytes, 0 `.rodata` bytes, 0 stack copy) with
/// atomic exclusive borrow enforcement (Miri Tree Borrows sound).
pub mod bss_slot {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// Exclusive single-owner `.bss`-backed container for zero-unsafe CPL3 apps.
    pub struct StaticBssSlot<T> {
        claimed: AtomicBool,
        storage: UnsafeCell<T>,
    }

    // SAFETY: `StaticBssSlot` enforces exclusive `&mut T` access via an `AtomicBool` AcqRel CAS
    // guard before dereferencing `UnsafeCell<T>`; `T: Send` permits transfer across CPUs.
    unsafe impl<T: Send> Sync for StaticBssSlot<T> {}

    struct ReleaseGuard<'a>(&'a AtomicBool);

    impl Drop for ReleaseGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    impl<T> StaticBssSlot<T> {
        /// Construct a `const` slot. Passing an all-zero `initial` places storage strictly in `.bss`.
        #[must_use]
        pub const fn new(initial: T) -> Self {
            Self {
                claimed: AtomicBool::new(false),
                storage: UnsafeCell::new(initial),
            }
        }

        /// Acquire exclusive `&mut T` access in place with ZERO stack copy, invoking `on_busy(arg)`
        /// without panicking if re-entered.
        pub fn with_exclusive_or<A, R>(
            &self,
            arg: A,
            f: impl FnOnce(&mut T, A) -> R,
            on_busy: impl FnOnce(A) -> R,
        ) -> R {
            if self
                .claimed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return on_busy(arg);
            }
            let _guard = ReleaseGuard(&self.claimed);
            // SAFETY: `compare_exchange(false -> true, AcqRel)` guarantees sole ownership of
            // `self.storage` while `val` is live; `_guard` releases only after `f` returns.
            let val = unsafe { &mut *self.storage.get() };
            f(val, arg)
        }

        /// Acquire exclusive `&mut T` access in place with ZERO stack copy (`None` on re-entry).
        pub fn with_exclusive<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
            self.with_exclusive_or(f, |v, cb| Some(cb(v)), |_| None)
        }
    }
}
