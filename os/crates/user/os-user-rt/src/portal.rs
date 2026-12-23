//! Zero-copy asymmetric shared-memory console portal views (`Ring1PortalView`, `Ring2PortalView`).
//!
//! Enforces Rust-level + hardware-PTE 4 KiB memory-domain asymmetry across Ring 1 (`CR3 #1`)
//! and Ring 2 (`CR3 #2`) using **1** audited `unsafe` block total (`<= 4` crate unsafe budget).

use core::sync::atomic::AtomicU32;

#[cfg(feature = "ring1-broker")]
use os_abi::blkdrv_shm::{BLKDRV_SHM_DATA_OFF, BlkDrvPortal};
use os_abi::catalog_view::CatalogProjectionView;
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
    CONSOLE_CATALOG_CAP, KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
    KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_LOCALE_BYTES,
    KERN_CONSOLE_SHM_LOCALE_OFF, KERN_CONSOLE_SHM_POINTER_CONS_OFF,
    KERN_CONSOLE_SHM_POINTER_RING_OFF, KERN_CONSOLE_SHM_POINTER_SLOTS,
    KERN_CONSOLE_SHM_PROC_TABLE_OFF, KERN_CONSOLE_SHM_RESCUE_DIAG_OFF,
    KERN_CONSOLE_SHM_STORAGE_WATCH_OFF, KERN_CONSOLE_SHM_TYPED_TABLE_OFF,
};
#[cfg(feature = "ring1-broker")]
use os_abi::constants::{
    KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES, KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF,
    KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS, KERN_CONSOLE_SHM_HW_INVENTORY_OFF,
    KERN_CONSOLE_SHM_PEER_OFF, KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatus;
#[cfg(feature = "ring1-broker")]
use os_abi::firmware_abi::KernelFirmwareSnapshot;
#[cfg(feature = "ring1-broker")]
use os_abi::hw_inventory_snapshot::HardwareInventorySnapshot;
use os_abi::input_abi::KeyEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::operation_abi::AuthenticatedPeer;
use os_abi::pointer_abi::PointerEvent;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::rescue_diag::RescueDiagnosticRing;
#[cfg(feature = "ring1-broker")]
use os_abi::runtime_telemetry::KernelRuntimeTelemetry;
use os_abi::storage_fs_abi::StorageWatchRing;
use os_abi::stream_abi::StreamRenderHeartbeat;
#[cfg(feature = "ring1-broker")]
use os_abi::upcall_abi::KernelUpcallEvent;

#[cfg(feature = "ring1-broker")]
pub use crate::portal_views::Ring1PortalView;
pub use crate::portal_views::Ring2PortalView;

/// Ring 1 (`CR3 #1`, `ProcessRealm::GovernanceControl`) asymmetric SHM projection.
#[cfg(feature = "ring1-broker")]
pub struct Ring1PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatus,
    pub runtime_telem: &'a KernelRuntimeTelemetry,
    pub proc_table: &'a KernelProcessTableSnapshot,
    pub rescue_diag: &'a RescueDiagnosticRing,
    pub hw_inventory: &'a HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
    pub fw_snapshot: &'a KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
    pub peer: &'a AuthenticatedPeer,
    pub upcall_prod: &'a AtomicU32,
    pub upcall_cons: &'a AtomicU32,
    pub upcall_slots: &'a [KernelUpcallEvent],
    pub surface_leases: &'a mut SurfaceLeaseSyncSlot,
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEvent],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEvent],
    pub heartbeat: &'a StreamRenderHeartbeat,
    pub dirty_batch: &'a mut ConsoleDirtyBatch,
    pub ipc_req: &'a ConsoleIpcRequest,
    pub ipc_reply: &'a mut ConsoleIpcReply,
    pub storage_watch: &'a mut StorageWatchRing,
    pub typed_table: &'a mut ConsoleTypedTableReply,
    pub catalog: &'a mut CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    pub locale_staging: &'a mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub surface: &'a mut [u32],
    pub blkdrv_shm: Option<(&'a mut BlkDrvPortal, &'a mut [u8; 4096])>,
}

/// Ring 2 (`CR3 #2`, `ProcessRealm::UserSession`) asymmetric SHM projection (Domain B absent).
pub struct Ring2PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatus,
    pub proc_table: &'a KernelProcessTableSnapshot,
    pub rescue_diag: &'a RescueDiagnosticRing,
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEvent],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEvent],
    pub heartbeat: &'a StreamRenderHeartbeat,
    pub dirty_batch: &'a mut ConsoleDirtyBatch,
    pub ipc_req: &'a mut ConsoleIpcRequest,
    pub ipc_reply: &'a ConsoleIpcReply,
    pub storage_watch: &'a StorageWatchRing,
    pub typed_table: &'a ConsoleTypedTableReply,
    pub catalog: &'a CatalogProjectionView<CONSOLE_CATALOG_CAP>,
    pub locale_bytes: &'a [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub surface: &'a mut [u32],
}

#[derive(Clone, Copy)]
pub(crate) enum PortalMode {
    ReadHeader,
    #[cfg(feature = "ring1-broker")]
    Ring1,
    Ring2,
}

pub(crate) enum ProjectedPortal<'a> {
    Header(ConsoleShmPortalHeader),
    #[cfg(feature = "ring1-broker")]
    Ring1(Ring1PortalRegions<'a>),
    Ring2(Ring2PortalRegions<'a>),
}

pub(crate) struct PortalInner {
    pub(crate) base_va: usize,
    #[cfg(feature = "ring1-broker")]
    pub(crate) blkdrv_va: usize,
    pub(crate) header: ConsoleShmPortalHeader,
}

impl PortalInner {
    pub(crate) fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut probe = Self {
            base_va: portal_va as usize,
            #[cfg(feature = "ring1-broker")]
            blkdrv_va: 0,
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
    pub(crate) fn project(&mut self, mode: PortalMode) -> ProjectedPortal<'_> {
        let base = self.base_va;
        let fast_ptr = (base + KERN_CONSOLE_SHM_FAST_STATUS_OFF) as *const KernelFastStatus;
        let ring_base = base + (self.header.input_ring_offset as usize);
        let ring_slots = usize::from(self.header.input_ring_slots);
        let ptr_ring_base = base + KERN_CONSOLE_SHM_POINTER_RING_OFF;
        let surf_ptr = (base + (self.header.surface_offset as usize)) as *mut u32;
        let surf_len = (self.header.surface_bytes as usize) / 4;
        // SAFETY: `base` is a validated 4 KiB-aligned Ring 0 Domain A portal VA; value reads copy
        // header/telemetry and `Ring1`/`Ring2` projections are disjoint and within PTE bounds.
        unsafe {
            match mode {
                PortalMode::ReadHeader => ProjectedPortal::Header(core::ptr::read_volatile(
                    base as *const ConsoleShmPortalHeader,
                )),
                #[cfg(feature = "ring1-broker")]
                PortalMode::Ring1 => {
                    let upcall_base = base + KERN_CONSOLE_SHM_UPCALL_RING_OFF;
                    ProjectedPortal::Ring1(Ring1PortalRegions {
                        fast_status: &*fast_ptr,
                        runtime_telem: &*((base + KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF)
                            as *const KernelRuntimeTelemetry),
                        proc_table: &*((base + KERN_CONSOLE_SHM_PROC_TABLE_OFF)
                            as *const KernelProcessTableSnapshot),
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
                        ipc_req: &*((base + (self.header.idl_req_offset as usize))
                            as *const ConsoleIpcRequest),
                        ipc_reply: &mut *((base + KERN_CONSOLE_SHM_IPC_REPLY_OFF)
                            as *mut ConsoleIpcReply),
                        storage_watch: &mut *((base + KERN_CONSOLE_SHM_STORAGE_WATCH_OFF)
                            as *mut StorageWatchRing),
                        typed_table: &mut *((base + KERN_CONSOLE_SHM_TYPED_TABLE_OFF)
                            as *mut ConsoleTypedTableReply),
                        catalog: &mut *((base + KERN_CONSOLE_SHM_CATALOG_OFF)
                            as *mut CatalogProjectionView<CONSOLE_CATALOG_CAP>),
                        locale_staging: &mut *((base + KERN_CONSOLE_SHM_LOCALE_OFF)
                            as *mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                        surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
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
                PortalMode::Ring2 => ProjectedPortal::Ring2(Ring2PortalRegions {
                    fast_status: &*fast_ptr,
                    proc_table: &*((base + KERN_CONSOLE_SHM_PROC_TABLE_OFF)
                        as *const KernelProcessTableSnapshot),
                    rescue_diag: &*((base + KERN_CONSOLE_SHM_RESCUE_DIAG_OFF)
                        as *const RescueDiagnosticRing),
                    input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32),
                    input_cons: &*((base + KERN_CONSOLE_SHM_INPUT_CONS_OFF) as *const AtomicU32),
                    input_slots: core::slice::from_raw_parts(
                        (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEvent,
                        ring_slots,
                    ),
                    ptr_prod: &*((ptr_ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                        as *const AtomicU32),
                    ptr_cons: &*((base + KERN_CONSOLE_SHM_POINTER_CONS_OFF) as *const AtomicU32),
                    ptr_slots: core::slice::from_raw_parts(
                        (ptr_ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const PointerEvent,
                        KERN_CONSOLE_SHM_POINTER_SLOTS,
                    ),
                    heartbeat: &*((base + KERN_CONSOLE_SHM_HEARTBEAT_OFF)
                        as *const StreamRenderHeartbeat),
                    dirty_batch: &mut *((base + KERN_CONSOLE_SHM_DIRTY_BATCH_OFF)
                        as *mut ConsoleDirtyBatch),
                    ipc_req: &mut *((base + (self.header.idl_req_offset as usize))
                        as *mut ConsoleIpcRequest),
                    ipc_reply: &*((base + KERN_CONSOLE_SHM_IPC_REPLY_OFF)
                        as *const ConsoleIpcReply),
                    storage_watch: &*((base + KERN_CONSOLE_SHM_STORAGE_WATCH_OFF)
                        as *const StorageWatchRing),
                    typed_table: &*((base + KERN_CONSOLE_SHM_TYPED_TABLE_OFF)
                        as *const ConsoleTypedTableReply),
                    catalog: &*((base + KERN_CONSOLE_SHM_CATALOG_OFF)
                        as *const CatalogProjectionView<CONSOLE_CATALOG_CAP>),
                    locale_bytes: &*((base + KERN_CONSOLE_SHM_LOCALE_OFF)
                        as *const [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                    surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                }),
            }
        }
    }
}
