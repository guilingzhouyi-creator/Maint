//! Zero-copy shared-memory console portal reader/writer (`ConsoleShmPortalView`).
//!
//! Confines raw pointer projection of the bootloader-mapped Dual-CPL3 SHM window to **2** audited
//! `unsafe` blocks total after strict CRC32C header validation (`<= 4` crate unsafe budget).

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::blkdrv_shm::{BLKDRV_SHM_DATA_OFF, BlkDrvPortalV2};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::{
    ConsoleDirtyBatchV2, ConsoleIpcReplyV2, ConsoleIpcRequestV2, ConsoleLiveTelemetryV2,
    SHM_INPUT_RING_CONS_TAIL_OFF, SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF,
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_PEER_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::KeyEventV2;
use os_abi::operation_abi::AuthenticatedPeer;
use os_abi::stream_abi::StreamRenderHeartbeatV2;
use os_abi::upcall_abi::KernelUpcallEventV2;

/// Non-overlapping mutable/shared references into the validated Dual-CPL3 `ConsoleShmPortalV2`.
pub struct PortalRegions<'a> {
    pub heartbeat: &'a StreamRenderHeartbeatV2,
    pub dirty_batch: &'a mut ConsoleDirtyBatchV2,
    pub upcall_prod: &'a AtomicU32,
    pub upcall_cons: &'a AtomicU32,
    pub upcall_slots: &'a [KernelUpcallEventV2],
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEventV2],
    pub ipc_req: &'a mut ConsoleIpcRequestV2,
    pub peer: &'a AuthenticatedPeer,
    pub telemetry: Option<ConsoleLiveTelemetryV2>,
    pub ipc_reply: &'a mut ConsoleIpcReplyV2,
    pub catalog: &'a mut CatalogProjectionView<32>,
    pub surface: &'a mut [u32],
    pub blkdrv_shm: Option<(&'a mut BlkDrvPortalV2, &'a mut [u8; 4096])>,
}

/// Validated zero-copy view over the CPL3 `ConsoleShmPortalV2` shared memory mapping.
pub struct ConsoleShmPortalView {
    base_va: usize,
    blkdrv_va: usize,
    header: ConsoleShmPortalHeaderV2,
}

impl ConsoleShmPortalView {
    /// Validate and bind to the Ring 0/Bootloader-mapped SHM portal at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let base_va = portal_va as usize;
        // SAFETY: `portal_va` is a page-aligned user-accessible SHM base passed by Ring 0 via
        // `InitUserProcessDescV2`; we copy the 128 B header by value and validate its CRC32C.
        let header =
            unsafe { core::ptr::read_volatile(base_va as *const ConsoleShmPortalHeaderV2) };
        header.validate()?;
        Ok(Self {
            base_va,
            blkdrv_va: 0,
            header,
        })
    }

    /// Attach Ring 1-only `BlkDrvPortalV2` SHM VA (`KERN_DRV_BLK_SHM_VA`) after Ring 0 confirms it is mapped.
    pub fn attach_blkdrv_shm(&mut self, blkdrv_va: u64) -> Result<(), KernelErrorCode> {
        if blkdrv_va == 0 || !blkdrv_va.is_multiple_of(4096) || blkdrv_va as usize == self.base_va {
            return Err(KernelErrorCode::InvalidField);
        }
        self.blkdrv_va = blkdrv_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeaderV2 {
        &self.header
    }

    /// Project all validated non-overlapping SHM portal regions in ONE audited `unsafe` block.
    pub fn with_regions<R>(&mut self, f: impl FnOnce(PortalRegions<'_>) -> R) -> R {
        let base = self.base_va;
        let dirty_ptr = (base + KERN_CONSOLE_SHM_DIRTY_BATCH_OFF) as *mut ConsoleDirtyBatchV2;
        let upcall_base = base + KERN_CONSOLE_SHM_UPCALL_RING_OFF;
        let ring_base = base + (self.header.input_ring_offset as usize);
        let ring_slots = usize::from(self.header.input_ring_slots);
        let req_ptr = (base + (self.header.idl_req_offset as usize)) as *mut ConsoleIpcRequestV2;
        let peer_ptr = (base + KERN_CONSOLE_SHM_PEER_OFF) as *const AuthenticatedPeer;
        let rep_ptr =
            (base + (self.header.idl_rep_offset as usize)) as *const ConsoleLiveTelemetryV2;
        let ipc_rep_ptr = (base + KERN_CONSOLE_SHM_IPC_REPLY_OFF) as *mut ConsoleIpcReplyV2;
        let cat_ptr = (base + KERN_CONSOLE_SHM_CATALOG_OFF) as *mut CatalogProjectionView<32>;
        let surf_ptr = (base + (self.header.surface_offset as usize)) as *mut u32;
        let surf_len = (self.header.surface_bytes as usize) / 4;

        // SAFETY: `header.validate()` + compile-time size assertions in `os_abi::console_shm`
        // prove every sub-region lies strictly within `[base_va, base_va + total_shm_bytes)`
        // and is pairwise disjoint (zero aliasing).
        let regions = unsafe {
            let raw_t = core::ptr::read_volatile(rep_ptr);
            let telemetry = if raw_t.validate().is_ok() {
                Some(raw_t)
            } else {
                None
            };
            PortalRegions {
                heartbeat: &*((base + KERN_CONSOLE_SHM_HEARTBEAT_OFF)
                    as *const StreamRenderHeartbeatV2),
                dirty_batch: &mut *dirty_ptr,
                upcall_prod: &*((upcall_base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32),
                upcall_cons: &*((upcall_base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32),
                upcall_slots: core::slice::from_raw_parts(
                    (upcall_base + SHM_UPCALL_RING_SLOTS_OFF) as *const KernelUpcallEventV2,
                    KERN_CONSOLE_SHM_UPCALL_SLOTS,
                ),
                input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32),
                input_cons: &*((ring_base + SHM_INPUT_RING_CONS_TAIL_OFF) as *const AtomicU32),
                input_slots: core::slice::from_raw_parts(
                    (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEventV2,
                    ring_slots,
                ),
                ipc_req: &mut *req_ptr,
                peer: &*peer_ptr,
                telemetry,
                ipc_reply: &mut *ipc_rep_ptr,
                catalog: &mut *cat_ptr,
                surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                blkdrv_shm: if self.blkdrv_va != 0 {
                    Some((
                        &mut *(self.blkdrv_va as *mut BlkDrvPortalV2),
                        &mut *((self.blkdrv_va + BLKDRV_SHM_DATA_OFF) as *mut [u8; 4096]),
                    ))
                } else {
                    None
                },
            }
        };
        f(regions)
    }

    /// Stage up to 48 dirty rectangles in SHM for single-trap `sys_surface_commit_batch`.
    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRectV2], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    /// Zero-syscall lock-free SPSC pop from Ring 0 -> Ring 1 SHM `UpcallRing`.
    pub fn poll_upcall_event(&mut self) -> Option<KernelUpcallEventV2> {
        let mask = (KERN_CONSOLE_SHM_UPCALL_SLOTS as u32) - 1;
        self.with_regions(|r| {
            let tail = r.upcall_cons.load(Ordering::Relaxed);
            let head = r.upcall_prod.load(Ordering::Acquire);
            if tail == head {
                return None;
            }
            let slot_idx = (tail & mask) as usize;
            let ev = r.upcall_slots.get(slot_idx).copied()?;
            r.upcall_cons.store(tail.wrapping_add(1), Ordering::Release);
            Some(ev)
        })
    }

    /// Zero-syscall SPSC consumer pop from `InputRing` (`Acquire` on producer head, `Release` on tail).
    pub fn poll_key_event(&mut self) -> Option<KeyEventV2> {
        let mask = u32::from(self.header.input_ring_slots) - 1;
        self.with_regions(|r| {
            let tail = r.input_cons.load(Ordering::Relaxed);
            let head = r.input_prod.load(Ordering::Acquire);
            if tail == head {
                return None;
            }
            let slot_idx = (tail & mask) as usize;
            let ev = r.input_slots.get(slot_idx).copied()?;
            r.input_cons.store(tail.wrapping_add(1), Ordering::Release);
            Some(ev)
        })
    }

    /// Borrow mutable WB-RAM surface pixels and read the sealed `ConsoleLiveTelemetryV2` reply.
    pub fn with_surface_and_telemetry<R>(
        &mut self,
        f: impl FnOnce(&mut [u32], Option<ConsoleLiveTelemetryV2>) -> R,
    ) -> R {
        self.with_regions(|r| f(r.surface, r.telemetry))
    }
}
