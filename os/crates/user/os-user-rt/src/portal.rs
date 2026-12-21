//! Zero-copy asymmetric shared-memory console portal views (`Ring1PortalView`, `Ring2PortalView`).
//!
//! Enforces strict Rust-level + hardware-PTE 4 KiB memory-domain asymmetry across Ring 1 (`CR3 #1`)
//! and Ring 2 (`CR3 #2`) using **2** audited `unsafe` blocks total (`<= 4` crate unsafe budget):
//! - Domain A (Page 0): `R1:RO, R2:RO` (`Header`, `KernelFastStatusV2`, `ConsoleLiveTelemetryV2`)
//! - Domain B (Page 1): `R1:RW, R2:UNMAPPED` (`AuthenticatedPeer`, `UpcallRing` — absent in Ring 2)
//! - Domain C1 (Page 2): `R1:RO, R2:RO` (`InputRing` producer head + 64 `KeyEventV2` slots)
//! - Domain C2 (Page 3): `R1:RW, R2:RW` (`InputRing` consumer tail, `Heartbeat`, `DirtyBatch`)
//! - Domain C3 (Page 4): `R1:RO, R2:RW` (`ConsoleIpcRequestV2`)
//! - Domain D (Pages 5..15): `R1:RW, R2:RO` (`ConsoleIpcReplyV2`, `CatalogProjectionView`, `LOCALE`)
//! - Domain E (Pages 16+): `R1:RW, R2:RW` (L0 Pixel Surface)

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::blkdrv_shm::{BLKDRV_SHM_DATA_OFF, BlkDrvPortalV2};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::{
    ConsoleDirtyBatchV2, ConsoleIpcReplyV2, ConsoleIpcRequestV2, ConsoleLiveTelemetryV2,
    ConsoleTypedTableReplyV2, SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF,
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
    KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_IPC_REPLY_OFF,
    KERN_CONSOLE_SHM_LIVE_TELEM_OFF, KERN_CONSOLE_SHM_LOCALE_BYTES, KERN_CONSOLE_SHM_LOCALE_OFF,
    KERN_CONSOLE_SHM_PEER_OFF, KERN_CONSOLE_SHM_POINTER_CONS_OFF,
    KERN_CONSOLE_SHM_POINTER_RING_OFF, KERN_CONSOLE_SHM_POINTER_SLOTS,
    KERN_CONSOLE_SHM_TYPED_TABLE_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{KernelFastStatusSnapshot, KernelFastStatusV2};
use os_abi::input_abi::KeyEventV2;
use os_abi::operation_abi::AuthenticatedPeer;
use os_abi::pointer_abi::PointerEventV2;
use os_abi::stream_abi::StreamRenderHeartbeatV2;
use os_abi::upcall_abi::KernelUpcallEventV2;

/// Ring 1 (`CR3 #1`, `ProcessRealm::GovernanceControl`) asymmetric SHM projection.
///
/// Mirrors hardware PTEs: Domain A/C1/C3 are immutable (`&`), Domain B/C2/D/E are writable.
pub struct Ring1PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatusV2,
    pub telemetry: Option<ConsoleLiveTelemetryV2>,
    pub peer: &'a AuthenticatedPeer,
    pub upcall_prod: &'a AtomicU32,
    pub upcall_cons: &'a AtomicU32,
    pub upcall_slots: &'a [KernelUpcallEventV2],
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEventV2],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEventV2],
    pub heartbeat: &'a StreamRenderHeartbeatV2,
    pub dirty_batch: &'a mut ConsoleDirtyBatchV2,
    pub ipc_req: &'a ConsoleIpcRequestV2,
    pub ipc_reply: &'a mut ConsoleIpcReplyV2,
    pub typed_table: &'a mut ConsoleTypedTableReplyV2,
    pub catalog: &'a mut CatalogProjectionView<32>,
    pub locale_staging: &'a mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub surface: &'a mut [u32],
    pub blkdrv_shm: Option<(&'a mut BlkDrvPortalV2, &'a mut [u8; 4096])>,
}

/// Ring 2 (`CR3 #2`, `ProcessRealm::UserSession`) asymmetric SHM projection.
///
/// Mirrors hardware PTEs: Domain B (Page 1) & `blkdrv_shm` are strictly absent (unmapped);
/// Domain A/C1/D (`fast_status`, `telemetry`, `ipc_reply`, `catalog`, `locale_bytes`) are strictly `&`.
pub struct Ring2PortalRegions<'a> {
    pub fast_status: &'a KernelFastStatusV2,
    pub telemetry: Option<ConsoleLiveTelemetryV2>,
    pub input_prod: &'a AtomicU32,
    pub input_cons: &'a AtomicU32,
    pub input_slots: &'a [KeyEventV2],
    pub ptr_prod: &'a AtomicU32,
    pub ptr_cons: &'a AtomicU32,
    pub ptr_slots: &'a [PointerEventV2],
    pub heartbeat: &'a StreamRenderHeartbeatV2,
    pub dirty_batch: &'a mut ConsoleDirtyBatchV2,
    pub ipc_req: &'a mut ConsoleIpcRequestV2,
    pub ipc_reply: &'a ConsoleIpcReplyV2,
    pub typed_table: &'a ConsoleTypedTableReplyV2,
    pub catalog: &'a CatalogProjectionView<32>,
    pub locale_bytes: &'a [u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    pub surface: &'a mut [u32],
}

enum PortalClosure<F1, F2> {
    Ring1(F1),
    Ring2(F2),
}

enum BoundProjection<'a, F1, F2> {
    Ring1(Ring1PortalRegions<'a>, F1),
    Ring2(Ring2PortalRegions<'a>, F2),
}

struct PortalInner {
    base_va: usize,
    blkdrv_va: usize,
    header: ConsoleShmPortalHeaderV2,
}

impl PortalInner {
    fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let base_va = portal_va as usize;
        // SAFETY: `portal_va` is a page-aligned user-accessible Domain A base passed by Ring 0 via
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

    fn dispatch_projected<R, F1, F2>(&mut self, cb: PortalClosure<F1, F2>) -> R
    where
        F1: FnOnce(Ring1PortalRegions<'_>) -> R,
        F2: FnOnce(Ring2PortalRegions<'_>) -> R,
    {
        let base = self.base_va;
        let fast_ptr = (base + KERN_CONSOLE_SHM_FAST_STATUS_OFF) as *const KernelFastStatusV2;
        let telem_ptr = (base + KERN_CONSOLE_SHM_LIVE_TELEM_OFF) as *const ConsoleLiveTelemetryV2;
        let ring_base = base + (self.header.input_ring_offset as usize);
        let ring_slots = usize::from(self.header.input_ring_slots);
        let cons_ptr = (base + KERN_CONSOLE_SHM_INPUT_CONS_OFF) as *const AtomicU32;
        let ptr_ring_base = base + KERN_CONSOLE_SHM_POINTER_RING_OFF;
        let ptr_cons_ptr = (base + KERN_CONSOLE_SHM_POINTER_CONS_OFF) as *const AtomicU32;
        let hb_ptr = (base + KERN_CONSOLE_SHM_HEARTBEAT_OFF) as *const StreamRenderHeartbeatV2;
        let dirty_ptr = (base + KERN_CONSOLE_SHM_DIRTY_BATCH_OFF) as *mut ConsoleDirtyBatchV2;
        let req_addr = base + (self.header.idl_req_offset as usize);
        let ipc_rep_addr = base + KERN_CONSOLE_SHM_IPC_REPLY_OFF;
        let typed_tbl_addr = base + KERN_CONSOLE_SHM_TYPED_TABLE_OFF;
        let cat_addr = base + KERN_CONSOLE_SHM_CATALOG_OFF;
        let loc_addr = base + KERN_CONSOLE_SHM_LOCALE_OFF;
        let surf_ptr = (base + (self.header.surface_offset as usize)) as *mut u32;
        let surf_len = (self.header.surface_bytes as usize) / 4;

        // SAFETY: `header.validate()` + compile-time 4 KiB page-domain assertions in `os_abi::console_shm`
        // prove every projected region lies strictly within its caller's hardware-mapped PTE permissions
        // and all references are pairwise disjoint (Ring 2 never touches unmapped Domain B Page 1).
        let bound = unsafe {
            let raw_t = core::ptr::read_volatile(telem_ptr);
            let telemetry = if raw_t.validate().is_ok() {
                Some(raw_t)
            } else {
                None
            };
            match cb {
                PortalClosure::Ring1(f) => {
                    let upcall_base = base + KERN_CONSOLE_SHM_UPCALL_RING_OFF;
                    BoundProjection::Ring1(
                        Ring1PortalRegions {
                            fast_status: &*fast_ptr,
                            telemetry,
                            peer: &*((base + KERN_CONSOLE_SHM_PEER_OFF)
                                as *const AuthenticatedPeer),
                            upcall_prod: &*((upcall_base + SHM_UPCALL_RING_PROD_HEAD_OFF)
                                as *const AtomicU32),
                            upcall_cons: &*((upcall_base + SHM_UPCALL_RING_CONS_TAIL_OFF)
                                as *const AtomicU32),
                            upcall_slots: core::slice::from_raw_parts(
                                (upcall_base + SHM_UPCALL_RING_SLOTS_OFF)
                                    as *const KernelUpcallEventV2,
                                KERN_CONSOLE_SHM_UPCALL_SLOTS,
                            ),
                            input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                                as *const AtomicU32),
                            input_cons: &*cons_ptr,
                            input_slots: core::slice::from_raw_parts(
                                (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEventV2,
                                ring_slots,
                            ),
                            ptr_prod: &*((ptr_ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                                as *const AtomicU32),
                            ptr_cons: &*ptr_cons_ptr,
                            ptr_slots: core::slice::from_raw_parts(
                                (ptr_ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const PointerEventV2,
                                KERN_CONSOLE_SHM_POINTER_SLOTS,
                            ),
                            heartbeat: &*hb_ptr,
                            dirty_batch: &mut *dirty_ptr,
                            ipc_req: &*(req_addr as *const ConsoleIpcRequestV2),
                            ipc_reply: &mut *(ipc_rep_addr as *mut ConsoleIpcReplyV2),
                            typed_table: &mut *(typed_tbl_addr as *mut ConsoleTypedTableReplyV2),
                            catalog: &mut *(cat_addr as *mut CatalogProjectionView<32>),
                            locale_staging: &mut *(loc_addr
                                as *mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                            surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                            blkdrv_shm: if self.blkdrv_va != 0 {
                                Some((
                                    &mut *(self.blkdrv_va as *mut BlkDrvPortalV2),
                                    &mut *((self.blkdrv_va + BLKDRV_SHM_DATA_OFF)
                                        as *mut [u8; 4096]),
                                ))
                            } else {
                                None
                            },
                        },
                        f,
                    )
                }
                PortalClosure::Ring2(f) => BoundProjection::Ring2(
                    Ring2PortalRegions {
                        fast_status: &*fast_ptr,
                        telemetry,
                        input_prod: &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        input_cons: &*cons_ptr,
                        input_slots: core::slice::from_raw_parts(
                            (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEventV2,
                            ring_slots,
                        ),
                        ptr_prod: &*((ptr_ring_base + SHM_INPUT_RING_PROD_HEAD_OFF)
                            as *const AtomicU32),
                        ptr_cons: &*ptr_cons_ptr,
                        ptr_slots: core::slice::from_raw_parts(
                            (ptr_ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const PointerEventV2,
                            KERN_CONSOLE_SHM_POINTER_SLOTS,
                        ),
                        heartbeat: &*hb_ptr,
                        dirty_batch: &mut *dirty_ptr,
                        ipc_req: &mut *(req_addr as *mut ConsoleIpcRequestV2),
                        ipc_reply: &*(ipc_rep_addr as *const ConsoleIpcReplyV2),
                        typed_table: &*(typed_tbl_addr as *const ConsoleTypedTableReplyV2),
                        catalog: &*(cat_addr as *const CatalogProjectionView<32>),
                        locale_bytes: &*(loc_addr as *const [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]),
                        surface: core::slice::from_raw_parts_mut(surf_ptr, surf_len),
                    },
                    f,
                ),
            }
        };
        match bound {
            BoundProjection::Ring1(r, f) => f(r),
            BoundProjection::Ring2(r, f) => f(r),
        }
    }
}

/// Validated Ring 1 (`SYSD.ELF`, `CR3 #1`) zero-copy SHM portal handle.
pub struct Ring1PortalView {
    inner: PortalInner,
}

impl Ring1PortalView {
    /// Validate and bind to the Ring 1 SHM portal mapping at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    /// Attach Ring 1-only `BlkDrvPortalV2` SHM VA (`KERN_DRV_BLK_SHM_VA`).
    pub fn attach_blkdrv_shm(&mut self, blkdrv_va: u64) -> Result<(), KernelErrorCode> {
        if blkdrv_va == 0
            || !blkdrv_va.is_multiple_of(4096)
            || blkdrv_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.blkdrv_va = blkdrv_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeaderV2 {
        &self.inner.header
    }

    /// Project Ring 1-accessible SHM domains (`A:RO, B:RW, C1:RO, C2:RW, C3:RO, D:RW, E:RW`).
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring1PortalRegions<'_>) -> R) -> R {
        self.inner
            .dispatch_projected(PortalClosure::Ring1::<_, fn(Ring2PortalRegions<'_>) -> R>(
                f,
            ))
    }

    /// Zero-syscall Domain A seqlock status read.
    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    /// Stage up to 48 dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRectV2], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    /// Stage up to 48 band-relative dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRectV2],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    /// Zero-syscall lock-free SPSC pop from Ring 0 -> Ring 1 Domain B `UpcallRing`.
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

    /// Zero-syscall SPSC consumer pop from `InputRing` (Page 2 RO prod + Page 3 RW cons).
    pub fn poll_key_event(&mut self) -> Option<KeyEventV2> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }
}

/// Validated Ring 2 (`CONSOLE.ELF`, `CR3 #2`) zero-copy SHM portal handle.
pub struct Ring2PortalView {
    inner: PortalInner,
}

impl Ring2PortalView {
    /// Validate and bind to the Ring 2 SHM portal mapping at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeaderV2 {
        &self.inner.header
    }

    /// Project Ring 2-accessible SHM domains (`A:RO, C1:RO, C2:RW, C3:RW, D:RO, E:RW`; Domain B absent).
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring2PortalRegions<'_>) -> R) -> R {
        self.inner
            .dispatch_projected(PortalClosure::Ring2::<fn(Ring1PortalRegions<'_>) -> R, _>(
                f,
            ))
    }

    /// Zero-syscall Domain A seqlock status read for the pinned engineering status bar.
    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    /// Stage up to 48 dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRectV2], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    /// Stage up to 48 band-relative dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRectV2],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    /// Zero-syscall SPSC consumer pop from `InputRing` (Page 2 RO prod + Page 3 RW cons).
    pub fn poll_key_event(&mut self) -> Option<KeyEventV2> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }

    /// Zero-syscall SPSC consumer pop from `PointerRing` (Page 2 RO prod + Page 3 RW cons).
    pub fn poll_pointer_event(&mut self) -> Option<PointerEventV2> {
        let mask = (KERN_CONSOLE_SHM_POINTER_SLOTS as u32) - 1;
        self.with_regions(|r| pop_spsc_ring(r.ptr_prod, r.ptr_cons, r.ptr_slots, mask))
    }
}

#[inline]
fn pop_spsc_ring<T: Copy>(prod: &AtomicU32, cons: &AtomicU32, slots: &[T], mask: u32) -> Option<T> {
    let tail = cons.load(Ordering::Relaxed);
    let head = prod.load(Ordering::Acquire);
    if tail == head {
        return None;
    }
    let slot_idx = (tail & mask) as usize;
    let ev = slots.get(slot_idx).copied()?;
    cons.store(tail.wrapping_add(1), Ordering::Release);
    Some(ev)
}
