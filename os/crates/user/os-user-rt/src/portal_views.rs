//! Safe Ring 1 & Ring 2 typed SHM portal accessors (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::clock_abi::AuthoritativeClockSnapshot;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::KERN_CONSOLE_SHM_POINTER_SLOTS;
#[cfg(feature = "ring1-broker")]
use os_abi::constants::{
    KERN_CONSOLE_SHM_UPCALL_SLOTS, KERN_RING1_CLIENT_PORTAL_BASE_VA,
    KERN_RING1_CLIENT_PORTAL_STRIDE,
};
use os_abi::daemon_portal::{DaemonCallFrame, DaemonReplyFrame};
#[cfg(feature = "ring1-broker")]
use os_abi::device_abi::{BusKind, DeviceDesc};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
#[cfg(feature = "ring1-broker")]
use os_abi::firmware_abi::FirmwareNodeDesc;
use os_abi::input_abi::KeyEvent;
use os_abi::pointer_abi::PointerEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::proc_snapshot::ProcessTableView;
#[cfg(feature = "ring1-broker")]
use os_abi::proc_snapshot_ext::{ProcessTableView16, read_consistent_into_16};
#[cfg(feature = "ring1-broker")]
use os_abi::rescue_diag::RescueDiagnosticRecord;
#[cfg(feature = "ring1-broker")]
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_abi::storage_fs_abi::StorageWatchEvent;
#[cfg(feature = "ring1-broker")]
use os_abi::upcall_abi::KernelUpcallEvent;

#[cfg(feature = "ring1-broker")]
use crate::portal::{DaemonClientRegions, Ring1PortalRegions};
use crate::portal::{
    DaemonServerRegions, PortalInner, PortalMode, ProjectedPortal, Ring2PortalRegions,
};

/// Validated Ring 1 (`SYSD.ELF`, `CR3 #1`) zero-copy SHM portal handle.
#[cfg(feature = "ring1-broker")]
pub struct Ring1PortalView {
    inner: PortalInner,
}

#[cfg(feature = "ring1-broker")]
impl Ring1PortalView {
    /// Validate and bind to the Ring 1 SHM portal mapping at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    /// Attach Ring 1-only `BlkDrvPortal` SHM VA (`KERN_DRV_BLK_SHM_VA`).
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

    /// Attach Ring 1 exclusive 256 KiB `TrustedOverlaySurface` (`KERN_RING1_TRUSTED_OVERLAY_VA`).
    pub fn attach_trusted_overlay(&mut self, overlay_va: u64) -> Result<(), KernelErrorCode> {
        if overlay_va == 0
            || !overlay_va.is_multiple_of(4096)
            || overlay_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.trusted_overlay_va = overlay_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeader {
        &self.inner.header
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring1PortalRegions<'_>) -> R) -> R {
        if let ProjectedPortal::Ring1(r) = self.inner.project(PortalMode::Ring1) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn read_runtime_telemetry(&mut self) -> Option<KernelRuntimeTelemetrySnapshot> {
        self.with_regions(|r| r.runtime_telem.read_consistent())
    }

    pub fn read_process_table(&mut self) -> Option<ProcessTableView> {
        self.with_regions(|r| r.proc_table.read_consistent())
    }

    pub fn read_process_table_16(&mut self) -> Option<ProcessTableView16> {
        self.with_regions(|r| {
            let mut view = ProcessTableView16::EMPTY;
            read_consistent_into_16(r.proc_table, r.proc_table_ext, &mut view).then_some(view)
        })
    }

    pub fn read_rescue_diagnostics(&mut self, out: &mut [RescueDiagnosticRecord]) -> usize {
        self.with_regions(|r| r.rescue_diag.snapshot_latest(out))
    }

    pub fn read_hw_inventory(
        &mut self,
        bus_filter: Option<BusKind>,
        out: &mut [DeviceDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        self.with_regions(|r| r.hw_inventory.read_consistent(bus_filter, out))
    }

    pub fn read_fw_snapshot(
        &mut self,
        out: &mut [FirmwareNodeDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        self.with_regions(|r| r.fw_snapshot.read_consistent(out))
    }

    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRect], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    /// Stage up to 48 band-relative dirty rectangles in Domain C2 for batched PAT-WC blit.
    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    /// Stage band-relative dirty rects into Ring 1's exclusive `TrustedOverlaySurface` batch.
    pub fn stage_trusted_overlay_band_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            if let Some((batch, _)) = r.trusted_overlay {
                batch.stage_band_rects(rects, band_y_origin, frame_seq)
            } else {
                r.dirty_batch
                    .stage_band_rects(rects, band_y_origin, frame_seq)
            }
        })
    }

    pub fn poll_upcall_event(&mut self) -> Option<KernelUpcallEvent> {
        let mask = (KERN_CONSOLE_SHM_UPCALL_SLOTS as u32) - 1;
        self.with_regions(|r| pop_spsc_ring(r.upcall_prod, r.upcall_cons, r.upcall_slots, mask))
    }

    pub fn poll_key_event(&mut self) -> Option<KeyEvent> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }
}

/// Validated Ring 2 (`CONSOLE.ELF`, `CR3 #2`) zero-copy SHM portal handle.
pub struct Ring2PortalView {
    inner: PortalInner,
}

impl Ring2PortalView {
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_user_va(portal_va)?,
        })
    }

    /// Attach Ring 0-mapped 96 KiB read-only shared A8 glyph atlas window (`KERN_ASSET_FONT_RO_VA`).
    pub fn attach_shared_font_atlas_ro(&mut self, atlas_va: u64) -> Result<(), KernelErrorCode> {
        if atlas_va == 0
            || !atlas_va.is_multiple_of(4096)
            || atlas_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inner.shared_font_va = atlas_va as usize;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeader {
        &self.inner.header
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(Ring2PortalRegions<'_>) -> R) -> R {
        if let ProjectedPortal::Ring2(r) = self.inner.project(PortalMode::Ring2) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn stage_dirty_rects(&mut self, rects: &[DirtyRect], frame_seq: u64) -> u16 {
        self.with_regions(|r| r.dirty_batch.stage_rects(rects, frame_seq))
    }

    pub fn stage_band_dirty_rects(
        &mut self,
        rects: &[DirtyRect],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        self.with_regions(|r| {
            r.dirty_batch
                .stage_band_rects(rects, band_y_origin, frame_seq)
        })
    }

    pub fn poll_key_event(&mut self) -> Option<KeyEvent> {
        let mask = u32::from(self.inner.header.input_ring_slots) - 1;
        self.with_regions(|r| pop_spsc_ring(r.input_prod, r.input_cons, r.input_slots, mask))
    }

    pub fn poll_pointer_event(&mut self) -> Option<PointerEvent> {
        let mask = (KERN_CONSOLE_SHM_POINTER_SLOTS as u32) - 1;
        self.with_regions(|r| pop_spsc_ring(r.ptr_prod, r.ptr_cons, r.ptr_slots, mask))
    }

    pub fn poll_storage_watch(
        &mut self,
        last_seq: &mut u32,
        out: &mut [StorageWatchEvent],
    ) -> (usize, u32) {
        self.with_regions(|r| r.storage_watch.drain_since(last_seq, out))
    }
}

/// Validated isolated `SystemDaemon` (`LOGD`/`STORAGED`/`COMPD`) 4-page headless portal handle.
pub struct DaemonPortalServerView {
    inner: PortalInner,
}

impl DaemonPortalServerView {
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_daemon_va(portal_va)?,
        })
    }

    /// Attach `FONTD.ELF`-exclusive 96 KiB writable shared A8 glyph atlas window (`KERN_ASSET_FONT_RO_VA`)
    /// iff Domain A Page 0 confirms Ring 0 mapped the shared RO/RW atlas pages.
    pub fn attach_shared_font_atlas_rw_if_mapped(
        &mut self,
        atlas_va: u64,
    ) -> Result<bool, KernelErrorCode> {
        if atlas_va == 0
            || !atlas_va.is_multiple_of(4096)
            || atlas_va as usize == self.inner.base_va
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let mapped = match self.inner.project(PortalMode::ReadHeader) {
            ProjectedPortal::Header(hdr) => {
                (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO)
                    != 0
            }
            _ => false,
        };
        if mapped {
            self.inner.shared_font_va = atlas_va as usize;
        }
        Ok(mapped)
    }

    /// Attach isolated `STORAGED.ELF`-only `BlkDrvPortal` SHM VA (`KERN_DRV_BLK_SHM_VA`) after Ring 0 transfer.
    #[cfg(feature = "daemon-blk-client")]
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

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(DaemonServerRegions<'_>) -> R) -> R {
        if let ProjectedPortal::DaemonServer(r) = self.inner.project(PortalMode::DaemonServer) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn read_fast_status(&mut self) -> Option<KernelFastStatusSnapshot> {
        self.with_regions(|r| r.fast_status.read_consistent())
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_clock_snapshot(&mut self) -> AuthoritativeClockSnapshot {
        self.with_regions(|r| r.clock_state.read_consistent())
            .unwrap_or_else(AuthoritativeClockSnapshot::fallback)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn monotonic_us(&mut self) -> u64 {
        let now = crate::syscall::user_monotonic_ticks();
        self.read_clock_snapshot().monotonic_us(now)
    }

    pub fn read_call(&mut self) -> DaemonCallFrame {
        self.with_regions(|r| *r.call)
    }

    pub fn write_reply(&mut self, reply: DaemonReplyFrame) {
        self.with_regions(|r| *r.reply = reply);
    }
}

/// Ring 1 `SYSD` client handle targeting a dynamically spawned `SystemDaemon`'s 4-page portal alias.
#[cfg(feature = "ring1-broker")]
pub struct DaemonPortalClientView {
    inner: PortalInner,
}

#[cfg(feature = "ring1-broker")]
impl DaemonPortalClientView {
    pub fn from_va(alias_va: u64) -> Result<Self, KernelErrorCode> {
        Ok(Self {
            inner: PortalInner::from_daemon_va(alias_va)?,
        })
    }

    pub fn from_slot_idx(slot_idx: usize) -> Result<Self, KernelErrorCode> {
        if slot_idx == 0 || slot_idx >= 16 {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let va = KERN_RING1_CLIENT_PORTAL_BASE_VA
            .wrapping_add((slot_idx as u64).wrapping_mul(KERN_RING1_CLIENT_PORTAL_STRIDE));
        Self::from_va(va)
    }

    #[inline(always)]
    pub fn with_regions<R>(&mut self, f: impl FnOnce(DaemonClientRegions<'_>) -> R) -> R {
        if let ProjectedPortal::DaemonClient(r) = self.inner.project(PortalMode::DaemonClient) {
            return f(r);
        }
        loop {
            core::hint::spin_loop();
        }
    }

    pub fn write_call(&mut self, call: DaemonCallFrame) {
        self.with_regions(|r| *r.call = call);
    }

    pub fn read_reply(&mut self) -> DaemonReplyFrame {
        self.with_regions(|r| *r.reply)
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
