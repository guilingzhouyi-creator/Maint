//! Zero-VRAM-readback 64-bit streaming Write-Combining dirty-rectangle framebuffer blitter.

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;

/// Pure safe slice dirty-rectangle copy with optional band Y origin (0 reads from dst).
// ALLOW_REASON: host-testable band-blit mirror accepts scalar geometry without wrapper structs.
#[allow(clippy::too_many_arguments)]
pub fn blit_dirty_rect_band_slice(
    dst_pixels: &mut [u32],
    dst_stride_px: usize,
    src_pixels: &[u32],
    src_stride_px: usize,
    width_px: usize,
    height_px: usize,
    band_y_origin: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    let clipped = rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: width_px as u16,
        height: height_px as u16,
    });
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    if ry < band_y_origin {
        return Err(KernelErrorCode::Overrun);
    }
    if rx == 0 && rw == dst_stride_px && dst_stride_px == src_stride_px {
        let total = rw.checked_mul(rh).ok_or(KernelErrorCode::InvalidLength)?;
        let src_off = (ry - band_y_origin)
            .checked_mul(src_stride_px)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst_off = ry
            .checked_mul(dst_stride_px)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let src_span = src_pixels
            .get(src_off..src_off + total)
            .ok_or(KernelErrorCode::Overrun)?;
        let dst_span = dst_pixels
            .get_mut(dst_off..dst_off + total)
            .ok_or(KernelErrorCode::Overrun)?;
        dst_span.copy_from_slice(src_span);
        return Ok(total);
    }
    let mut pixels_written = 0usize;
    for row in 0..rh {
        let y = ry + row;
        let src_y = y - band_y_origin;
        let src_off = src_y
            .checked_mul(src_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst_off = y
            .checked_mul(dst_stride_px)
            .and_then(|v| v.checked_add(rx))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let src_row = src_pixels
            .get(src_off..src_off + rw)
            .ok_or(KernelErrorCode::Overrun)?;
        let dst_row = dst_pixels
            .get_mut(dst_off..dst_off + rw)
            .ok_or(KernelErrorCode::Overrun)?;
        dst_row.copy_from_slice(src_row);
        pixels_written += rw;
    }
    Ok(pixels_written)
}

/// Pure safe slice dirty-rectangle copy (used by host tests & shadow-to-shadow blits; 0 reads from dst).
pub fn blit_dirty_rect_slice(
    dst_pixels: &mut [u32],
    dst_stride_px: usize,
    src_pixels: &[u32],
    src_stride_px: usize,
    width_px: usize,
    height_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    blit_dirty_rect_band_slice(
        dst_pixels,
        dst_stride_px,
        src_pixels,
        src_stride_px,
        width_px,
        height_px,
        0,
        rect,
    )
}

/// Target linear framebuffer geometry for PAT-WC dirty-rectangle blitting.
#[derive(Debug, Clone, Copy)]
pub struct WcBlitTarget {
    pub dst_fb_va: u64,
    pub dst_len_bytes: usize,
    pub dst_stride_px: usize,
    pub width_px: usize,
    pub height_px: usize,
    pub band_y_origin: usize,
    /// Screen-space `(x, y)` origin of the client's local surface (`(0, 0)` for full-screen).
    pub src_origin_x: usize,
    pub src_origin_y: usize,
}

/// Drain x86_64 Write-Combining store buffers cleanly to VRAM (`sfence`).
/// Call once at the end of a batched [`blit_dirty_rect_wc_nofence`] frame commit.
#[inline]
pub fn flush_wc_write_buffers() {
    #[cfg(target_os = "none")]
    // SAFETY: `sfence` drains x86_64 Write-Combining store buffers with no memory/flag side effects.
    unsafe {
        core::arch::asm!("sfence", options(nomem, nostack, preserves_flags));
    }
}

/// Streaming Write-Combining dirty-rectangle blit into a PAT-WC mapped VRAM linear framebuffer
/// **without** issuing a per-rectangle `sfence`. Callers batching multiple rects MUST call
/// [`flush_wc_write_buffers`] once after the final rectangle.
///
/// # Safety
/// Caller guarantees `[target.dst_fb_va, target.dst_fb_va + target.dst_len_bytes)` is a mapped,
/// 4-byte-aligned writable linear framebuffer belonging exclusively to the display surface.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cfg_attr(target_os = "none", inline(never))]
// SAFETY: Caller guarantees `target` addresses a mapped writable PAT-WC linear framebuffer.
pub unsafe fn blit_dirty_rect_wc_nofence(
    target: &WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    let WcBlitTarget {
        dst_fb_va,
        dst_len_bytes,
        dst_stride_px,
        width_px,
        height_px,
        band_y_origin,
        src_origin_x,
        src_origin_y,
    } = *target;
    if dst_fb_va == 0 || !dst_fb_va.is_multiple_of(4) || dst_len_bytes < 4 {
        return Err(KernelErrorCode::InvalidField);
    }
    let clipped = rect.intersect(DirtyRect {
        x: 0,
        y: 0,
        width: width_px as u16,
        height: height_px as u16,
    });
    if clipped.is_empty() {
        return Ok(0);
    }
    let rx = usize::from(clipped.x);
    let ry = usize::from(clipped.y);
    let rw = usize::from(clipped.width);
    let rh = usize::from(clipped.height);
    let src_y_base = src_origin_y.saturating_add(band_y_origin);
    if rx < src_origin_x || ry < src_y_base {
        return Err(KernelErrorCode::Overrun);
    }
    let src_x = rx - src_origin_x;
    let src_y0 = ry - src_y_base;
    let Some(last_dst) = (ry + rh - 1)
        .checked_mul(dst_stride_px)
        .and_then(|v| v.checked_add(rx + rw))
    else {
        return Err(KernelErrorCode::Overrun);
    };
    let Some(last_src) = (src_y0 + rh - 1)
        .checked_mul(src_stride_px)
        .and_then(|v| v.checked_add(src_x + rw))
    else {
        return Err(KernelErrorCode::Overrun);
    };
    if last_dst > (dst_len_bytes >> 2) || last_src > src_pixels.len() {
        return Err(KernelErrorCode::Overrun);
    }
    let (rows, row_px) =
        if rx == 0 && src_x == 0 && rw == dst_stride_px && dst_stride_px == src_stride_px {
            (1usize, rw * rh)
        } else {
            (rh, rw)
        };
    let mut src_off = src_y0 * src_stride_px + src_x;
    let mut dst_off = ry * dst_stride_px + rx;
    for _ in 0..rows {
        // SAFETY: Endpoint bounds for row `rh - 1` were checked above; every row
        // (or single contiguous full-width span) is in-bounds and disjoint WB -> PAT-WC.
        unsafe {
            #[cfg(target_os = "none")]
            {
                let mut sp = src_pixels.as_ptr().add(src_off);
                let mut dp = (dst_fb_va as *mut u32).add(dst_off);
                let qwords = row_px >> 1;
                if qwords != 0 {
                    core::arch::asm!(
                        "rep movsq",
                        inout("rsi") sp,
                        inout("rdi") dp,
                        inout("rcx") qwords => _,
                        options(nostack, preserves_flags)
                    );
                }
                if (row_px & 1) != 0 {
                    core::ptr::write_volatile(dp, *sp);
                }
            }
            #[cfg(not(target_os = "none"))]
            core::ptr::copy_nonoverlapping(
                src_pixels.as_ptr().add(src_off),
                (dst_fb_va as *mut u32).add(dst_off),
                row_px,
            );
        }
        src_off += src_stride_px;
        dst_off += dst_stride_px;
    }
    Ok(rw * rh)
}

/// Streaming Write-Combining dirty-rectangle blit into a PAT-WC mapped VRAM linear framebuffer.
/// Performs **zero VRAM reads** and issues a trailing `sfence` to flush WC fill buffers.
///
/// # Safety
/// Caller guarantees `[target.dst_fb_va, target.dst_fb_va + target.dst_len_bytes)` is a mapped,
/// 4-byte-aligned writable linear framebuffer belonging exclusively to the display surface.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `target` addresses a mapped writable PAT-WC linear framebuffer.
pub unsafe fn blit_dirty_rect_wc(
    target: WcBlitTarget,
    src_pixels: &[u32],
    src_stride_px: usize,
    rect: DirtyRect,
) -> Result<usize, KernelErrorCode> {
    // SAFETY: Forwarded from caller's identical framebuffer mapping precondition.
    let copied = unsafe { blit_dirty_rect_wc_nofence(&target, src_pixels, src_stride_px, rect)? };
    flush_wc_write_buffers();
    Ok(copied)
}

// ── Consolidated Submodule: `ps2_port` ─────────────────────────────────────
/// Non-blocking bounded i8042 PS/2 keyboard & AUX mouse reader (`0` blocking busy-wait).
pub mod ps2_port {
    #[cfg(target_os = "none")]
    use crate::cpu::msr::{X86_PORT_PS2_DATA, X86_PORT_PS2_STATUS};

    const PS2_STATUS_OBF: u8 = 1 << 0;
    const PS2_STATUS_IBF: u8 = 1 << 1;
    const PS2_STATUS_AUX_DATA: u8 = 1 << 5;

    /// Raw i8042 byte tagged by controller source (prevents AUX mouse bytes from stalling port `0x60`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Ps2PortByte {
        Keyboard(u8),
        AuxMouse(u8),
    }

    /// Bounded single-instruction i8042 port I/O restricted strictly to status/command (`0x64`)
    /// or data (`0x60`) ports (`is_cmd == true` -> `0x64`, `false` -> `0x60`).
    #[must_use]
    pub fn ps2_io_port(is_cmd: bool, write_val: Option<u8>) -> u8 {
        #[cfg(target_os = "none")]
        {
            let port = if is_cmd {
                X86_PORT_PS2_STATUS
            } else {
                X86_PORT_PS2_DATA
            };
            // SAFETY: `port` is statically restricted to i8042 `0x64` or `0x60` at CPL0.
            unsafe {
                if let Some(val) = write_val {
                    core::arch::asm!(
                        "out dx, al",
                        in("dx") port,
                        in("al") val,
                        options(nomem, nostack, preserves_flags)
                    );
                    0
                } else {
                    let out: u8;
                    core::arch::asm!(
                        "in al, dx",
                        in("dx") port,
                        out("al") out,
                        options(nomem, nostack, preserves_flags)
                    );
                    out
                }
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (is_cmd, write_val);
            0
        }
    }

    /// Poll one raw PS/2 byte (keyboard or AUX mouse) without blocking.
    #[must_use]
    pub fn try_read_ps2_byte() -> Option<Ps2PortByte> {
        #[cfg(target_os = "none")]
        {
            let status = ps2_io_port(true, None);
            if (status & PS2_STATUS_OBF) == 0 {
                return None;
            }
            let data = ps2_io_port(false, None);
            Some(if (status & PS2_STATUS_AUX_DATA) != 0 {
                Ps2PortByte::AuxMouse(data)
            } else {
                Ps2PortByte::Keyboard(data)
            })
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (PS2_STATUS_OBF, PS2_STATUS_IBF, PS2_STATUS_AUX_DATA);
            None
        }
    }

    /// Poll one raw PS/2 keyboard scancode byte without blocking.
    #[must_use]
    pub fn try_read_ps2_scancode() -> Option<u8> {
        match try_read_ps2_byte() {
            Some(Ps2PortByte::Keyboard(sc)) => Some(sc),
            _ => None,
        }
    }

    #[cfg(target_os = "none")]
    #[cold]
    fn ps2_io_wait(is_cmd: bool, write_val: Option<u8>) -> u8 {
        let (mask, want) = if write_val.is_some() {
            (PS2_STATUS_IBF, 0)
        } else {
            (
                PS2_STATUS_OBF | PS2_STATUS_AUX_DATA,
                PS2_STATUS_OBF | PS2_STATUS_AUX_DATA,
            )
        };
        for _ in 0..256u16 {
            if (ps2_io_port(true, None) & mask) == want {
                let reply = ps2_io_port(is_cmd, write_val);
                return if write_val.is_some() { 1 } else { reply };
            }
        }
        0
    }

    #[cfg(target_os = "none")]
    #[cold]
    fn send_ps2_aux(val: u8) -> u8 {
        if ps2_io_wait(true, Some(0xD4)) == 0 || ps2_io_wait(false, Some(val)) == 0 {
            return 0;
        }
        ps2_io_wait(false, None)
    }

    /// Bounded non-blocking i8042 AUX mouse + IntelliMouse scroll-wheel (ID=3/4) enable probe.
    /// Returns `true` when 4-byte wheel packets are active, `false` for 3-byte fallback or absent AUX.
    #[cold]
    #[must_use]
    pub fn init_ps2_intellimouse_nonblocking() -> bool {
        #[cfg(target_os = "none")]
        {
            static SEQ: [u8; 10] = [0xF3, 200, 0xF3, 100, 0xF3, 80, 0xF2, 0xF3, 200, 0xF4];
            let mut has_wheel = false;
            if ps2_io_wait(true, Some(0xA8)) != 0 {
                let mut i = 0usize;
                while i < SEQ.len() {
                    let ack = send_ps2_aux(SEQ[i]);
                    if i == 6 && ack == 0xFA {
                        let id = ps2_io_wait(false, None);
                        has_wheel = id == 3 || id == 4;
                    }
                    i += 1;
                }
            }
            has_wheel
        }
        #[cfg(not(target_os = "none"))]
        {
            false
        }
    }
}

// ── Consolidated Submodule: `user_vspace` ─────────────────────────────────────
/// Ultra-compact zero-copy dynamic CPL3 user VSpace builder & Ring 1 window unmapper.
pub mod user_vspace {
    use os_abi::arch_port::{FrameId, PagePerms};
    use os_abi::boot_image_catalog::BootImageEntry;
    use os_abi::constants::{
        ABI_PAGE_BYTES_U64, KERN_DRV_GPU_SHM_VA, KERN_DRV_INPUT_SHM_VA, KERN_PAGE_PERM_DEVICE,
        KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, KERN_USER_CONSOLE_SHM_VA,
    };
    use os_abi::error::KernelErrorCode;

    use crate::paging::{copy_kernel_upper_half_pml4, map_page_4k_dyn, unmap_page_4k};

    const RO: u8 = KERN_PAGE_PERM_READ;
    const RX: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC;
    const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

    /// Compact `(start_pg, count_or_0_for_surf, r2_perms_or_0, r1_perms)` portal layout tables.
    const PORTAL_MAP: [(u8, u8, u8, u8); 7] = [
        (0, 1, RO, RO),
        (1, 1, 0, RW),
        (2, 1, RO, RO),
        (3, 1, RW, RW),
        (4, 1, RW, RO),
        (5, 11, RO, RW),
        (16, 0, RW, 0),
    ];
    const DAEMON_MAP: [(u8, u8, u8, u8); 4] = [
        (0, 1, RO, RO),
        (1, 1, RO, RW),
        (2, 1, RW, RO),
        (3, 1, RW, RW),
    ];
    const DRIVER_INPUT_MAP: [(u8, u8, u8, u8); 1] = [(0, 1, RW, 0)];

    #[cold]
    pub fn map_run_fn(
        hhdm_pml4: &[u64; 2],
        va: u64,
        phys: u64,
        pages_and_perms: u32,
        alloc: fn() -> Result<FrameId, KernelErrorCode>,
    ) -> bool {
        let pages = (pages_and_perms & 0xFFFF) as usize;
        let perms = PagePerms(((pages_and_perms >> 16) & 0xFF) as u8);
        let allow_mmio = (perms.bits() & KERN_PAGE_PERM_DEVICE) != 0;
        let mut f_alloc = alloc;
        let mut pg = 0usize;
        while pg < pages {
            let off = (pg as u64) << 12;
            let f = if phys != 0 {
                FrameId(phys + off)
            } else {
                let Ok(a) = alloc() else { return false };
                a
            };
            if map_page_4k_dyn(
                hhdm_pml4[0],
                hhdm_pml4[1],
                va + off,
                f,
                perms,
                allow_mmio,
                &mut f_alloc,
            )
            .is_err()
            {
                return false;
            }
            pg += 1;
        }
        true
    }

    #[cold]
    #[inline(never)]
    pub fn map_run(
        hhdm_pml4: &[u64; 2],
        va: u64,
        phys: u64,
        pages_and_perms: u32,
        alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    ) -> Result<(), KernelErrorCode> {
        let pages = (pages_and_perms & 0xFFFF) as usize;
        let perms = PagePerms(((pages_and_perms >> 16) & 0xFF) as u8);
        let allow_mmio = (perms.bits() & KERN_PAGE_PERM_DEVICE) != 0;
        let mut pg = 0usize;
        while pg < pages {
            let off = (pg as u64) << 12;
            let f = if phys != 0 {
                FrameId(phys + off)
            } else {
                alloc()?
            };
            map_page_4k_dyn(
                hhdm_pml4[0],
                hhdm_pml4[1],
                va + off,
                f,
                perms,
                allow_mmio,
                alloc,
            )?;
            pg += 1;
        }
        Ok(())
    }

    /// Explicit portal mapping layout selector (replaces fragile `priv_pages == 3` heuristics).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PortalMapLayout {
        /// Ring 2 GUI client portal (`>= 14` private pages + 2 Domain A/B header pages).
        GuiClient = 0,
        /// Headless Ring 1 `SystemDaemon` 4-page (`GDM1`, 1 Domain A + 3 private) portal.
        HeadlessDaemon = 1,
        /// Isolated CPL3 `DriverHost` (`INPUTDRV.ELF`, 1 private `InputDrvPortal` page).
        DriverInput = 2,
        /// Isolated CPL3 `DriverHost` (`GPUDRV.ELF`, 1 private `GpuDrvPortal` page).
        DriverGpu = 3,
    }

    /// Zero-overhead typed private portal specification packing `(layout, priv_pages)` into one register.
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PortalPrivSpec(usize);

    impl PortalPrivSpec {
        const LAYOUT_SHIFT: u32 = 30;
        const PAGES_MASK: usize = (1usize << Self::LAYOUT_SHIFT) - 1;

        /// Build a typed Ring 2 GUI client portal specification (`priv_pages >= 14`).
        #[inline(always)]
        #[must_use]
        pub const fn gui_client(priv_pages: usize) -> Self {
            Self(priv_pages & Self::PAGES_MASK)
        }

        /// Build a typed headless Ring 1 `SystemDaemon` (`GDM1`, 3 private + 1 Domain A) specification.
        #[inline(always)]
        #[must_use]
        pub const fn headless_daemon(priv_pages: usize) -> Self {
            Self(
                (priv_pages & Self::PAGES_MASK)
                    | ((PortalMapLayout::HeadlessDaemon as usize) << Self::LAYOUT_SHIFT),
            )
        }

        /// Build a typed isolated `INPUTDRV.ELF` 1-page `InputDrvPortal` specification.
        #[inline(always)]
        #[must_use]
        pub const fn driver_input() -> Self {
            Self(1usize | ((PortalMapLayout::DriverInput as usize) << Self::LAYOUT_SHIFT))
        }

        /// Build a typed isolated `GPUDRV.ELF` 1-page `GpuDrvPortal` specification.
        #[inline(always)]
        #[must_use]
        pub const fn driver_gpu() -> Self {
            Self(1usize | ((PortalMapLayout::DriverGpu as usize) << Self::LAYOUT_SHIFT))
        }

        #[inline(always)]
        #[must_use]
        pub const fn layout(self) -> PortalMapLayout {
            match self.0 >> Self::LAYOUT_SHIFT {
                1 => PortalMapLayout::HeadlessDaemon,
                2 => PortalMapLayout::DriverInput,
                3 => PortalMapLayout::DriverGpu,
                _ => PortalMapLayout::GuiClient,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn raw(self) -> usize {
            self.0
        }

        #[inline(always)]
        #[must_use]
        pub const fn priv_pages(self) -> usize {
            self.0 & Self::PAGES_MASK
        }
    }

    /// Compact bare-metal core of [`spawn_user_image_vspace`] (4 register args, returns `pml4` or `0`).
    /// `cfg = [hhdm, kernel_pml4, sysd_pml4, domain_a_phys, priv_phys, priv_spec.raw() as u64, r1_va]`.
    #[cold]
    #[inline(never)]
    pub fn spawn_user_image_vspace_raw(
        cfg: &[u64; 7],
        e: &BootImageEntry,
        child_alloc: fn() -> Result<FrameId, KernelErrorCode>,
        sysd_pt_alloc: fn() -> Result<FrameId, KernelErrorCode>,
    ) -> u64 {
        let [
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_phys,
            raw_spec,
            r1_va,
        ] = *cfg;
        let priv_spec = PortalPrivSpec(raw_spec as usize);
        let layout = priv_spec.layout();
        let priv_pages = priv_spec.priv_pages();
        let ok_pages = match layout {
            PortalMapLayout::GuiClient => priv_pages >= 14,
            PortalMapLayout::HeadlessDaemon => priv_pages == 3,
            PortalMapLayout::DriverInput | PortalMapLayout::DriverGpu => priv_pages == 1,
        };
        if e.ro_pages == 0 || e.rx_pages == 0 || e.stack_pages == 0 || !ok_pages {
            return 0;
        }
        let Ok(pml4_f) = child_alloc() else {
            return 0;
        };
        let pml4 = pml4_f.0;
        if copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4).is_err() {
            return 0;
        }
        let dst = [hhdm, pml4];
        let r1_dst = [hhdm, sysd_pml4];
        let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
        if !map_run_fn(
            &dst,
            e.ro_vaddr,
            e.ro_phys,
            u32::from(e.ro_pages) | (u32::from(RO) << 16),
            child_alloc,
        ) || !map_run_fn(
            &dst,
            e.rx_vaddr,
            e.rx_phys,
            u32::from(e.rx_pages) | (u32::from(RX) << 16),
            child_alloc,
        ) || !map_run_fn(
            &dst,
            e.rw_vaddr,
            0,
            u32::from(e.rw_pages) | (u32::from(RW) << 16),
            child_alloc,
        ) || !map_run_fn(
            &dst,
            stack_base,
            0,
            u32::from(e.stack_pages) | (u32::from(RW) << 16),
            child_alloc,
        ) {
            return 0;
        }
        let (table, dom_a_pgs, user_shm_va): (&[_], u8, u64) = match layout {
            PortalMapLayout::HeadlessDaemon => (&DAEMON_MAP, 1, KERN_USER_CONSOLE_SHM_VA),
            PortalMapLayout::DriverInput => (&DRIVER_INPUT_MAP, 0, KERN_DRV_INPUT_SHM_VA),
            PortalMapLayout::DriverGpu => (&DRIVER_INPUT_MAP, 0, KERN_DRV_GPU_SHM_VA),
            PortalMapLayout::GuiClient => (&PORTAL_MAP, 2, KERN_USER_CONSOLE_SHM_VA),
        };
        let surf_pages = priv_pages.saturating_sub(14) as u32;
        let mut pi = 0usize;
        while pi < table.len() {
            let (pg0, raw_cnt, r2_p, r1_p) = table[pi];
            let cnt = if raw_cnt == 0 {
                surf_pages
            } else {
                u32::from(raw_cnt)
            };
            let off = u64::from(pg0) << 12;
            let phys = if pg0 < dom_a_pgs {
                domain_a_phys + off
            } else {
                priv_phys + off - (u64::from(dom_a_pgs) << 12)
            };
            if (r2_p != 0
                && !map_run_fn(
                    &dst,
                    user_shm_va + off,
                    phys,
                    cnt | (u32::from(r2_p) << 16),
                    child_alloc,
                ))
                || (sysd_pml4 != 0
                    && r1_va != 0
                    && r1_p != 0
                    && !map_run_fn(
                        &r1_dst,
                        r1_va + off,
                        phys,
                        cnt | (u32::from(r1_p) << 16),
                        sysd_pt_alloc,
                    ))
            {
                return 0;
            }
            pi += 1;
        }
        pml4
    }

    #[cold]
    #[inline(never)]
    fn spawn_user_image_vspace_dyn(
        cfg: &[u64; 7],
        e: &BootImageEntry,
        child_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
        sysd_pt_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    ) -> u64 {
        let [
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_phys,
            raw_spec,
            r1_va,
        ] = *cfg;
        let priv_spec = PortalPrivSpec(raw_spec as usize);
        let layout = priv_spec.layout();
        let priv_pages = priv_spec.priv_pages();
        let ok_pages = match layout {
            PortalMapLayout::GuiClient => priv_pages >= 14,
            PortalMapLayout::HeadlessDaemon => priv_pages == 3,
            PortalMapLayout::DriverInput | PortalMapLayout::DriverGpu => priv_pages == 1,
        };
        if e.ro_pages == 0 || e.rx_pages == 0 || e.stack_pages == 0 || !ok_pages {
            return 0;
        }
        let Ok(pml4_f) = child_alloc() else {
            return 0;
        };
        let pml4 = pml4_f.0;
        if copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4).is_err() {
            return 0;
        }
        let dst = [hhdm, pml4];
        let r1_dst = [hhdm, sysd_pml4];
        let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
        if map_run(
            &dst,
            e.ro_vaddr,
            e.ro_phys,
            u32::from(e.ro_pages) | (u32::from(RO) << 16),
            child_alloc,
        )
        .is_err()
            || map_run(
                &dst,
                e.rx_vaddr,
                e.rx_phys,
                u32::from(e.rx_pages) | (u32::from(RX) << 16),
                child_alloc,
            )
            .is_err()
            || map_run(
                &dst,
                e.rw_vaddr,
                0,
                u32::from(e.rw_pages) | (u32::from(RW) << 16),
                child_alloc,
            )
            .is_err()
            || map_run(
                &dst,
                stack_base,
                0,
                u32::from(e.stack_pages) | (u32::from(RW) << 16),
                child_alloc,
            )
            .is_err()
        {
            return 0;
        }
        let (table, dom_a_pgs, user_shm_va): (&[_], u8, u64) = match layout {
            PortalMapLayout::HeadlessDaemon => (&DAEMON_MAP, 1, KERN_USER_CONSOLE_SHM_VA),
            PortalMapLayout::DriverInput => (&DRIVER_INPUT_MAP, 0, KERN_DRV_INPUT_SHM_VA),
            PortalMapLayout::DriverGpu => (&DRIVER_INPUT_MAP, 0, KERN_DRV_GPU_SHM_VA),
            PortalMapLayout::GuiClient => (&PORTAL_MAP, 2, KERN_USER_CONSOLE_SHM_VA),
        };
        let surf_pages = priv_pages.saturating_sub(14) as u32;
        let mut pi = 0usize;
        while pi < table.len() {
            let (pg0, raw_cnt, r2_p, r1_p) = table[pi];
            let cnt = if raw_cnt == 0 {
                surf_pages
            } else {
                u32::from(raw_cnt)
            };
            let off = u64::from(pg0) << 12;
            let phys = if pg0 < dom_a_pgs {
                domain_a_phys + off
            } else {
                priv_phys + off - (u64::from(dom_a_pgs) << 12)
            };
            if (r2_p != 0
                && map_run(
                    &dst,
                    user_shm_va + off,
                    phys,
                    cnt | (u32::from(r2_p) << 16),
                    child_alloc,
                )
                .is_err())
                || (sysd_pml4 != 0
                    && r1_va != 0
                    && r1_p != 0
                    && map_run(
                        &r1_dst,
                        r1_va + off,
                        phys,
                        cnt | (u32::from(r1_p) << 16),
                        sysd_pt_alloc,
                    )
                    .is_err())
            {
                return 0;
            }
            pi += 1;
        }
        pml4
    }

    /// Build an isolated lower-half CPL3 PML4 from a pre-verified [`BootImageEntry`].
    ///
    /// `child_alloc` supplies frames owned by the spawned process (freed on reap), whereas
    /// `sysd_pt_alloc` supplies permanent intermediate page-table frames inside `sysd_pml4`
    /// (NEVER tracked in the child's ledger, eliminating intermediate PT use-after-free on slot reuse).
    #[cold]
    #[inline(never)]
    // ALLOW_REASON: bare-metal zero-heap VSpace builder takes explicit HHDM/template/allocator params.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_user_image_vspace(
        hhdm: u64,
        kernel_pml4: u64,
        sysd_pml4: u64,
        domain_a_phys: u64,
        priv_phys: u64,
        priv_spec: PortalPrivSpec,
        r1_va: u64,
        e: &BootImageEntry,
        child_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
        sysd_pt_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    ) -> Result<(u64, u64), KernelErrorCode> {
        let pml4 = spawn_user_image_vspace_dyn(
            &[
                hhdm,
                kernel_pml4,
                sysd_pml4,
                domain_a_phys,
                priv_phys,
                priv_spec.raw() as u64,
                r1_va,
            ],
            e,
            child_alloc,
            sysd_pt_alloc,
        );
        if pml4 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let stack_top = e
            .stack_guard_va
            .wrapping_add((u64::from(e.stack_pages) + 1) << 12)
            - 16;
        Ok((pml4, stack_top))
    }

    /// Unmap a dynamic Ring 2 client's portal window from `sysd_pml4_phys` prior to Zero-on-Free reclamation.
    #[cold]
    pub fn unmap_ring1_client_portal(hhdm: u64, sysd_pml4: u64, r1_va: u64, total_pages: usize) {
        if hhdm == 0 || sysd_pml4 == 0 || r1_va == 0 {
            return;
        }
        for pg in 0..total_pages {
            let _ = unmap_page_4k(hhdm, sysd_pml4, r1_va + (pg as u64) * ABI_PAGE_BYTES_U64);
        }
    }
}
