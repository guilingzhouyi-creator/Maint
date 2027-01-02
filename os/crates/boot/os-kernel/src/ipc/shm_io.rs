//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

pub use crate::ipc::status_pub::{FastStatusDyn, publish_fast_status};
use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLease, clip_rect_against_lease};
use os_abi::console_shm::{
    ConsoleDirtyBatch, SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF,
    SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, DOMAIN_TIME, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
    KERN_CONSOLE_SHM_MAX_DIRTY_RECTS, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::upcall_abi::KernelUpcallEvent;
use os_arch_x86_64::fb_blit::{WcBlitTarget, flush_wc_write_buffers};

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
#[derive(Clone, Copy)]
pub struct BridgeInitFacts {
    pub fb_desc: Option<&'static BootFramebufferDesc>,
    pub portal_hhdm_va: u64,
    pub multi_cpl3_active: bool,
    pub active_procs: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub pcie_devices_found: u16,
    pub online_cpus: u8,
    pub iommu_units: u8,
    pub acpi_flags: u8,
    pub cpu_sec_flags: u8,
    pub hw_topology_epoch: u32,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
}

/// Compact bare-metal 32-bit CRC32C over raw struct bytes (`#[repr(C)]` no-padding descriptors)
/// using GPR-only compact nibble CRC32C (`0` XMM instructions in Ring 0).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment, clippy::missing_safety_doc)]
#[cold]
#[inline(never)]
// SAFETY: Caller guarantees `ptr` points to a readable `T` with `prefix_len <= size_of::<T>()`.
pub unsafe fn crc32c_raw_prefix(ptr: *const u8, prefix_len: usize) -> u32 {
    // SAFETY: Caller guarantees `[ptr, ptr + prefix_len)` is valid initialized memory.
    os_abi::codec::crc32c_abi(unsafe { core::slice::from_raw_parts(ptr, prefix_len) })
}

/// Verify canonical `#[repr(C)]` ABI header (`magic: u32 @ +0`, `abi_version: u16 @ +4`, `crc32c: u32 @ +crc_off`).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment, clippy::missing_safety_doc)]
#[cold]
#[inline(never)]
// SAFETY: Caller guarantees `[ptr, ptr + crc_off + 4)` is valid initialized header memory.
pub unsafe fn verify_magic_ver_crc(ptr: *const u8, expected_magic: u32, crc_off: usize) -> bool {
    // SAFETY: Header prefix holds `magic: u32` at +0, `abi_version: u16` at +4, and `crc32c: u32` at +crc_off.
    unsafe {
        let magic = core::ptr::read_unaligned(ptr.cast::<u32>());
        let ver = core::ptr::read_unaligned(ptr.add(4).cast::<u16>());
        let stored = core::ptr::read_unaligned(ptr.add(crc_off).cast::<u32>());
        magic == expected_magic
            && ver == os_abi::constants::ABI_VERSION
            && crc32c_raw_prefix(ptr, crc_off) == stored
    }
}

#[inline]
pub const fn compute_attached_domains_mask(f: &BridgeInitFacts) -> u32 {
    let mut m = (1u32 << DOMAIN_CONSOLE)
        | (1u32 << DOMAIN_GOV)
        | (1u32 << DOMAIN_IDL_REGISTRY)
        | (1u32 << DOMAIN_INPUT)
        | (1u32 << DOMAIN_MEMORY)
        | (1u32 << DOMAIN_SCHED)
        | (1u32 << DOMAIN_RESCUE)
        | (1u32 << DOMAIN_TIME);
    if f.active_procs > 0 {
        m |= 1u32 << DOMAIN_PROCMGR;
    }
    if (f.devices_discovered | f.devices_online) > 0 {
        m |= 1u32 << DOMAIN_DEVMGR;
    }
    if f.fw_nodes_verified > 0 {
        m |= 1u32 << DOMAIN_FIRMWARE;
    }
    if f.disks_online > 0 {
        m |= 1u32 << DOMAIN_STORAGE;
    }
    if f.fb_desc.is_some() {
        m |= 1u32 << DOMAIN_COMPOSITOR;
    }
    m
}

/// Blit up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` rects staged at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF`
/// in ONE Ring 0 entry (zero VRAM reads, PAT-WC writes, hardware multi-lease Z-order clipping).
// ALLOW_REASON: bare-metal Ring 0 blit helper passes scalar lease slice and identity without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    trusted_overlay_va: u64,
    hdr: &ConsoleShmPortalHeader,
    fb: &BootFramebufferDesc,
    leases: &[SurfaceLease; 8],
    lease_n: usize,
    caller_pid: u16,
    caller_gen: u32,
    requested_count: u64,
    modal_active: bool,
) -> u64 {
    let (batch_va, src_va, src_len_u32) = if trusted_overlay_va != 0 {
        (
            trusted_overlay_va,
            trusted_overlay_va
                .wrapping_add(os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PIXELS_OFF as u64),
            os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES / 4,
        )
    } else {
        (
            portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF as u64),
            portal_hhdm_va.wrapping_add(u64::from(hdr.surface_offset)),
            (hdr.surface_bytes as usize) / 4,
        )
    };
    let batch_ptr = batch_va as *mut ConsoleDirtyBatch;
    // SAFETY: `batch_va` lies inside validated 4 KiB HHDM SHM/overlay control page (`PTE_USER = 0`).
    let (staged_count, band_y_origin) = unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).count)),
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).band_y_origin)),
        )
    };
    let n = ((requested_count & os_abi::constants::SURFACE_COMMIT_COUNT_MASK) as usize)
        .min(usize::from(staged_count))
        .min(KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
    if n == 0 {
        return 0;
    }
    // SAFETY: HHDM WB-RAM surface validated by `hdr.validate()` or Ring 1 overlay; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let (mut pid_has_lease, mut matched_mask) = (false, 0u8);
    let max_l = lease_n.min(8);
    let mut li = 0usize;
    while li < max_l {
        let l = &leases[li & 7];
        if l.is_active() && l.owner_pid == caller_pid {
            pid_has_lease = true;
            if l.owner_gen == 0 || caller_gen == 0 || l.owner_gen == caller_gen {
                matched_mask |= 1u8 << li;
            }
        }
        li += 1;
    }
    // Stale generation reuse: PID has active leases owned by a newer generation -> fail closed.
    if pid_has_lease && matched_mask == 0 {
        return 0;
    }
    let mut target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: usize::from(band_y_origin),
        src_origin_x: 0,
        src_origin_y: 0,
    };
    let mut total_px = 0u64;
    let mut err = false;
    let mut used_shadow = false;
    let mut strips = [os_abi::display_abi::DirtyRect::default(); 8];
    let stage_only = (requested_count & os_abi::constants::SURFACE_COMMIT_FLAG_STAGE_ONLY) != 0;
    let atomic_present =
        (requested_count & os_abi::constants::SURFACE_COMMIT_FLAG_ATOMIC_PRESENT) != 0;
    let mut i = 0usize;
    while i < n && !err {
        // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
        let raw_rect =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
        let mut m = matched_mask.max(1);
        while m != 0 && !err {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let strip_n = if matched_mask == 0 {
                strips[0] = raw_rect;
                1
            } else {
                let l = &leases[idx & 7];
                let (ox, oy) = if l.is_window_local() {
                    (l.clip_rect.x, l.clip_rect.y)
                } else {
                    (0u16, 0u16)
                };
                target.src_origin_x = usize::from(ox);
                target.src_origin_y = usize::from(oy);
                let mut rect = raw_rect;
                rect.x = rect.x.saturating_add(ox);
                rect.y = rect.y.saturating_add(oy);
                clip_rect_against_lease(l, fb.width as u16, fb.height as u16, rect, &mut strips)
                    .min(strips.len())
            };
            let mut si = 0usize;
            while si < strip_n {
                let (sh, res) = crate::ipc::shadow_scanout::stage_or_blit_rect(
                    &mut target,
                    src_pixels,
                    hdr.fb_stride_pixels as usize,
                    strips[si & 7],
                );
                used_shadow |= sh;
                match res {
                    Ok(px) => total_px = total_px.wrapping_add(px as u64),
                    Err(_) => {
                        err = true;
                        break;
                    }
                }
                si += 1;
            }
        }
        i += 1;
    }
    if !err {
        // SAFETY: Domain C2 Page 3 holds validated `ConsoleDirtyBatch` under HHDM; clear count post-blit.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*batch_ptr).count), 0);
        }
    }
    if used_shadow || (!stage_only && atomic_present) {
        if !err && !stage_only {
            let _ = crate::ipc::shadow_scanout::present_shadow_dirty_to_fb(
                fb,
                atomic_present,
                modal_active || trusted_overlay_va != 0,
            );
        }
    } else if err || total_px > 0 {
        flush_wc_write_buffers();
    }
    if err { u64::MAX } else { total_px }
}

/// Returns `true` iff Ring 1's lock-free `UpcallRing` in Domain B has unconsumed events.
#[inline]
pub fn has_pending_upcalls(portal_hhdm_va: u64) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    // SAFETY: Domain B Page 1 (`4224..`) holds initialized SPSC `UpcallRing` atomics under HHDM.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        prod.load(Ordering::Acquire) != cons.load(Ordering::Relaxed)
    }
}

/// Lock-free SPSC producer push into SHM `UpcallRing` at `KERN_CONSOLE_SHM_UPCALL_RING_OFF`
/// (`Acquire` on consumer tail, volatile slot write, `Release` on producer head).
#[cold]
pub fn push_shm_upcall_event(
    portal_hhdm_va: u64,
    seq: u64,
    kind: u16,
    source_domain_id: u32,
    subject_id: u32,
    detail_code: u32,
    tick: u64,
) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEvent` is 8 B aligned.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        let dropped = &*((base + SHM_UPCALL_RING_DROPPED_OFF) as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        if head.wrapping_sub(cons.load(Ordering::Acquire)) >= cap {
            dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let dst = ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEvent)
            .add((head & (cap - 1)) as usize);
        core::ptr::write_bytes(dst, 0, 1);
        (*dst).magic = os_abi::constants::ABI_UPCALL_EVENT_MAGIC;
        (*dst).abi_version = os_abi::constants::ABI_VERSION;
        (*dst).seq = seq;
        (*dst).kind = kind;
        (*dst).severity = 3;
        (*dst).target_domain_id = u32::from(DOMAIN_GOV);
        (*dst).source_domain_id = source_domain_id;
        (*dst).subject_id = subject_id;
        (*dst).detail_code = detail_code;
        (*dst).tick = tick;
        (*dst).crc32c = crc32c_raw_prefix(
            dst.cast::<u8>(),
            core::mem::offset_of!(KernelUpcallEvent, crc32c),
        );
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

// ── Consolidated Submodule: `rescue_io` ─────────────────────────────────────
/// Bare-metal Ring 0 structured rescue diagnostic ring & COM1 `RESCUE_EVT` emission
/// (`#![cfg(target_os = "none")]`).
pub mod rescue_io {
    #![cfg(target_os = "none")]

    use os_abi::constants::KERN_CONSOLE_SHM_RESCUE_DIAG_OFF;
    use os_abi::gos1::GOS1_MAGIC;
    use os_abi::rescue_diag::{
        RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
        RescueDiagnosticRing, RescueHintCode, RescueLayer,
    };

    use crate::boot::arch_bringup::{boot_gen_full, log_com1, write_uart_bytes, write_uart_port};
    pub use crate::ipc::crash_xray::{pack_r0_dag_meta, record_r0_dag};

    /// Write a decimal (`hex_nibbles == 0`) or fixed-width uppercase hex `val` after `key` on active UART.
    #[cold]
    #[inline(never)]
    pub fn write_com1_u64(key: &[u8], mut val: u64, hex_nibbles: u8) {
        write_uart_bytes(key);
        let mut digits = [0u8; 16];
        let mut n = 0usize;
        if hex_nibbles > 0 {
            let min_n = usize::from(hex_nibbles).min(16);
            while n < min_n {
                let d = (val & 0xF) as u8;
                digits[15 - (n & 15)] = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
                val >>= 4;
                n += 1;
            }
        } else {
            let mut v = val as u32;
            loop {
                digits[15 - (n & 15)] = b'0' + (v % 10) as u8;
                v /= 10;
                n += 1;
                if v == 0 {
                    break;
                }
            }
        }
        if let Some(s) = digits.get(16usize.saturating_sub(n)..) {
            write_uart_bytes(s);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn emit_hex_list(prefix: &str, sep: &[u8], vals: &[u64]) {
        write_uart_bytes(prefix.as_bytes());
        let mut i = 0usize;
        while i < vals.len() {
            write_com1_u64(sep, vals[i], 16);
            i += 1;
        }
        write_uart_bytes(b"\n");
    }

    /// Emit one Castagnoli-CRC32C-framed `GOS1` binary record strictly to COM2 (`0x2F8`).
    /// `meta_hi`: `kind:8 | flags:8<<8 | plen:8<<16 | origin:8<<24 | stream_gen:16<<32` (`rdi >> 8`).
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_gos1_raw(meta_hi: u64, tick_lo: u32, words: &[u64; 5]) -> u64 {
        const _: () = assert!(os_abi::gos1::GOS1_FLAG_ALL == 0x3F);
        let k = meta_hi as u8;
        let body_words = 6usize + usize::from(k != 4);
        if k.wrapping_sub(1) >= 7
            || (meta_hi & 0xFFFF_0000_0000_C000) != 0
            || ((meta_hi >> 16) as u8) != (((body_words - 2) << 3) as u8)
        {
            return u64::MAX;
        }
        let mut raw = [
            u64::from(u32::from_le_bytes(GOS1_MAGIC)) | (meta_hi << 32),
            u64::from(tick_lo)
                | (u64::from((boot_gen_full() as u16) | 1) << 32)
                | ((meta_hi & 0xFFFF_0000_0000) << 16),
            words[0],
            words[1],
            words[2],
            words[3],
            words[4],
            0,
        ];
        let body_len = body_words << 3;
        // SAFETY: `raw` is initialized 64 B little-endian stack buffer (`body_len` is 48 or 56).
        let crc =
            unsafe { crate::ipc::shm_io::crc32c_raw_prefix(raw.as_ptr().cast::<u8>(), body_len) };
        raw[body_words & 7] = u64::from(crc);
        // SAFETY: `body_len + 4` is 52 or 60 bytes within the 64 B `raw` buffer.
        let ok = write_uart_port(true, unsafe {
            core::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), body_len + 4)
        });
        u64::from(!ok)
    }

    /// Pack `(sub, err, pid, slot, sev)` into one `u64` and push to Domain B `KernelDiagRing<16>`.
    #[cold]
    pub fn record_kernel_diag(portal_va: u64, site_hash: u32, packed_meta: u64, detail_u64: u64) {
        if portal_va == 0 {
            return;
        }
        let base = portal_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_DIAG_RING_OFF as u64);
        // SAFETY: Domain B Page 1 (`7552..8128`, R2 UNMAPPED) holds `KernelDiagRing<16>` under HHDM.
        unsafe {
            use core::sync::atomic::{AtomicU32, Ordering};
            let hdr = base as *const AtomicU32;
            let head = (*hdr).load(Ordering::Relaxed);
            if head.wrapping_sub((*hdr.add(1)).load(Ordering::Acquire)) >= 16 {
                (*hdr.add(2)).fetch_add(1, Ordering::Relaxed);
                return;
            }
            let w2 =
                u64::from(site_hash) | (((packed_meta >> 16) & 0xFFFF) << 32) | (packed_meta << 48);
            core::ptr::write(
                ((base + 64) as *mut [u64; 4]).add((head & 15) as usize),
                [0, detail_u64, w2, packed_meta >> 32],
            );
            (*hdr).store(head.wrapping_add(1), Ordering::Release);
        }
    }

    #[inline(always)]
    pub const fn pack_r0_diag(sub: u16, err: u16, pid: u16, slot: u8, sev: u8) -> u64 {
        (sub as u64)
            | ((err as u64) << 16)
            | ((pid as u64) << 32)
            | ((slot as u64) << 48)
            | ((sev as u64) << 56)
    }

    /// Build, commit, and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception),
    /// plus a deterministic `RESCUE_PT` X-Ray line (`cr3 pte`) on `#PF` for AI-agent triage.
    #[cold]
    pub fn publish_cpl3_fault_diag(
        is_driver: bool,
        percpu: &os_arch_x86_64::cpu::PerCpuArea,
        slot_idx: usize,
        frame: &os_arch_x86_64::trap::TrapFrame,
        fault_cr2: u64,
    ) {
        let portal_va = crate::ipc::portal_bridge::portal_hhdm_va();
        if portal_va == 0 {
            return;
        }
        struct FaultProf {
            layer_cls: u16,
            err: u16,
            hint: u16,
            stage: u8,
            flags: u8,
            s_layer: &'static str,
            s_cls: &'static str,
            s_hint: &'static str,
        }
        static PROFILES: [FaultProf; 2] = [
            FaultProf {
                layer_cls: (RescueLayer::Driver as u16)
                    | ((RescueDiagClass::DriverCrash as u16) << 8),
                err: os_abi::KernelErrorCode::InternalCorruption.as_u16(),
                hint: RescueHintCode::RestartDriverSlot as u16,
                stage: 1,
                flags: RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED,
                s_layer: " layer=DR",
                s_cls: " cls=driver_crash",
                s_hint: " hint=restart_driver\n",
            },
            FaultProf {
                layer_cls: (RescueLayer::Ring2 as u16) | ((RescueDiagClass::CpuFault as u16) << 8),
                err: os_abi::KernelErrorCode::InvalidRequest.as_u16(),
                hint: RescueHintCode::InspectFaultAddr as u16,
                stage: 2,
                flags: RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
                s_layer: " layer=R2",
                s_cls: " cls=cpu_fault",
                s_hint: " hint=inspect_fault_addr\n",
            },
        ];
        let prof = &PROFILES[usize::from(!is_driver)];
        let diag_va = portal_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
        // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW.
        let ring = unsafe { &*(diag_va as *const RescueDiagnosticRing) };
        let seq = ring.next_sequence();
        let vals: [u64; 11] = [
            u64::from(seq),
            u64::from(percpu.active_domain_id as u16),
            u64::from(percpu.active_pid),
            u64::from(percpu.active_asid),
            u64::from(prof.err),
            u64::from(prof.stage),
            u64::from(frame.vector as u8),
            slot_idx as u64,
            if frame.vector == 14 && fault_cr2 != 0 {
                fault_cr2
            } else {
                frame.rip
            },
            u64::from(frame.error_code as u32),
            u64::from(prof.flags),
        ];
        let mut words = [
            vals[0] | (u64::from(prof.layer_cls) << 32) | (vals[1] << 48),
            vals[2] | (vals[3] << 16) | (vals[4] << 32) | (vals[6] << 48) | (vals[10] << 56),
            0,
            vals[5] | (vals[9] << 32),
            vals[7],
            vals[8],
            u64::from(prof.hint),
            0,
        ];
        // SAFETY: `[u64; 8]` matches `RescueDiagnosticRecord` (`#[repr(C)]`, 64 B, `crc32c` @ 52).
        let crc = unsafe { crate::ipc::shm_io::crc32c_raw_prefix(words.as_ptr().cast::<u8>(), 52) };
        words[6] |= u64::from(crc) << 32;
        ring.commit_presealed_words(seq, prof.err, u32::from(prof.layer_cls), 0, &words);
        const KEYS_PACKED: &[u8] = b"RESCUE_EVT seq=\0 dom=\0 pid=\0 asid=\0 err=\0 stage=\0 vec=\0 subj=0x\0 addr=0x\0 detail=\0 flags=0x\0";
        // 2-bit width code per field (0->0, 1->8, 2->16): fields 7,10 = 8, field 8 = 16.
        const WIDTH_BITS: u32 = (1 << (7 * 2)) | (2 << (8 * 2)) | (1 << (10 * 2));
        let (mut p, mut off) = (0usize, 0usize);
        while p < 11 {
            if p == 1 {
                log_com1(prof.s_layer);
            } else if p == 4 {
                log_com1(prof.s_cls);
            }
            let start = off;
            while off < KEYS_PACKED.len() && KEYS_PACKED[off] != 0 {
                off += 1;
            }
            let wcode = (WIDTH_BITS >> (p * 2)) & 3;
            if let Some(k) = KEYS_PACKED.get(start..off) {
                write_com1_u64(k, vals[p], (wcode as u8) << 3);
            }
            off += 1;
            p += 1;
        }
        log_com1(prof.s_hint);
        if frame.vector == 14 {
            let hhdm = crate::mm::mem_domain::hhdm_offset();
            let active_pml4 = crate::boot::arch_bringup::read_cr3_phys();
            if hhdm != 0 && active_pml4 != 0 {
                let leaf =
                    crate::ipc::crash_xray::walk_leaf_pte_hhdm(hhdm, active_pml4, fault_cr2, false);
                emit_hex_list("RESCUE_PT", b" 0x", &[active_pml4, leaf]);
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn record_security_violation(dom: u32, pid: u16, op: u32) {
        crate::ipc::portal_bridge::push_domain_upcall(
            os_abi::upcall_abi::KernelUpcallKind::SecurityViolation,
            dom,
            pid,
            op,
        );
    }

    /// Pin a Ring 2 client channel for Ring 1 broker handoff (extracted from `portal_bridge.rs`).
    // ALLOW_REASON: bare-metal helper borrows bridge table directly without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(always)]
    pub(crate) fn pin_client_channel(
        channels: &mut os_tcb::ipc::PinnedChannelTable<16>,
        principal_kind: u8,
        focus_generation: u64,
        broker_realm: os_abi::operation_abi::ProcessRealm,
        client_pid: u16,
        proc_gen: u32,
        session_id: u32,
        rights_mask: u32,
        tier_and_realm: u16,
    ) -> u64 {
        use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV};
        use os_abi::operation_abi::ProcessRealm;
        let client_realm = if (tier_and_realm >> 8) as u8 == ProcessRealm::UserApplication as u8 {
            ProcessRealm::UserApplication
        } else {
            ProcessRealm::UserSession
        };
        let spec = os_tcb::ipc::ChannelPinSpec {
            client_pid,
            client_proc_gen: proc_gen,
            client_domain_id: DOMAIN_CONSOLE,
            client_realm,
            service_domain_id: DOMAIN_GOV,
            session_id: session_id.max(1),
            session_rights_mask: rights_mask,
            session_max_tier: tier_and_realm as u8,
            principal_kind,
            focus_generation,
        };
        channels
            .pin_channel(broker_realm, spec)
            .map_or(u64::MAX, u64::from)
    }

    /// Read and CRC32C-verify the bare-metal `ConsoleShmPortalHeader` at `portal_hhdm_va` directly into `dst`.
    ///
    /// # Safety
    /// Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
    #[allow(clippy::unnecessary_safety_comment)]
    #[cold]
    // SAFETY: Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
    pub unsafe fn read_and_validate_portal_header_into(
        portal_hhdm_va: u64,
        dst: &mut os_abi::compositor_abi::ConsoleShmPortalHeader,
    ) -> bool {
        // SAFETY: `portal_hhdm_va` is HHDM-mapped WB-RAM with a sealed `ConsoleShmPortalHeader` (`crc32c` @ 124).
        let valid = unsafe {
            crate::ipc::shm_io::verify_magic_ver_crc(
                portal_hhdm_va as *const u8,
                os_abi::constants::ABI_CONSOLE_PORTAL_MAGIC,
                core::mem::offset_of!(os_abi::compositor_abi::ConsoleShmPortalHeader, crc32c),
            )
        };
        if !valid {
            return false;
        }
        // SAFETY: Verified 128 B `ConsoleShmPortalHeader` copied directly into `.bss` `dst` (non-overlapping, avoids `memmove`).
        unsafe {
            core::ptr::copy_nonoverlapping(
                portal_hhdm_va as *const os_abi::compositor_abi::ConsoleShmPortalHeader,
                dst,
                1,
            );
        }
        dst.input_ring_offset == os_abi::constants::KERN_CONSOLE_SHM_INPUT_RING_OFF
            && dst.input_ring_slots == os_abi::constants::KERN_CONSOLE_SHM_INPUT_SLOTS
    }
}

// ── Consolidated Submodule: `crash_xray` ─────────────────────────────────────
/// Ring 0 `.bss`-hosted causal operation DAG flight recorder and 4-level page-table X-Ray
/// (`#![cfg(target_os = "none")]`).
pub mod crash_xray {
    #![cfg(target_os = "none")]

    use core::sync::atomic::{AtomicU32, Ordering};

    use os_abi::constants::DOMAIN_GOV;
    use os_abi::op_dag::{OP_DAG_RING_DEFAULT_SLOTS, OpDagEdge, OpDagKind};

    use crate::boot::arch_bringup::log_com1;
    use crate::ipc::rescue_io::{emit_hex_list, write_com1_u64};

    static mut R0_DAG_RING: [[u64; 4]; OP_DAG_RING_DEFAULT_SLOTS] =
        [[0; 4]; OP_DAG_RING_DEFAULT_SLOTS];
    static DAG_RING_HEAD: AtomicU32 = AtomicU32::new(0);

    /// Record one Ring 0 causal operation DAG node into `.bss` (`64 x 32 B`, `0 B` ELF / `.data`).
    #[cold]
    pub fn record_r0_dag(meta: u64, op_or_vec: u32, arg_a: u64, _arg_b: u64) {
        let seq = DAG_RING_HEAD
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let idx = ((seq.wrapping_sub(1)) as usize) & (OP_DAG_RING_DEFAULT_SLOTS - 1);
        // SAFETY: Single-BSP Ring 0 `.bss` ring (`64 x 32 B`) indexed by power-of-two mask.
        unsafe {
            let s = &mut *(&raw mut R0_DAG_RING).cast::<[u64; 4]>().add(idx);
            *s = [
                u64::from(seq),
                u64::from(op_or_vec) | ((meta >> 24) << 32),
                u64::from(DOMAIN_GOV) | ((meta & 0xFFFF_FF) << 16),
                arg_a,
            ];
        }
    }

    #[inline(always)]
    pub const fn pack_r0_dag_meta(
        kind: OpDagKind,
        edge: OpDagEdge,
        slot: u8,
        pid: u16,
        err: u16,
    ) -> u64 {
        (kind as u64)
            | ((edge as u64) << 8)
            | ((slot as u64) << 16)
            | ((pid as u64) << 24)
            | ((err as u64) << 40)
    }

    /// Walk 4-level page tables via HHDM for `va`, optionally printing each level to COM1 (`print == true`),
    /// and return the leaf 4 KiB PTE (`0` if unmapped or terminated at a huge/non-present level).
    #[cold]
    #[inline(never)]
    pub(crate) fn walk_leaf_pte_hhdm(hhdm: u64, cr3: u64, va: u64, print: bool) -> u64 {
        let mut tbl = cr3 & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
        let mut sh = 39u8;
        let mut leaf = 0u64;
        while sh >= 12 {
            // SAFETY: Validated HHDM page-table physical frame walk at CPL0 on `#PF`.
            let e = unsafe {
                core::ptr::read(hhdm.wrapping_add(tbl + (((va >> sh) & 0x1FF) << 3)) as *const u64)
            };
            if print {
                write_com1_u64(b" ", e, 16);
            }
            if sh == 12 {
                leaf = e;
                break;
            }
            if (e & 1) == 0 || (sh < 39 && (e & 0x80) != 0) {
                break;
            }
            tbl = e & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
            sh -= 9;
        }
        leaf
    }

    /// Emit a 4-level read-only page-table X-Ray (`PML4E -> PDPTE -> PDE -> PTE`) and the last
    /// causal DAG flight-recorder nodes to COM1 on fatal trap.
    #[cold]
    pub fn dump_crash_xray_and_dag(frame: &os_arch_x86_64::trap::TrapFrame, cr2: u64) {
        emit_hex_list(
            os_abi::constants::KERN_TAG_KERNEL_TRAP_UNHANDLED,
            b" 0x",
            &[frame.vector, frame.error_code, frame.rip, frame.rsp, cr2],
        );
        let hhdm = crate::mm::mem_domain::hhdm_offset();
        let cr3 = crate::boot::arch_bringup::read_cr3_phys();
        if hhdm != 0 && cr3 != 0 && frame.vector == 14 {
            write_com1_u64(b"PT ", cr3, 16);
            let _ = walk_leaf_pte_hhdm(hhdm, cr3, cr2, true);
            log_com1("\n");
        }
        let head = DAG_RING_HEAD.load(Ordering::Acquire);
        let count = (head as usize).min(8);
        let start = head.wrapping_sub(count as u32);
        let base = (&raw const R0_DAG_RING).cast::<[u64; 4]>();
        let mut i = 0usize;
        while i < count {
            let idx = (start.wrapping_add(i as u32) as usize) & (OP_DAG_RING_DEFAULT_SLOTS - 1);
            // SAFETY: `R0_DAG_RING` is a 64-entry `.bss` ring (`4 x u64` each).
            let w = unsafe { &*base.add(idx) };
            emit_hex_list("DAG", b" ", w);
            i += 1;
        }
    }
}
