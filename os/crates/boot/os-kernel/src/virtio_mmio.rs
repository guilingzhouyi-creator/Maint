//! Modern VirtIO 1.2 PCI MMIO Split Virtqueue-0 init & synchronous block I/O helper
//! (`#![cfg(target_os = "none")]`, zero heap, operates exclusively over VT-d IOVAs).

#![cfg(target_os = "none")]

use core::sync::atomic::{Ordering, fence};

use os_abi::constants::KERN_MMIO_MAP_BASE_VA;
use os_arch_x86_64::CheckedMmioWindow;

pub const IOVA_QUEUE_PAGE: u64 = 0x0010_0000;
pub const IOVA_DATA_PAGE: u64 = 0x0010_1000;
pub const BLK_T_IN: u32 = 0;
pub const BLK_T_OUT: u32 = 1;
pub const BLK_T_FLUSH: u32 = 4;

const COMMON_DEV_FEAT_SEL: usize = 0x00;
const COMMON_DEV_FEAT: usize = 0x04;
const COMMON_DRV_FEAT_SEL: usize = 0x08;
const COMMON_DRV_FEAT: usize = 0x0C;
const COMMON_DEV_STATUS: usize = 0x14;
const COMMON_Q_SEL: usize = 0x16;
const COMMON_Q_SIZE: usize = 0x18;
const COMMON_Q_ENABLE: usize = 0x1C;
const COMMON_Q_NOTIFY_OFF: usize = 0x1E;
const COMMON_Q_DESC_LO: usize = 0x20;
const COMMON_Q_DESC_HI: usize = 0x24;
const COMMON_Q_DRV_LO: usize = 0x28;
const COMMON_Q_DRV_HI: usize = 0x2C;
const COMMON_Q_DEV_LO: usize = 0x30;
const COMMON_Q_DEV_HI: usize = 0x34;

const STATUS_ACK: u8 = 1;
const STATUS_DRV: u8 = 2;
const STATUS_DRV_OK: u8 = 4;
const STATUS_FEAT_OK: u8 = 8;
const FEAT_BLK_FLUSH: u32 = 1 << 9;
const FEAT_VERSION_1_HI: u32 = 1 << 0;
const FEAT_ACCESS_PLATFORM_HI: u32 = 1 << 1;

const Q_SIZE: u16 = 8;
const AVAIL_OFF: usize = 128;
const USED_OFF: usize = 256;
const HDR_OFF: usize = 512;
const STATUS_OFF: usize = 528;
const VRING_NEXT: u16 = 1;
const VRING_WRITE: u16 = 2;
const POLL_SPINS: u32 = 5_000_000;

#[inline]
fn wr8(base: u64, off: usize, v: u8) {
    // SAFETY: Caller validated `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::write_volatile(base.wrapping_add(off as u64) as *mut u8, v) };
}

#[inline]
fn rd8(base: u64, off: usize) -> u8 {
    // SAFETY: Caller validated `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::read_volatile(base.wrapping_add(off as u64) as *const u8) }
}

#[inline]
fn wr16(base: u64, off: usize, v: u16) {
    // SAFETY: Caller validated aligned `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::write_volatile(base.wrapping_add(off as u64) as *mut u16, v) };
}

#[inline]
fn rd16(base: u64, off: usize) -> u16 {
    // SAFETY: Caller validated aligned `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::read_volatile(base.wrapping_add(off as u64) as *const u16) }
}

#[inline]
fn wr32(base: u64, off: usize, v: u32) {
    // SAFETY: Caller validated aligned `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::write_volatile(base.wrapping_add(off as u64) as *mut u32, v) };
}

#[inline]
fn rd32(base: u64, off: usize) -> u32 {
    // SAFETY: Caller validated aligned `subwindow` bounds over UC+NX device BAR MMIO.
    unsafe { core::ptr::read_volatile(base.wrapping_add(off as u64) as *const u32) }
}

#[inline]
fn write_desc(dma0: u64, idx: usize, addr: u64, len: u32, flags: u16, next: u16) {
    let base = dma0.wrapping_add((idx * 16) as u64);
    // SAFETY: `idx < 8` stays inside the first 128 B of the dedicated 4 KiB DMA queue page.
    unsafe {
        core::ptr::write_volatile(base as *mut u64, addr);
        core::ptr::write_volatile(base.wrapping_add(8) as *mut u32, len);
        core::ptr::write_volatile(base.wrapping_add(12) as *mut u16, flags);
        core::ptr::write_volatile(base.wrapping_add(14) as *mut u16, next);
    }
}

/// Negotiate VirtIO 1.2 `VERSION_1 | ACCESS_PLATFORM` (+ optional `FLUSH`) and bring Queue 0 live.
#[cold]
#[inline(never)]
pub fn init_virtio_queue0(
    mmio: &CheckedMmioWindow,
    common_off: usize,
    notify_off: usize,
    notify_mult: u32,
    device_off: usize,
) -> Option<(u64, bool, u64)> {
    let common_va = mmio.subwindow(common_off, 0x38).ok()?.base_va();
    let device_va = mmio.subwindow(device_off, 8).ok()?.base_va();

    wr8(common_va, COMMON_DEV_STATUS, 0);
    for _ in 0..10_000 {
        if rd8(common_va, COMMON_DEV_STATUS) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    wr8(common_va, COMMON_DEV_STATUS, STATUS_ACK);
    wr8(common_va, COMMON_DEV_STATUS, STATUS_ACK | STATUS_DRV);

    wr32(common_va, COMMON_DEV_FEAT_SEL, 0);
    let feat_lo = rd32(common_va, COMMON_DEV_FEAT);
    wr32(common_va, COMMON_DEV_FEAT_SEL, 1);
    let feat_hi = rd32(common_va, COMMON_DEV_FEAT);
    let req_hi = FEAT_VERSION_1_HI | FEAT_ACCESS_PLATFORM_HI;
    if (feat_hi & req_hi) != req_hi {
        return None;
    }
    let supports_flush = (feat_lo & FEAT_BLK_FLUSH) != 0;
    wr32(common_va, COMMON_DRV_FEAT_SEL, 0);
    wr32(common_va, COMMON_DRV_FEAT, feat_lo & FEAT_BLK_FLUSH);
    wr32(common_va, COMMON_DRV_FEAT_SEL, 1);
    wr32(common_va, COMMON_DRV_FEAT, req_hi);

    let s_feat = STATUS_ACK | STATUS_DRV | STATUS_FEAT_OK;
    wr8(common_va, COMMON_DEV_STATUS, s_feat);
    if (rd8(common_va, COMMON_DEV_STATUS) & STATUS_FEAT_OK) == 0 {
        return None;
    }

    let total_sectors = u64::from(rd32(device_va, 0)) | (u64::from(rd32(device_va, 4)) << 32);
    if total_sectors == 0 {
        return None;
    }

    wr16(common_va, COMMON_Q_SEL, 0);
    if rd16(common_va, COMMON_Q_SIZE) < Q_SIZE {
        return None;
    }
    wr16(common_va, COMMON_Q_SIZE, Q_SIZE);
    let avail_iova = IOVA_QUEUE_PAGE + (AVAIL_OFF as u64);
    let used_iova = IOVA_QUEUE_PAGE + (USED_OFF as u64);
    for (off, val) in [
        (COMMON_Q_DESC_LO, IOVA_QUEUE_PAGE as u32),
        (COMMON_Q_DESC_HI, (IOVA_QUEUE_PAGE >> 32) as u32),
        (COMMON_Q_DRV_LO, avail_iova as u32),
        (COMMON_Q_DRV_HI, (avail_iova >> 32) as u32),
        (COMMON_Q_DEV_LO, used_iova as u32),
        (COMMON_Q_DEV_HI, (used_iova >> 32) as u32),
    ] {
        wr32(common_va, off, val);
    }

    let q_notify_off = usize::from(rd16(common_va, COMMON_Q_NOTIFY_OFF));
    let notify_reg_off = notify_off.checked_add(q_notify_off.checked_mul(notify_mult as usize)?)?;
    let notify_va = mmio.subwindow(notify_reg_off, 2).ok()?.base_va();
    wr16(common_va, COMMON_Q_ENABLE, 1);
    wr8(common_va, COMMON_DEV_STATUS, s_feat | STATUS_DRV_OK);
    let _ = KERN_MMIO_MAP_BASE_VA;
    Some((total_sectors, supports_flush, notify_va))
}

/// Submit one synchronous VirtIO-blk descriptor chain (`IN`, `OUT`, or `FLUSH`) over VT-d IOVAs.
pub fn submit_blk_op(
    notify_va: u64,
    dma0_hhdm: u64,
    avail_idx: &mut u16,
    last_used_idx: &mut u16,
    req_type: u32,
    lba: u64,
    byte_len: usize,
) -> bool {
    let hdr_va = dma0_hhdm.wrapping_add(HDR_OFF as u64);
    let status_va = dma0_hhdm.wrapping_add(STATUS_OFF as u64);
    // SAFETY: `HDR_OFF` (16 B) and `STATUS_OFF` (1 B) lie within the dedicated 4 KiB `dma0` frame.
    unsafe {
        core::ptr::write_volatile(hdr_va as *mut u32, req_type);
        core::ptr::write_volatile(hdr_va.wrapping_add(4) as *mut u32, 0u32);
        core::ptr::write_volatile(hdr_va.wrapping_add(8) as *mut u64, lba);
        core::ptr::write_volatile(status_va as *mut u8, 0xFFu8);
    }
    write_desc(
        dma0_hhdm,
        0,
        IOVA_QUEUE_PAGE + (HDR_OFF as u64),
        16,
        VRING_NEXT,
        1,
    );
    if req_type == BLK_T_FLUSH {
        write_desc(
            dma0_hhdm,
            1,
            IOVA_QUEUE_PAGE + (STATUS_OFF as u64),
            1,
            VRING_WRITE,
            0,
        );
    } else {
        let data_flags = if req_type == BLK_T_IN {
            VRING_WRITE | VRING_NEXT
        } else {
            VRING_NEXT
        };
        write_desc(dma0_hhdm, 1, IOVA_DATA_PAGE, byte_len as u32, data_flags, 2);
        write_desc(
            dma0_hhdm,
            2,
            IOVA_QUEUE_PAGE + (STATUS_OFF as u64),
            1,
            VRING_WRITE,
            0,
        );
    }
    let slot = usize::from(*avail_idx & (Q_SIZE - 1));
    let avail_ring_va = dma0_hhdm.wrapping_add((AVAIL_OFF + 4 + slot * 2) as u64);
    let avail_idx_va = dma0_hhdm.wrapping_add((AVAIL_OFF + 2) as u64);
    let used_idx_va = dma0_hhdm.wrapping_add((USED_OFF + 2) as u64);
    *avail_idx = avail_idx.wrapping_add(1);
    // SAFETY: Available ring slot and `idx` reside within the dedicated 4 KiB `dma0` queue frame.
    unsafe {
        core::ptr::write_volatile(avail_ring_va as *mut u16, 0u16);
        fence(Ordering::Release);
        core::ptr::write_volatile(avail_idx_va as *mut u16, *avail_idx);
    }
    fence(Ordering::SeqCst);
    wr16(notify_va, 0, 0);
    for _ in 0..POLL_SPINS {
        // SAFETY: `used_idx_va` is aligned inside the dedicated 4 KiB `dma0` frame.
        let used_now = unsafe { core::ptr::read_volatile(used_idx_va as *const u16) };
        if used_now != *last_used_idx {
            *last_used_idx = used_now;
            fence(Ordering::Acquire);
            // SAFETY: Device completed request and wrote status byte at `status_va`.
            return unsafe { core::ptr::read_volatile(status_va as *const u8) } == 0;
        }
        core::hint::spin_loop();
    }
    false
}
