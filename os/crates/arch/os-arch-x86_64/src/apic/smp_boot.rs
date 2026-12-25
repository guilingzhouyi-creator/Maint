//! Pure-safe dynamic `< 1 MiB` x86_64 AP trampoline page selector & Real->Protected->Long Mode
//! image builder (`0` `unsafe` blocks, zero hardcoded `0x8000` addresses, strict W^X compatible).

use os_abi::boot::MemoryMapEntry;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, BOOT_AP_TRAMPOLINE_FALLBACK_PHYS, BOOT_AP_TRAMPOLINE_PREF_PHYS,
    BOOT_LOW_MEM_TRAMPOLINE_LIMIT, KERN_HIGHER_HALF_MIN, KERN_MEM_TYPE_USABLE,
};
use os_abi::error::KernelErrorCode;

/// Page-local offset of the 6-byte Real Mode GDTR (`limit: u16`, `base: u32`).
pub const AP_TRAMP_OFF_GDTR: usize = 0x0100;
/// Page-local offset of the temporary 4-entry GDT (Null, 32-bit Code, Data, 64-bit Code).
pub const AP_TRAMP_OFF_GDT: usize = 0x0110;
/// Page-local offset of the read-only `ApBootParams` block (`cr3`, `stack_top`, `entry_rip`, `cpu_id`).
pub const AP_TRAMP_OFF_PARAMS: usize = 0x0140;

const TRAMP_LOW_PREFERRED_MIN: u64 = BOOT_AP_TRAMPOLINE_PREF_PHYS;
const TRAMP_LOW_FALLBACK_MIN: u64 = BOOT_AP_TRAMPOLINE_FALLBACK_PHYS;
const TRAMP_LOW_MAX_EXCL: u64 = BOOT_LOW_MEM_TRAMPOLINE_LIMIT;
const HIGHER_HALF_MIN: u64 = KERN_HIGHER_HALF_MIN;

/// Dynamically pick a free 4 KiB physical page strictly below `1 MiB` from validated UEFI
/// `MemoryMapEntry` entries (prefers `[0x10000, 0x90000)`, falls back to `[0x8000, 0x10000)`).
#[cold]
#[must_use]
pub fn select_ap_trampoline_page(entries: &[MemoryMapEntry]) -> Option<u64> {
    let mut fallback: Option<u64> = None;
    for entry in entries {
        if entry.validate().is_err() || entry.mem_type != KERN_MEM_TYPE_USABLE {
            continue;
        }
        let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
            continue;
        };
        let end = raw_end.min(TRAMP_LOW_MAX_EXCL) & !(ABI_PAGE_BYTES_U64 - 1);
        let pref_start = (entry
            .base_phys
            .max(TRAMP_LOW_PREFERRED_MIN)
            .saturating_add(ABI_PAGE_BYTES_U64 - 1))
            & !(ABI_PAGE_BYTES_U64 - 1);
        if end >= pref_start.saturating_add(ABI_PAGE_BYTES_U64) {
            return Some(pref_start);
        }
        if fallback.is_none() {
            let fb_start = (entry
                .base_phys
                .max(TRAMP_LOW_FALLBACK_MIN)
                .saturating_add(ABI_PAGE_BYTES_U64 - 1))
                & !(ABI_PAGE_BYTES_U64 - 1);
            if end >= fb_start.saturating_add(ABI_PAGE_BYTES_U64) {
                fallback = Some(fb_start);
            }
        }
    }
    fallback
}

#[rustfmt::skip]
const RM_STUB: [u8; 32] = [
    0xFA, 0xFC, 0x8C, 0xC8, 0x8E, 0xD8, 0x8E, 0xC0,
    0x8E, 0xD0, 0x66, 0x0F, 0x01, 0x16, 0x00, 0x01,
    0x0F, 0x20, 0xC0, 0x0C, 0x01, 0x0F, 0x22, 0xC0,
    0x66, 0xEA, 0, 0, 0, 0, 0x08, 0x00,
];

#[rustfmt::skip]
const PM_STUB: [u8; 59] = [
    0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0,
    0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0, 0xA1,
    0, 0, 0, 0,
    0x0F, 0x22, 0xD8, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32,
    0x0D, 0x00, 0x09, 0x00, 0x00, 0x0F, 0x30, 0x0F, 0x20, 0xC0,
    0x0D, 0x00, 0x00, 0x01, 0x80, 0x0F, 0x22, 0xC0, 0xEA,
    0, 0, 0, 0, 0x18, 0x00,
];

#[rustfmt::skip]
const LM_STUB: [u8; 43] = [
    0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0,
    0x31, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x48, 0xBB,
    0, 0, 0, 0, 0, 0, 0, 0,
    0x48, 0x8B, 0x63, 0x08, 0x8B, 0x7B, 0x18, 0x48, 0x8B, 0x43, 0x10,
    0xFF, 0xD0, 0xFA, 0xF4, 0xEB, 0xFC,
];

const TEMP_GDT: [u64; 4] = [
    0x0000_0000_0000_0000,
    0x00CF_9A00_0000_FFFF,
    0x00CF_9200_0000_FFFF,
    0x00AF_9A00_0000_FFFF,
];

const TRAMP_TEMPLATE: [u8; 0x130] = {
    let mut buf = [0u8; 0x130];
    let mut i = 0;
    while i < RM_STUB.len() {
        buf[i] = RM_STUB[i];
        i += 1;
    }
    i = 0;
    while i < PM_STUB.len() {
        buf[0x40 + i] = PM_STUB[i];
        i += 1;
    }
    i = 0;
    while i < LM_STUB.len() {
        buf[0x90 + i] = LM_STUB[i];
        i += 1;
    }
    i = 0;
    while i < 4 {
        let bytes = TEMP_GDT[i].to_le_bytes();
        let mut j = 0;
        while j < 8 {
            buf[AP_TRAMP_OFF_GDT + i * 8 + j] = bytes[j];
            j += 1;
        }
        i += 1;
    }
    buf
};

#[cold]
#[inline(never)]
fn put_le(dst: &mut [u8; 4096], off: usize, mut val: u64, n: usize) {
    for i in 0..n {
        if off + i < dst.len() {
            dst[off + i] = val as u8;
            val >>= 8;
        }
    }
}

/// Emit a position-linked 16-bit Real -> 32-bit Protected -> 64-bit Long Mode AP trampoline into
/// `out_page` for physical page `tramp_phys < 1 MiB` and return the SIPI `vector_page` byte.
#[cold]
pub fn build_ap_trampoline_page(
    tramp_phys: u64,
    cr3_phys: u64,
    stack_top: u64,
    entry_rip: u64,
    cpu_id: u32,
    out_page: &mut [u8; 4096],
) -> Result<u8, KernelErrorCode> {
    if !(0x1000..0x0010_0000).contains(&tramp_phys)
        || !tramp_phys.is_multiple_of(ABI_PAGE_BYTES_U64)
        || cr3_phys == 0
        || cr3_phys >= (1u64 << 32)
        || !cr3_phys.is_multiple_of(ABI_PAGE_BYTES_U64)
        || stack_top < HIGHER_HALF_MIN
        || (stack_top & 0xF) != 0
        || entry_rip < HIGHER_HALF_MIN
    {
        return Err(KernelErrorCode::InvalidField);
    }

    out_page.fill(0);
    out_page[..TRAMP_TEMPLATE.len()].copy_from_slice(&TRAMP_TEMPLATE);
    let b = tramp_phys as u32;
    let params = u64::from(b + (AP_TRAMP_OFF_PARAMS as u32));
    const OFFS: [u16; 9] = [
        0x001A,
        0x0054,
        0x0075,
        0x00A2,
        AP_TRAMP_OFF_GDTR as u16,
        AP_TRAMP_OFF_PARAMS as u16,
        (AP_TRAMP_OFF_PARAMS + 8) as u16,
        (AP_TRAMP_OFF_PARAMS + 16) as u16,
        (AP_TRAMP_OFF_PARAMS + 24) as u16,
    ];
    const LENS: [u8; 9] = [4, 4, 4, 8, 6, 8, 8, 8, 8];
    let vals: [u64; 9] = [
        u64::from(b + 0x0040),
        params,
        u64::from(b + 0x0090),
        params,
        31 | (u64::from(b + AP_TRAMP_OFF_GDT as u32) << 16),
        cr3_phys,
        stack_top,
        entry_rip,
        u64::from(cpu_id),
    ];
    let mut i = 0usize;
    while i < 9 {
        put_le(
            out_page,
            usize::from(OFFS[i]),
            vals[i],
            usize::from(LENS[i]),
        );
        i += 1;
    }
    Ok((tramp_phys >> 12) as u8)
}
