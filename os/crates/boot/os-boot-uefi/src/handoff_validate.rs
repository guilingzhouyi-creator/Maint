//! Pure-safe `#![no_std]` UEFI boot-handoff, template-segment, and `BOOTMODE.CFG` validators
//! shared between `os-boot-uefi.efi` runtime and host contract tests (`0` unsafe, `0` heap).

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
use os_abi::codec::{read_u32_le, read_u64_le};
use os_abi::constants::{
    ABI_PAGE_BYTES, KERN_MEM_TYPE_ACPI_RECLAIM, KERN_MEM_TYPE_FW_RESERVED, KERN_MEM_TYPE_MMIO,
    KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE,
};
use os_abi::error::KernelErrorCode;

use crate::Elf64ParsedImage;

const EFI_MEM_DESC_MIN_BYTES: usize = 40;

/// Parse raw UEFI `GetMemoryMap` bytes into `MemoryMapEntry` records with strict fail-closed checks:
/// - Rejects `desc_size < 40`, empty buffers, or trailing partial descriptor bytes.
/// - Rejects `num_pages * 4096` or `phys_start + len` overflow.
/// - Rejects entry overflow past `out.len()` (never silently truncates 65+ entries).
#[inline(never)]
pub fn parse_efi_memmap_raw(
    bytes: &[u8],
    desc_size: usize,
    out: &mut [MemoryMapEntry],
) -> Result<usize, KernelErrorCode> {
    if raw_slice_err(bytes, desc_size) {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut written = 0usize;
    let mut off = 0usize;
    while off < bytes.len() {
        let mem_type_raw = read_u32_le(bytes, off);
        let phys_start = read_u64_le(bytes, off + 8);
        let num_pages = read_u64_le(bytes, off + 24);
        let len = num_pages
            .checked_mul(ABI_PAGE_BYTES as u64)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if len > 0 {
            phys_start
                .checked_add(len)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let Some(slot) = out.get_mut(written) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let mem_type = match mem_type_raw {
                7 => KERN_MEM_TYPE_USABLE,
                9 => KERN_MEM_TYPE_ACPI_RECLAIM,
                11 | 12 => KERN_MEM_TYPE_MMIO,
                1..=6 => KERN_MEM_TYPE_FW_RESERVED,
                _ => KERN_MEM_TYPE_RESERVED,
            };
            *slot = MemoryMapEntry {
                base_phys: phys_start,
                len_bytes: len,
                mem_type,
                flags: 0,
                reserved0: 0,
                entry_crc32c: 0,
                reserved1: [0; 24],
            };
            let raw = slot.to_le_bytes();
            slot.entry_crc32c = read_u32_le(&raw, 20);
            written += 1;
        }
        off += desc_size;
    }
    if written == 0 {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok(written)
}

#[inline(always)]
const fn raw_slice_err(bytes: &[u8], desc_size: usize) -> bool {
    desc_size < EFI_MEM_DESC_MIN_BYTES || bytes.is_empty() || !bytes.len().is_multiple_of(desc_size)
}

/// Strictly validate ELF64 `PT_LOAD` segments staged as a `BootImageCatalog` template:
/// - At most 1 `RO`, 1 `RX`, and 1 `RW` segment (no silent overwrite of duplicate classes).
/// - Mandatory `RX` segment.
/// - Zero-`.data` law: any `RW` segment MUST have `file_len == 0` (`.bss` only).
/// - Overflow-safe page count `1..=u16::MAX`.
#[inline(never)]
pub fn validate_template_segments(parsed: &Elf64ParsedImage) -> Result<(), KernelErrorCode> {
    if parsed.load_count == 0 || parsed.load_count > parsed.load_segments.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut seen = 0u8;
    for &seg in &parsed.load_segments[..parsed.load_count] {
        let page_off = (seg.vaddr & (ABI_PAGE_BYTES as u64 - 1)) as usize;
        let mem_len = usize::try_from(seg.mem_len).map_err(|_| KernelErrorCode::InvalidLength)?;
        let pages = page_off
            .checked_add(mem_len)
            .ok_or(KernelErrorCode::InvalidLength)?
            .div_ceil(ABI_PAGE_BYTES);
        if pages == 0 || pages > usize::from(u16::MAX) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let bit = if (seg.flags & ELF_PF_W) != 0 {
            if seg.file_len != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            1u8
        } else if (seg.flags & ELF_PF_X) != 0 {
            2u8
        } else {
            4u8
        };
        if (seen & bit) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        seen |= bit;
    }
    if (seen & 2) == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

#[inline(never)]
fn parse_strict_u16(b: &[u8]) -> Option<u16> {
    if b.is_empty() {
        return None;
    }
    let mut v = 0u16;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u16::from(d))?;
    }
    Some(v)
}

#[inline(never)]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Strictly parse `\EFI\OS\BOOTMODE.CFG` using exact ASCII whitespace-delimited tokens.
///
/// Accepts either:
/// - Positional form: `<DESKTOP|INTERACTIVE|DIRECT_CONSOLE|SELFCHECK> [WxH] [DEV|PROD]`
/// - Strict KV form: `mode=<...> [res=WxH] [profile=DEV|PROD]` (rejects unknown/duplicate keys)
///
/// Returns `(mode_flags, req_w, req_h)` where bit 7 (`0x80`) enables `dev_mode` ONLY when an
/// exact `DEV` token/profile is present without any conflicting `PROD` or unknown token.
#[inline(never)]
#[must_use]
pub fn parse_bootmode_cfg_strict(raw: &[u8]) -> (u8, u16, u16) {
    let (mut i, n) = (0usize, raw.len());
    let (mut mode, mut mode_set, mut tok_idx) = (0u8, false, 0u8);
    let (mut rw, mut rh) = (0u16, 0u16);
    let (mut saw_kv, mut saw_pos, mut profile_set) = (false, false, false);
    let mut flags = 0u8; // bit0=DEV, bit1=PROD, bit2=INVALID
    while i < n {
        while i < n && raw[i] <= b' ' {
            i += 1;
        }
        let start = i;
        while i < n && raw[i] > b' ' {
            i += 1;
        }
        if start == i {
            break;
        }
        let tok = &raw[start..i];
        if let Some((k, v)) = split_kv_token(tok) {
            if saw_pos {
                return (0, 0, 0);
            }
            saw_kv = true;
            if eq_bytes(k, b"mode") {
                if mode_set {
                    return (0, 0, 0);
                }
                let Some(m) = parse_mode_value(v) else {
                    return (0, 0, 0);
                };
                mode = m;
                mode_set = true;
            } else if eq_bytes(k, b"res") {
                if rw != 0 {
                    return (0, 0, 0);
                }
                let Some((w, h)) = parse_res_token(v) else {
                    return (0, 0, 0);
                };
                rw = w;
                rh = h;
            } else if eq_bytes(k, b"profile") {
                if profile_set {
                    return (0, 0, 0);
                }
                profile_set = true;
                if eq_bytes(v, b"PROD") {
                    flags |= 2;
                } else if eq_bytes(v, b"DEV") {
                    flags |= 1;
                } else {
                    return (0, 0, 0);
                }
            } else {
                flags |= 4;
            }
        } else {
            if saw_kv {
                return (0, 0, 0);
            }
            saw_pos = true;
            if tok_idx == 0 && !mode_set {
                let Some(m) = parse_mode_value(tok) else {
                    return (0, 0, 0);
                };
                mode = m;
                mode_set = true;
            } else if eq_bytes(tok, b"PROD") {
                flags |= 2;
            } else if eq_bytes(tok, b"DEV") {
                flags |= 1;
            } else if rw == 0
                && let Some((w, h)) = parse_res_token(tok)
            {
                rw = w;
                rh = h;
            } else {
                flags |= 4;
            }
        }
        tok_idx = tok_idx.saturating_add(1);
    }
    if tok_idx == 0 || !mode_set {
        return (0, 0, 0);
    }
    (mode | if flags == 1 { 0x80 } else { 0 }, rw, rh)
}

#[inline(never)]
fn parse_mode_value(tok: &[u8]) -> Option<u8> {
    if eq_bytes(tok, b"DESKTOP") {
        Some(2)
    } else if eq_bytes(tok, b"INTERACTIVE") || eq_bytes(tok, b"DIRECT_CONSOLE") {
        Some(1)
    } else if eq_bytes(tok, b"SELFCHECK") {
        Some(0)
    } else {
        None
    }
}

#[inline(never)]
fn split_kv_token(tok: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut eq = 0usize;
    while eq < tok.len() {
        if tok[eq] == b'=' {
            return (eq > 0 && eq + 1 < tok.len()).then_some((&tok[..eq], &tok[eq + 1..]));
        }
        eq += 1;
    }
    None
}

#[inline(never)]
fn parse_res_token(tok: &[u8]) -> Option<(u16, u16)> {
    let mut xp = 0usize;
    while xp < tok.len() {
        if (tok[xp] | 0x20) == b'x' {
            let w = parse_strict_u16(&tok[..xp])?;
            let h = parse_strict_u16(&tok[xp + 1..])?;
            return (w > 0 && h > 0).then_some((w, h));
        }
        xp += 1;
    }
    None
}
