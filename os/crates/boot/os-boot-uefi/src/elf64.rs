//! Pure-Rust `#![no_std]` zero-unsafe ELF64 header & `PT_LOAD` parser with strict W^X enforcement.

use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X, ElfSegmentDesc, validate_elf_wx_segments};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_DAEMON_MAX_END_VA, KERN_DAEMON_MIN_BASE_VA, KERN_DRV_BLK_BASE_VA,
    KERN_DRV_BLK_STACK_GUARD_VA, KERN_DRV_GPU_BASE_VA, KERN_DRV_GPU_STACK_GUARD_VA,
    KERN_DRV_INPUT_BASE_VA, KERN_DRV_INPUT_STACK_GUARD_VA, KERN_HIGHER_HALF_MIN,
    KERN_RING1_SYSD_BASE_VA, KERN_USER_CONSOLE_BASE_VA, USER_LOWER_HALF_MAX,
};
use os_abi::error::KernelErrorCode;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT_U8: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const EV_CURRENT_U32: u32 = 1;
const ELF64_EHDR_MIN_BYTES: u16 = 64;
const PT_LOAD: u32 = 1;
const HIGHER_HALF_MIN: u64 = KERN_HIGHER_HALF_MIN;

/// Validated ELF64 image summary ready for UEFI loader W^X mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64ParsedImage {
    pub entry_vaddr: u64,
    pub load_segments: [ElfSegmentDesc; 8],
    pub file_offsets: [u64; 8],
    pub load_count: usize,
}

/// Parse raw ELF64 bytes and verify x86_64 magic, higher-half entry, bounds, and strict W^X PHDRs.
pub fn parse_and_validate_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, HIGHER_HALF_MIN, u64::MAX)
}

/// Parse raw lower-half Ring 1 system daemon ELF64 bytes (`\EFI\OS\SYSD.ELF`).
pub fn parse_and_validate_sysd_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_RING1_SYSD_BASE_VA, KERN_USER_CONSOLE_BASE_VA)
}

/// Parse raw lower-half user ELF64 bytes (`\EFI\OS\CONSOLE.ELF`) enforcing strict user W^X bounds.
pub fn parse_and_validate_user_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_USER_CONSOLE_BASE_VA, USER_LOWER_HALF_MAX)
}

/// Parse raw isolated CPL3 block driver ELF64 bytes (`\EFI\OS\BLKDRV.ELF`) with strict W^X bounds.
pub fn parse_and_validate_blkdrv_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_DRV_BLK_BASE_VA, KERN_DRV_BLK_STACK_GUARD_VA)
}

/// Parse raw isolated CPL3 input driver ELF64 bytes (`\EFI\OS\INPUTDRV.ELF`) with strict W^X bounds.
pub fn parse_and_validate_inputdrv_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_DRV_INPUT_BASE_VA, KERN_DRV_INPUT_STACK_GUARD_VA)
}

/// Parse raw isolated CPL3 GPU driver ELF64 bytes (`\EFI\OS\GPUDRV.ELF`) with strict W^X bounds.
pub fn parse_and_validate_gpudrv_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_DRV_GPU_BASE_VA, KERN_DRV_GPU_STACK_GUARD_VA)
}

/// Parse raw isolated Ring 1 `SystemDaemon` ELF64 bytes (`STORAGED`/`LOGD`/`COMPD`) enforcing
/// the dedicated `[KERN_DAEMON_MIN_BASE_VA, KERN_DAEMON_MAX_END_VA)` virtual window.
pub fn parse_and_validate_daemon_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
    parse_and_validate_elf64_range(raw, KERN_DAEMON_MIN_BASE_VA, KERN_DAEMON_MAX_END_VA)
}

#[inline(never)]
fn parse_and_validate_elf64_range(
    raw: &[u8],
    min_vaddr: u64,
    max_vaddr: u64,
) -> Result<Elf64ParsedImage, KernelErrorCode> {
    if raw.len() < 64 {
        return Err(KernelErrorCode::InvalidLength);
    }
    if raw[0..4] != ELF_MAGIC {
        return Err(KernelErrorCode::InvalidMagic);
    }
    if raw[4] != ELFCLASS64 || raw[5] != ELFDATA2LSB || raw[6] != EV_CURRENT_U8 {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let e_type = read_u16_le(raw, 16);
    let machine = read_u16_le(raw, 18);
    let e_version = read_u32_le(raw, 20);
    if machine != EM_X86_64 {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let entry_vaddr = read_u64_le(raw, 24);
    let phoff = read_u64_le(raw, 32);
    let ehsize = read_u16_le(raw, 52);
    let phentsize = read_u16_le(raw, 54);
    let phnum = read_u16_le(raw, 56);
    if e_type != ET_EXEC
        || e_version != EV_CURRENT_U32
        || ehsize < ELF64_EHDR_MIN_BYTES
        || entry_vaddr < min_vaddr
        || entry_vaddr >= max_vaddr
        || phentsize < 56
        || phnum == 0
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let phent_bytes = usize::from(phentsize);
    let mut load_segments = [ElfSegmentDesc {
        vaddr: 0,
        mem_len: 0,
        file_len: 0,
        flags: 0,
    }; 8];
    let mut file_offsets = [0u64; 8];
    let mut load_count = 0usize;

    for idx in 0..usize::from(phnum) {
        let Some(stride_off) = (idx as u64).checked_mul(u64::from(phentsize)) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let Some(off_u64) = phoff.checked_add(stride_off) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let Ok(off) = usize::try_from(off_u64) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let Some(phdr_end) = off.checked_add(phent_bytes) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if phdr_end > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let p_type = read_u32_le(raw, off);
        if p_type != PT_LOAD {
            continue;
        }
        if load_count >= load_segments.len() {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let flags = read_u32_le(raw, off + 4);
        let p_offset = read_u64_le(raw, off + 8);
        let vaddr = read_u64_le(raw, off + 16);
        let file_len = read_u64_le(raw, off + 32);
        let mem_len = read_u64_le(raw, off + 40);
        let p_align = read_u64_le(raw, off + 48);
        if p_align > 1
            && (!p_align.is_power_of_two() || (vaddr & (p_align - 1)) != (p_offset & (p_align - 1)))
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(seg_end) = vaddr.checked_add(mem_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if vaddr < min_vaddr || seg_end > max_vaddr {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(file_end) = p_offset.checked_add(file_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if file_end > raw.len() as u64 {
            return Err(KernelErrorCode::InvalidLength);
        }
        load_segments[load_count] = ElfSegmentDesc {
            vaddr,
            mem_len,
            file_len,
            flags,
        };
        file_offsets[load_count] = p_offset;
        load_count += 1;
    }

    if load_count == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    validate_elf_wx_segments(&load_segments[..load_count], ABI_PAGE_BYTES_U64)?;
    let entry_in_exec_file_bytes = load_segments[..load_count].iter().any(|seg| {
        let is_exec_only = (seg.flags & ELF_PF_X) != 0 && (seg.flags & ELF_PF_W) == 0;
        let Some(file_vaddr_end) = seg.vaddr.checked_add(seg.file_len) else {
            return false;
        };
        is_exec_only && entry_vaddr >= seg.vaddr && entry_vaddr < file_vaddr_end
    });
    if !entry_in_exec_file_bytes {
        return Err(KernelErrorCode::PermissionDenied);
    }
    Ok(Elf64ParsedImage {
        entry_vaddr,
        load_segments,
        file_offsets,
        load_count,
    })
}
