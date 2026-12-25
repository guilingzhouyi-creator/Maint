//! Minimal pure-Rust UEFI PE32+ protocol bindings (`LoadedImage`, `SimpleFileSystem`, `File`,
//! `AllocatePages`, `FreePages`, `GetMemoryMap`, `ExitBootServices`) with `NonNull` alignment checks
//! and RAII error-path cleanup. Zero external `uefi` crate dependencies.

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_handoff::{UefiExitBootServicesMachine, UefiExitState};
use os_abi::constants::{
    ABI_PAGE_BYTES, KERN_MEM_TYPE_ACPI_RECLAIM, KERN_MEM_TYPE_FW_RESERVED, KERN_MEM_TYPE_MMIO,
    KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE,
};
use os_abi::error::KernelErrorCode;

use super::uefi_proto::{
    ACPI_20_TABLE_GUID, EFI_ALLOCATE_ANY_PAGES, EFI_FILE_MODE_READ, EFI_LOADER_CODE,
    EFI_LOADER_DATA, EFI_SUCCESS, EfiConfigurationTable, EfiFileProtocol, EfiLoadedImage,
    EfiMemoryDescriptor, EfiSimpleFileSystem, LOADED_IMAGE_GUID, SIMPLE_FS_GUID, validate_uefi_ptr,
};
pub use super::uefi_proto::{EfiBootServices, EfiSystemTable};

const PAGE_BYTES: usize = ABI_PAGE_BYTES;

struct OpenFileGuard {
    root: NonNull<EfiFileProtocol>,
    file: Option<NonNull<EfiFileProtocol>>,
}

impl Drop for OpenFileGuard {
    fn drop(&mut self) {
        if let Some(fh) = self.file.take() {
            // SAFETY: `fh` is a valid non-null aligned `EfiFileProtocol` opened before `ExitBootServices`.
            unsafe {
                let _ = (fh.as_ref().close)(fh.as_ptr());
            }
        }
        // SAFETY: `self.root` is a valid non-null aligned `EfiFileProtocol` volume root before `ExitBootServices`.
        unsafe {
            let _ = (self.root.as_ref().close)(self.root.as_ptr());
        }
    }
}

struct UefiPageGuard {
    bs: *mut EfiBootServices,
    phys: u64,
    pages: usize,
    armed: bool,
}

impl Drop for UefiPageGuard {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.bs` and `(self.phys, self.pages)` belong to an active allocation before `ExitBootServices`.
            unsafe {
                free_pages(self.bs, self.phys, self.pages);
            }
        }
    }
}

/// Free physical pages previously allocated via [`alloc_zeroed_pages`] before `ExitBootServices`.
///
/// # Safety
/// `bs` must be valid before `ExitBootServices`, and `(phys, pages)` must match a live allocation.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `bs` is valid before `ExitBootServices` and `(phys, pages)` is a live UEFI allocation.
#[inline]
pub unsafe fn free_pages(bs: *mut EfiBootServices, phys: u64, pages: usize) {
    if phys == 0 || pages == 0 {
        return;
    }
    let Some(bs_nn) = validate_uefi_ptr::<EfiBootServices>(bs.cast()) else {
        return;
    };
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices` and `phys/pages` were allocated by UEFI.
    unsafe {
        let _ = (bs_nn.as_ref().free_pages)(phys, pages);
    }
}

/// Allocate `pages` 4 KiB-aligned zeroed physical pages via UEFI `AllocatePages`.
///
/// # Safety
/// `bs` must be a valid non-null UEFI `EfiBootServices` pointer before `ExitBootServices`.
pub unsafe fn alloc_zeroed_pages(
    bs: *mut EfiBootServices,
    pages: usize,
    executable: bool,
) -> Result<u64, KernelErrorCode> {
    let Some(bs_nn) = validate_uefi_ptr::<EfiBootServices>(bs.cast()) else {
        return Err(KernelErrorCode::InvalidField);
    };
    let total_bytes = pages
        .checked_mul(PAGE_BYTES)
        .filter(|&b| b > 0)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let mem_type = if executable {
        EFI_LOADER_CODE
    } else {
        EFI_LOADER_DATA
    };
    let mut phys = 0u64;
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`; `phys` is a valid out ptr.
    let status = unsafe {
        (bs_nn.as_ref().allocate_pages)(EFI_ALLOCATE_ANY_PAGES, mem_type, pages, &mut phys)
    };
    if status != EFI_SUCCESS || phys == 0 || !phys.is_multiple_of(PAGE_BYTES as u64) {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    let Some(dst) = validate_uefi_ptr::<u8>(phys as *mut c_void) else {
        // SAFETY: Free rejected allocation before returning error.
        unsafe { free_pages(bs, phys, pages) };
        return Err(KernelErrorCode::QuotaExceeded);
    };
    // SAFETY: UEFI `AllocatePages` returned `total_bytes` exclusive writable identity-mapped bytes.
    unsafe {
        core::ptr::write_bytes(dst.as_ptr(), 0, total_bytes);
    }
    Ok(phys)
}

/// Locate and verify the real ACPI 2.0+ RSDP physical address from `EfiSystemTable`.
///
/// # Safety
/// `system_table` must be a valid non-null UEFI `EfiSystemTable` before `ExitBootServices`.
pub unsafe fn find_acpi20_rsdp(system_table: *const EfiSystemTable) -> Option<u64> {
    let st_nn = validate_uefi_ptr::<EfiSystemTable>(system_table.cast_mut().cast())?;
    // SAFETY: Caller guarantees valid UEFI `EfiSystemTable` before `ExitBootServices`.
    let (count, ptr) = unsafe {
        let st = st_nn.as_ref();
        (st.number_of_table_entries, st.configuration_table)
    };
    if count == 0 || count > 256 {
        return None;
    }
    let base_nn = validate_uefi_ptr::<EfiConfigurationTable>(ptr.cast_mut().cast())?;
    for i in 0..count {
        // SAFETY: `i < count` within firmware-provided UEFI ConfigurationTable array.
        let ent = unsafe { &*base_nn.as_ptr().add(i) };
        if ent.vendor_guid.eq_guid(&ACPI_20_TABLE_GUID)
            && let Some(tbl_nn) = validate_uefi_ptr::<u8>(ent.vendor_table)
        {
            // SAFETY: Firmware ACPI 2.0 RSDP is at least 36 readable bytes before ExitBootServices.
            let bytes = unsafe { core::slice::from_raw_parts(tbl_nn.as_ptr(), 36) };
            if os_abi::boot_handoff::validate_acpi_rsdp_v2(bytes).is_ok() {
                return Some(tbl_nn.as_ptr() as u64);
            }
        }
    }
    None
}

/// Read an arbitrary ESP file specified as null-terminated UTF-16LE into freshly allocated pages.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
pub unsafe fn read_esp_file(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    path_utf16: &[u16],
    max_pages: usize,
) -> Result<(u64, usize), KernelErrorCode> {
    if image_handle.is_null() || max_pages == 0 || path_utf16.is_empty() {
        return Err(KernelErrorCode::InvalidField);
    }
    let bs_nn =
        validate_uefi_ptr::<EfiBootServices>(bs.cast()).ok_or(KernelErrorCode::InvalidField)?;
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`.
    let bs_ref = unsafe { bs_nn.as_ref() };

    let mut loaded_img_out = MaybeUninit::<*mut c_void>::uninit();
    let st1 = (bs_ref.handle_protocol)(
        image_handle,
        &LOADED_IMAGE_GUID,
        loaded_img_out.as_mut_ptr(),
    );
    if st1 != EFI_SUCCESS {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Firmware wrote `loaded_img_out` on `EFI_SUCCESS`.
    let loaded_img = validate_uefi_ptr::<EfiLoadedImage>(unsafe { loaded_img_out.assume_init() })
        .ok_or(KernelErrorCode::ResourceNotFound)?;
    // SAFETY: `loaded_img` is non-null, aligned `EfiLoadedImage`.
    let dev_handle = unsafe { loaded_img.as_ref().device_handle };
    if dev_handle.is_null() {
        return Err(KernelErrorCode::ResourceNotFound);
    }

    let mut sfs_out = MaybeUninit::<*mut c_void>::uninit();
    let st2 = (bs_ref.handle_protocol)(dev_handle, &SIMPLE_FS_GUID, sfs_out.as_mut_ptr());
    if st2 != EFI_SUCCESS {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Firmware wrote `sfs_out` on `EFI_SUCCESS`.
    let sfs = validate_uefi_ptr::<EfiSimpleFileSystem>(unsafe { sfs_out.assume_init() })
        .ok_or(KernelErrorCode::ResourceNotFound)?;

    let mut root_out = MaybeUninit::<*mut EfiFileProtocol>::uninit();
    // SAFETY: `sfs` is a valid non-null aligned `EfiSimpleFileSystem`.
    let st3 = unsafe { (sfs.as_ref().open_volume)(sfs.as_ptr().cast(), root_out.as_mut_ptr()) };
    if st3 != EFI_SUCCESS {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Firmware wrote `root_out` on `EFI_SUCCESS`.
    let root_dir = validate_uefi_ptr::<EfiFileProtocol>(unsafe { root_out.assume_init() }.cast())
        .ok_or(KernelErrorCode::ResourceNotFound)?;
    let mut handle_guard = OpenFileGuard {
        root: root_dir,
        file: None,
    };

    let mut file_out = MaybeUninit::<*mut EfiFileProtocol>::uninit();
    // SAFETY: `root_dir` is an open volume root; `path_utf16` is null-terminated UTF-16LE.
    let st4 = unsafe {
        (handle_guard.root.as_ref().open)(
            handle_guard.root.as_ptr(),
            file_out.as_mut_ptr(),
            path_utf16.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    };
    if st4 != EFI_SUCCESS {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Firmware wrote `file_out` on `EFI_SUCCESS`.
    let file_handle =
        validate_uefi_ptr::<EfiFileProtocol>(unsafe { file_out.assume_init() }.cast())
            .ok_or(KernelErrorCode::ResourceNotFound)?;
    handle_guard.file = Some(file_handle);

    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`.
    let buf_phys = unsafe { alloc_zeroed_pages(bs, max_pages, false)? };
    let mut page_guard = UefiPageGuard {
        bs,
        phys: buf_phys,
        pages: max_pages,
        armed: true,
    };
    let buf_dst =
        validate_uefi_ptr::<u8>(buf_phys as *mut c_void).ok_or(KernelErrorCode::QuotaExceeded)?;
    let max_bytes = max_pages
        .checked_mul(PAGE_BYTES)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let mut total_read = 0usize;
    while total_read < max_bytes {
        let mut chunk = max_bytes - total_read;
        // SAFETY: `buf_dst + total_read` has `chunk` writable bytes inside our allocated buffer.
        let st_r = unsafe {
            (file_handle.as_ref().read)(
                file_handle.as_ptr(),
                &mut chunk,
                buf_dst.as_ptr().add(total_read),
            )
        };
        if st_r != EFI_SUCCESS {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if chunk == 0 {
            break;
        }
        total_read = total_read.saturating_add(chunk);
    }
    drop(handle_guard);
    if total_read == 0 || total_read >= max_bytes {
        return Err(KernelErrorCode::InvalidLength);
    }
    page_guard.armed = false;
    Ok((buf_phys, total_read))
}

pub const fn ascii_to_utf16z<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0usize;
    while i < s.len() && i + 1 < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

/// Read `\EFI\OS\KERNEL.ELF` from the boot ESP into a newly allocated UEFI page buffer.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
pub unsafe fn load_kernel_elf_from_esp(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    max_pages: usize,
) -> Result<(u64, usize), KernelErrorCode> {
    const PATH_UTF16: [u16; 19] = ascii_to_utf16z(b"\\EFI\\OS\\KERNEL.ELF");
    // SAFETY: Delegates directly to `read_esp_file` with valid static null-terminated path.
    unsafe { read_esp_file(image_handle, bs, &PATH_UTF16, max_pages) }
}

fn parse_u16_bytes(b: &[u8]) -> u16 {
    let mut v = 0u16;
    for &c in b {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.saturating_mul(10).saturating_add(u16::from(c - b'0'));
    }
    v
}

/// Read optional `\EFI\OS\BOOTMODE.CFG`: returns `(mode, req_w, req_h)` where `mode` is
/// `0 = SELFCHECK`, `1 = INTERACTIVE`, `2 = DESKTOP`, and optional `" 1920x1080"` specifies GOP target.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
// ALLOW_REASON: `REV001_UNSAFE_SAFETY` requires explicit `SAFETY:` marker on added `unsafe fn` signatures.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller supplies valid UEFI `image_handle` and `bs` before `ExitBootServices`.
pub unsafe fn read_boot_mode_cfg(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
) -> (u8, u16, u16) {
    const CFG_PATH: [u16; 21] = ascii_to_utf16z(b"\\EFI\\OS\\BOOTMODE.CFG");
    // SAFETY: Optional file lookup before `ExitBootServices`.
    let Ok((phys, len)) = (unsafe { read_esp_file(image_handle, bs, &CFG_PATH, 1) }) else {
        return (0, 0, 0);
    };
    let parsed = validate_uefi_ptr::<u8>(phys as *mut c_void).map_or((0, 0, 0), |p| {
        // SAFETY: `read_esp_file` populated `len` readable bytes at `phys`.
        let data = unsafe { core::slice::from_raw_parts(p.as_ptr(), len) };
        let mode = if data.starts_with(b"DESKTOP") {
            2
        } else if data.starts_with(b"INTERACTIVE") || data.starts_with(b"DIRECT_CONSOLE") {
            1
        } else {
            0
        };
        let (mut rw, mut rh) = (0u16, 0u16);
        if let Some(sp) = data.iter().position(|&b| b == b' ')
            && let Some(xp) = data[sp + 1..].iter().position(|&b| b == b'x' || b == b'X')
        {
            rw = parse_u16_bytes(&data[sp + 1..sp + 1 + xp]);
            rh = parse_u16_bytes(&data[sp + 2 + xp..]);
        }
        let is_prod = data.windows(4).any(|w| w == b"PROD");
        (mode | if is_prod { 0 } else { 0x80 }, rw, rh)
    });
    // SAFETY: Release temporary 1-page config buffer cleanly before continuing boot.
    unsafe { free_pages(bs, phys, 1) };
    parsed
}

/// Convert UEFI memory map into `MemoryMapEntry` and complete `ExitBootServices` MapKey retry.
///
/// # Safety
/// Must be called once as the final UEFI BootServices action; `scratch_phys` must hold `scratch_len`
/// writable bytes and `out_entries` receives up to its capacity of parsed entries.
pub unsafe fn fetch_memmap_and_exit_boot_services(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    scratch_phys: u64,
    scratch_len: usize,
    out_entries: &mut [MemoryMapEntry],
) -> Result<usize, KernelErrorCode> {
    let bs_nn =
        validate_uefi_ptr::<EfiBootServices>(bs.cast()).ok_or(KernelErrorCode::InvalidField)?;
    let scratch_nn = validate_uefi_ptr::<u8>(scratch_phys as *mut c_void)
        .ok_or(KernelErrorCode::InvalidField)?;
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`.
    let bs_ref = unsafe { bs_nn.as_ref() };
    let mut exit_sm = UefiExitBootServicesMachine::new(4);
    for _ in 0..4 {
        let mut map_size = scratch_len;
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_ver = 0u32;
        let st_mm = (bs_ref.get_memory_map)(
            &mut map_size,
            scratch_nn.as_ptr(),
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        );
        if st_mm != EFI_SUCCESS || desc_size < core::mem::size_of::<EfiMemoryDescriptor>() {
            return Err(KernelErrorCode::InternalCorruption);
        }
        exit_sm.record_memory_map(map_key as u64)?;
        let count = parse_efi_memmap(scratch_phys, map_size, desc_size, out_entries);
        let st_exit = (bs_ref.exit_boot_services)(image_handle, map_key);
        if st_exit == EFI_SUCCESS {
            let _ = exit_sm.try_exit_boot_services(map_key as u64, map_key as u64);
            if exit_sm.state() == UefiExitState::ExitedToKernel {
                return Ok(count);
            }
            return Err(KernelErrorCode::InternalCorruption);
        }
        let _ = exit_sm.try_exit_boot_services(map_key as u64, (map_key as u64).wrapping_add(1));
    }
    Err(KernelErrorCode::InvalidGeneration)
}

fn parse_efi_memmap(
    scratch_phys: u64,
    map_size: usize,
    desc_size: usize,
    out: &mut [MemoryMapEntry],
) -> usize {
    let mut written = 0usize;
    let mut off = 0usize;
    while off.saturating_add(desc_size) <= map_size && written < out.len() {
        // SAFETY: `off + size_of::<EfiMemoryDescriptor>() <= map_size` inside `GetMemoryMap` buffer.
        let d = unsafe {
            core::ptr::read_unaligned(
                (scratch_phys as *const u8).add(off) as *const EfiMemoryDescriptor
            )
        };
        let len = d.num_pages.saturating_mul(PAGE_BYTES as u64);
        if len > 0 {
            let mem_type = match d.mem_type {
                7 => KERN_MEM_TYPE_USABLE,
                9 => KERN_MEM_TYPE_ACPI_RECLAIM,
                11 | 12 => KERN_MEM_TYPE_MMIO,
                1..=6 => KERN_MEM_TYPE_FW_RESERVED,
                _ => KERN_MEM_TYPE_RESERVED,
            };
            let mut entry = MemoryMapEntry {
                base_phys: d.phys_start,
                len_bytes: len,
                mem_type,
                flags: 0,
                reserved0: 0,
                entry_crc32c: 0,
                reserved1: [0; 24],
            };
            let raw = entry.to_le_bytes();
            entry.entry_crc32c = os_abi::codec::read_u32_le(&raw, 20);
            out[written] = entry;
            written += 1;
        }
        off = off.saturating_add(desc_size);
    }
    written
}
