//! Minimal pure-Rust UEFI PE32+ protocol bindings (`LoadedImage`, `SimpleFileSystem`, `File`,
//! `AllocatePages`, `FreePages`, `GetMemoryMap`, `ExitBootServices`) with `NonNull` alignment checks
//! and RAII error-path cleanup. Zero external `uefi` crate dependencies.

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_handoff::{UefiExitBootServicesMachine, UefiExitState, normalize_memory_map};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{parse_bootmode_cfg_strict, parse_efi_memmap_raw};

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

/// Read optional `\EFI\OS\BOOTMODE.CFG`: returns `(mode_flags, req_w, req_h)` using strict
/// whitespace-delimited token matching (zero substring authorization).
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
        parse_bootmode_cfg_strict(data)
    });
    // SAFETY: Release temporary 1-page config buffer cleanly before continuing boot.
    unsafe { free_pages(bs, phys, 1) };
    parsed
}

/// Convert and normalize UEFI memory map BEFORE completing `ExitBootServices` MapKey retry.
///
/// # Safety
/// Must be called once as the final UEFI BootServices action; `scratch_phys` must hold `scratch_len`
/// writable bytes and `raw_entries` / `norm_entries` receive parsed/normalized records.
pub unsafe fn fetch_memmap_and_exit_boot_services(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    scratch_phys: u64,
    scratch_len: usize,
    raw_entries: &mut [MemoryMapEntry],
    norm_entries: &mut [MemoryMapEntry],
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
        // SAFETY: `GetMemoryMap` wrote `map_size <= scratch_len` valid bytes into `scratch_nn`.
        let raw_slice =
            unsafe { core::slice::from_raw_parts(scratch_nn.as_ptr(), map_size.min(scratch_len)) };
        let raw_count = parse_efi_memmap_raw(raw_slice, desc_size, raw_entries)?;
        let norm_count = normalize_memory_map(&raw_entries[..raw_count], norm_entries)?;
        let st_exit = (bs_ref.exit_boot_services)(image_handle, map_key);
        if st_exit == EFI_SUCCESS {
            let _ = exit_sm.try_exit_boot_services(map_key as u64, map_key as u64);
            if exit_sm.state() == UefiExitState::ExitedToKernel {
                return Ok(norm_count);
            }
            return Err(KernelErrorCode::InternalCorruption);
        }
        let _ = exit_sm.try_exit_boot_services(map_key as u64, (map_key as u64).wrapping_add(1));
    }
    Err(KernelErrorCode::InvalidGeneration)
}

// ── Consolidated Submodule: `uefi_ext_catalog` ─────────────────────────────────────
/// External read-only boot image catalog (`GEX2`) and RO/RX template staging for UEFI handoff.
#[cfg(target_os = "uefi")]
pub(super) mod uefi_ext_catalog {
    use core::ffi::c_void;

    use os_abi::boot_image_catalog::{
        ABI_EXT_CATALOG_MAGIC, BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP,
        BOOT_IMAGE_ID_DEVMGRD, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
        BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED, BootImageEntry, EXT_CATALOG_ENTRY_STRIDE,
        EXT_CATALOG_HEADER_BYTES, EXT_CATALOG_PROTO_V1, ExternalBootCatalogHeader,
    };
    use os_abi::codec::crc32c_update;
    use os_abi::constants::*;
    use os_abi::crypto::sha256;
    use os_abi::error::KernelErrorCode;
    use os_abi::operation_abi::ProcessRealm;
    use os_boot_uefi::{
        PageFrameSink, PageTableBuilder, parse_and_validate_daemon_elf64,
        parse_and_validate_gpudrv_elf64, parse_and_validate_inputdrv_elf64,
    };

    use super::super::uefi_cpl3::{LoadedEspElf, load_and_parse_esp_elf};
    use super::super::uefi_fs::{EfiBootServices, alloc_zeroed_pages};

    type ElfValidatorFn = fn(&[u8]) -> Result<os_boot_uefi::Elf64ParsedImage, KernelErrorCode>;

    const EXT_TEMPLATE_SPECS: [(
        &[u8],
        u16,
        ProcessRealm,
        u16,
        u64,
        usize,
        u16,
        ElfValidatorFn,
    ); 7] = [
        (
            b"LOGD.ELF",
            BOOT_IMAGE_ID_LOGD,
            ProcessRealm::SystemDaemon,
            DOMAIN_LOGD,
            KERN_DAEMON_LOGD_STACK_GUARD_VA,
            KERN_DAEMON_LOGD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DAEMON_LOGD_STACK_PAGES as u16,
            parse_and_validate_daemon_elf64,
        ),
        (
            b"STORAGED.ELF",
            BOOT_IMAGE_ID_STORAGED,
            ProcessRealm::SystemDaemon,
            DOMAIN_STORAGE,
            KERN_DAEMON_STORAGED_STACK_GUARD_VA,
            KERN_DAEMON_STORAGED_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DAEMON_STORAGED_STACK_PAGES as u16,
            parse_and_validate_daemon_elf64,
        ),
        (
            b"COMPD.ELF",
            BOOT_IMAGE_ID_COMPD,
            ProcessRealm::SystemDaemon,
            DOMAIN_COMPOSITOR,
            KERN_DAEMON_COMPD_STACK_GUARD_VA,
            KERN_DAEMON_COMPD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DAEMON_COMPD_STACK_PAGES as u16,
            parse_and_validate_daemon_elf64,
        ),
        (
            b"DEVMGRD.ELF",
            BOOT_IMAGE_ID_DEVMGRD,
            ProcessRealm::SystemDaemon,
            DOMAIN_DEVMGR,
            KERN_DAEMON_DEVMGRD_STACK_GUARD_VA,
            KERN_DAEMON_DEVMGRD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DAEMON_DEVMGRD_STACK_PAGES as u16,
            parse_and_validate_daemon_elf64,
        ),
        (
            b"FONTD.ELF",
            BOOT_IMAGE_ID_FONTD,
            ProcessRealm::SystemDaemon,
            DOMAIN_FONT,
            KERN_DAEMON_FONTD_STACK_GUARD_VA,
            KERN_DAEMON_FONTD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DAEMON_FONTD_STACK_PAGES as u16,
            parse_and_validate_daemon_elf64,
        ),
        (
            b"INPUTDRV.ELF",
            BOOT_IMAGE_ID_INPUTDRV,
            ProcessRealm::DriverHost,
            DOMAIN_INPUT,
            KERN_DRV_INPUT_STACK_GUARD_VA,
            KERN_DRV_INPUT_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DRV_INPUT_STACK_PAGES as u16,
            parse_and_validate_inputdrv_elf64,
        ),
        (
            b"GPUDRV.ELF",
            BOOT_IMAGE_ID_GPUDRV,
            ProcessRealm::DriverHost,
            DOMAIN_COMPOSITOR,
            KERN_DRV_GPU_STACK_GUARD_VA,
            KERN_DRV_GPU_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            KERN_DRV_GPU_STACK_PAGES as u16,
            parse_and_validate_gpudrv_elf64,
        ),
    ];

    /// Stage pre-verified zero-copy RO/RX segment templates into HHDM and publish the single
    /// canonical CRC32C-sealed external read-only boot catalog (`GEX2`, >4 entries).
    ///
    /// # Safety
    /// Must be called before `ExitBootServices` with valid UEFI handles and mapped kernel PML4.
    // ALLOW_REASON: bare-metal UEFI catalog publisher takes pre-loaded ELF handles directly without heap and satisfies `REV001_UNSAFE_SAFETY`.
    #[allow(clippy::too_many_arguments, clippy::unnecessary_safety_comment)]
    // SAFETY: Caller invokes before `ExitBootServices` with valid UEFI handles and mapped kernel PML4.
    pub(crate) unsafe fn stage_external_boot_catalog<S: PageFrameSink>(
        image_handle: *mut c_void,
        bs: *mut EfiBootServices,
        sink: &mut S,
        kernel_pml4_phys: u64,
        con_elf: &LoadedEspElf,
        desk_elf: Option<&LoadedEspElf>,
    ) -> Result<u64, KernelErrorCode> {
        let mut ext_entries = [BootImageEntry::EMPTY; 12];
        let mut ext_count = 0usize;

        // SAFETY: `bs` is valid before `ExitBootServices`.
        ext_entries[ext_count] = unsafe {
            stage_template_image(
                bs,
                BOOT_IMAGE_ID_CONSOLE,
                ProcessRealm::UserApplication,
                DOMAIN_CONSOLE,
                KERN_USER_CONSOLE_STACK_GUARD_VA,
                KERN_USER_CONSOLE_STACK_PAGES as u16,
                con_elf.bytes(),
                &con_elf.parsed,
            )?
        };
        ext_count += 1;

        if let Some(d_elf) = desk_elf {
            // SAFETY: `bs` is valid before `ExitBootServices`.
            ext_entries[ext_count] = unsafe {
                stage_template_image(
                    bs,
                    BOOT_IMAGE_ID_DESKTOP,
                    ProcessRealm::UserSession,
                    DOMAIN_CONSOLE,
                    KERN_USER_DESKTOP_STACK_GUARD_VA,
                    KERN_USER_DESKTOP_STACK_PAGES as u16,
                    d_elf.bytes(),
                    &d_elf.parsed,
                )?
            };
            ext_count += 1;
        }

        for &(name_ascii, img_id, realm, dom_id, guard_va, max_pages, stack_pages, validator) in
            &EXT_TEMPLATE_SPECS
        {
            // SAFETY: Optional Ring 1 daemon / DriverHost ELF read from ESP before `ExitBootServices`.
            if let Some(d_elf) = unsafe {
                load_and_parse_esp_elf(image_handle, bs, name_ascii, max_pages, validator)?
            } {
                // SAFETY: `bs` is valid before `ExitBootServices`.
                let ent = unsafe {
                    stage_template_image(
                        bs,
                        img_id,
                        realm,
                        dom_id,
                        guard_va,
                        stack_pages,
                        d_elf.bytes(),
                        &d_elf.parsed,
                    )?
                };
                ext_entries[ext_count] = ent;
                ext_count += 1;
            }
        }

        // SAFETY: Allocate 1 zeroed 4 KiB reserved page (`EFI_LOADER_DATA` -> `KERN_MEM_TYPE_FW_RESERVED`) for `GEX2`.
        let ext_catalog_phys = unsafe { alloc_zeroed_pages(bs, 1, false)? };
        {
            let mut kpt = PageTableBuilder::from_existing(sink, kernel_pml4_phys);
            kpt.ensure_hhdm_2m_range(KERN_HHDM_OFFSET, ext_catalog_phys, ABI_PAGE_BYTES as u64)?;
        }
        let active_bytes = usize::from(EXT_CATALOG_HEADER_BYTES)
            + ext_count * usize::from(EXT_CATALOG_ENTRY_STRIDE);

        // SAFETY: `ext_catalog_phys` is our exclusive zeroed 4 KiB physical page before `ExitBootServices`.
        unsafe {
            core::ptr::write(
                ext_catalog_phys as *mut ExternalBootCatalogHeader,
                ExternalBootCatalogHeader {
                    magic: ABI_EXT_CATALOG_MAGIC,
                    protocol_ver: EXT_CATALOG_PROTO_V1,
                    header_bytes: EXT_CATALOG_HEADER_BYTES,
                    entry_stride: EXT_CATALOG_ENTRY_STRIDE,
                    entry_count: ext_count as u16,
                    max_pages: 1,
                    reserved0: 0,
                    source_gen: 1,
                    total_bytes: active_bytes as u32,
                    required_caps_mask: 0,
                    optional_caps_mask: 0,
                    header_and_entries_crc32c: 0,
                    reserved1: 0,
                    reserved2: [0; 2],
                },
            );
            core::ptr::copy_nonoverlapping(
                ext_entries.as_ptr(),
                (ext_catalog_phys + 64) as *mut BootImageEntry,
                ext_count,
            );
            let ext_buf = core::slice::from_raw_parts(ext_catalog_phys as *const u8, active_bytes);
            let crc = crc32c_update(crc32c_update(0, &ext_buf[..40]), &ext_buf[44..]);
            core::ptr::write((ext_catalog_phys + 40) as *mut u32, crc);
        }

        Ok(ext_catalog_phys)
    }

    // ALLOW_REASON: zero-heap UEFI boot staging passes scalar descriptors directly to avoid code duplication.
    #[allow(clippy::too_many_arguments, clippy::unnecessary_safety_comment)]
    #[inline(never)]
    // SAFETY: Caller passes valid pre-ExitBootServices `bs` pointer and verified `Elf64ParsedImage`.
    unsafe fn stage_template_image(
        bs: *mut EfiBootServices,
        image_id: u16,
        realm: ProcessRealm,
        domain_id: u16,
        stack_guard_va: u64,
        stack_pages: u16,
        bytes: &[u8],
        parsed: &os_boot_uefi::Elf64ParsedImage,
    ) -> Result<BootImageEntry, KernelErrorCode> {
        os_boot_uefi::validate_template_segments(parsed)?;
        let mut ent = BootImageEntry {
            image_id,
            default_realm: realm as u8,
            flags: 0,
            domain_id,
            stack_pages,
            entry_vaddr: parsed.entry_vaddr,
            stack_guard_va,
            ..BootImageEntry::EMPTY
        };
        let hash = sha256(bytes);
        ent.image_hash_lo = u64::from_le_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        for idx in 0..parsed.load_count {
            let seg = parsed.load_segments[idx];
            let seg_va = seg.vaddr & !(ABI_PAGE_BYTES as u64 - 1);
            let page_off = (seg.vaddr & (ABI_PAGE_BYTES as u64 - 1)) as usize;
            let pages = page_off
                .saturating_add(seg.mem_len as usize)
                .div_ceil(ABI_PAGE_BYTES);
            if (seg.flags & os_abi::boot_handoff::ELF_PF_W) != 0 {
                (ent.rw_vaddr, ent.rw_pages) = (seg_va, pages as u16);
                continue;
            }
            // SAFETY: Allocates immutable 4 KiB-aligned RO/RX template pages before ExitBootServices.
            let phys = unsafe { alloc_zeroed_pages(bs, pages, false)? };
            let flen = seg.file_len as usize;
            if flen > 0 {
                let foff = parsed.file_offsets[idx] as usize;
                // SAFETY: Bounds validated by ELF64 parser.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr().add(foff),
                        (phys as *mut u8).add(page_off),
                        flen,
                    )
                };
            }
            if (seg.flags & os_abi::boot_handoff::ELF_PF_X) != 0 {
                (ent.rx_vaddr, ent.rx_phys, ent.rx_pages) = (seg_va, phys, pages as u16);
            } else {
                (ent.ro_vaddr, ent.ro_phys, ent.ro_pages) = (seg_va, phys, pages as u16);
            }
        }
        Ok(ent)
    }
}

// ── Consolidated Submodule: `uefi_proto` ─────────────────────────────────────
/// Minimal pure-Rust UEFI protocol C ABI types, GUIDs, and non-null/aligned pointer validators.
#[cfg(target_os = "uefi")]
pub(super) mod uefi_proto {
    use core::ffi::c_void;
    use core::ptr::NonNull;

    pub(crate) const EFI_SUCCESS: usize = 0;
    pub(crate) const EFI_ALLOCATE_ANY_PAGES: u32 = 0;
    pub(crate) const EFI_LOADER_CODE: u32 = 1;
    pub(crate) const EFI_LOADER_DATA: u32 = 2;
    pub(crate) const EFI_FILE_MODE_READ: u64 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct EfiGuid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub(crate) const LOADED_IMAGE_GUID: EfiGuid = EfiGuid {
        data1: 0x5B1B_31A1,
        data2: 0x9562,
        data3: 0x11D2,
        data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
    };

    pub(crate) const SIMPLE_FS_GUID: EfiGuid = EfiGuid {
        data1: 0x964E_5B22,
        data2: 0x6459,
        data3: 0x11D2,
        data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
    };

    /// ACPI 2.0+ RSDP UEFI Configuration Table GUID (`8868E871-E4F1-11D3-BC22-0080C73C8881`).
    pub(crate) const ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
        data1: 0x8868_E871,
        data2: 0xE4F1,
        data3: 0x11D3,
        data4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
    };

    impl EfiGuid {
        #[inline]
        #[must_use]
        pub const fn eq_guid(&self, other: &Self) -> bool {
            self.data1 == other.data1
                && self.data2 == other.data2
                && self.data3 == other.data3
                && self.data4[0] == other.data4[0]
                && self.data4[1] == other.data4[1]
                && self.data4[2] == other.data4[2]
                && self.data4[3] == other.data4[3]
                && self.data4[4] == other.data4[4]
                && self.data4[5] == other.data4[5]
                && self.data4[6] == other.data4[6]
                && self.data4[7] == other.data4[7]
        }
    }

    #[repr(C)]
    pub(crate) struct EfiTableHeader {
        _hdr: [u64; 3],
    }

    pub(crate) type FnAllocatePages = extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize;
    pub(crate) type FnFreePages = extern "efiapi" fn(u64, usize) -> usize;
    pub(crate) type FnGetMemoryMap =
        extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize;
    pub(crate) type FnHandleProtocol =
        extern "efiapi" fn(*mut c_void, *const EfiGuid, *mut *mut c_void) -> usize;
    pub(crate) type FnLocateProtocol =
        extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> usize;
    pub(crate) type FnExitBootServices = extern "efiapi" fn(*mut c_void, usize) -> usize;
    pub(crate) type FnOpenVolume =
        extern "efiapi" fn(*mut c_void, *mut *mut EfiFileProtocol) -> usize;
    pub(crate) type FnFileOpen = extern "efiapi" fn(
        *mut EfiFileProtocol,
        *mut *mut EfiFileProtocol,
        *const u16,
        u64,
        u64,
    ) -> usize;
    pub(crate) type FnFileClose = extern "efiapi" fn(*mut EfiFileProtocol) -> usize;
    pub(crate) type FnFileRead =
        extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> usize;

    #[repr(C)]
    pub struct EfiBootServices {
        hdr: EfiTableHeader,
        _raise_tpl: usize,
        _restore_tpl: usize,
        pub(crate) allocate_pages: FnAllocatePages,
        pub(crate) free_pages: FnFreePages,
        pub(crate) get_memory_map: FnGetMemoryMap,
        _alloc_pool: usize,
        _free_pool: usize,
        _events: [usize; 6],
        _install_proto: usize,
        _reinstall_proto: usize,
        _uninstall_proto: usize,
        pub(crate) handle_protocol: FnHandleProtocol,
        _reserved: usize,
        _register_notify: usize,
        _locate_handle: usize,
        _locate_dev_path: usize,
        _install_cfg: usize,
        _load_image: usize,
        _start_image: usize,
        _exit: usize,
        _unload_image: usize,
        pub(crate) exit_boot_services: FnExitBootServices,
        _misc_and_open: [usize; 10],
        pub locate_protocol: FnLocateProtocol,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct EfiTime {
        pub year: u16,
        pub month: u8,
        pub day: u8,
        pub hour: u8,
        pub minute: u8,
        pub second: u8,
        pub pad1: u8,
        pub nanosecond: u32,
        pub timezone: i16,
        pub daylight: u8,
        pub pad2: u8,
    }

    impl EfiTime {
        pub(crate) const ZERO: Self = Self {
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            pad1: 0,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
            pad2: 0,
        };
    }

    pub(crate) type FnGetTime = extern "efiapi" fn(*mut EfiTime, *mut c_void) -> usize;

    #[repr(C)]
    pub struct EfiRuntimeServices {
        hdr: EfiTableHeader,
        pub(crate) get_time: FnGetTime,
    }

    #[repr(C)]
    pub struct EfiConfigurationTable {
        pub vendor_guid: EfiGuid,
        pub vendor_table: *mut c_void,
    }

    #[repr(C)]
    pub struct EfiSystemTable {
        _prefix: [usize; 11],
        pub runtime_services: *mut EfiRuntimeServices,
        pub boot_services: *mut EfiBootServices,
        pub number_of_table_entries: usize,
        pub configuration_table: *const EfiConfigurationTable,
    }

    #[repr(C)]
    pub(crate) struct EfiLoadedImage {
        _prefix: [usize; 3],
        pub(crate) device_handle: *mut c_void,
    }

    #[repr(C)]
    pub(crate) struct EfiSimpleFileSystem {
        revision: u64,
        pub(crate) open_volume: FnOpenVolume,
    }

    #[repr(C)]
    pub(crate) struct EfiFileProtocol {
        revision: u64,
        pub(crate) open: FnFileOpen,
        pub(crate) close: FnFileClose,
        _delete: usize,
        pub(crate) read: FnFileRead,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct EfiMemoryDescriptor {
        pub(crate) mem_type: u32,
        _pad: u32,
        pub(crate) phys_start: u64,
        virt_start: u64,
        pub(crate) num_pages: u64,
        attr: u64,
    }

    /// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (`9042A9DE-23DC-4A38-96FB-7ADED080516A`).
    pub(crate) const EFI_GOP_GUID: EfiGuid = EfiGuid {
        data1: 0x9042_A9DE,
        data2: 0x23DC,
        data3: 0x4A38,
        data4: [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
    };

    #[repr(C)]
    pub(crate) struct EfiGopModeInfo {
        pub(crate) version: u32,
        pub(crate) horizontal_resolution: u32,
        pub(crate) vertical_resolution: u32,
        pub(crate) pixel_format: u32,
        pub(crate) pixel_information: [u32; 4],
        pub(crate) pixels_per_scan_line: u32,
    }

    #[repr(C)]
    pub(crate) struct EfiGopMode {
        pub(crate) max_mode: u32,
        pub(crate) mode: u32,
        pub(crate) info: *const EfiGopModeInfo,
        pub(crate) size_of_info: usize,
        pub(crate) frame_buffer_base: u64,
        pub(crate) frame_buffer_size: usize,
    }

    pub(crate) type FnGopQueryMode =
        extern "efiapi" fn(*mut c_void, u32, *mut usize, *mut *const EfiGopModeInfo) -> usize;
    pub(crate) type FnGopSetMode = extern "efiapi" fn(*mut c_void, u32) -> usize;

    #[repr(C)]
    pub(crate) struct EfiGraphicsOutputProtocol {
        pub(crate) query_mode: FnGopQueryMode,
        pub(crate) set_mode: FnGopSetMode,
        _blt: usize,
        pub(crate) mode: *const EfiGopMode,
    }

    #[inline]
    #[must_use]
    pub(crate) fn validate_uefi_ptr<T>(ptr: *mut c_void) -> Option<NonNull<T>> {
        NonNull::new(ptr.cast::<T>()).filter(|p| p.as_ptr().is_aligned())
    }
}
