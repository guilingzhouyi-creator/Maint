//! External read-only boot image catalog (`GEX2`) and RO/RX template staging for UEFI handoff.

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

use super::uefi_cpl3::{LoadedEspElf, load_and_parse_esp_elf};
use super::uefi_fs::{EfiBootServices, alloc_zeroed_pages};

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
        if let Some(d_elf) =
            unsafe { load_and_parse_esp_elf(image_handle, bs, name_ascii, max_pages, validator)? }
        {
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
    let active_bytes =
        usize::from(EXT_CATALOG_HEADER_BYTES) + ext_count * usize::from(EXT_CATALOG_ENTRY_STRIDE);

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
