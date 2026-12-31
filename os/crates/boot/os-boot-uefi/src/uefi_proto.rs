//! Minimal pure-Rust UEFI protocol C ABI types, GUIDs, and non-null/aligned pointer validators.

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
pub(crate) type FnOpenVolume = extern "efiapi" fn(*mut c_void, *mut *mut EfiFileProtocol) -> usize;
pub(crate) type FnFileOpen = extern "efiapi" fn(
    *mut EfiFileProtocol,
    *mut *mut EfiFileProtocol,
    *const u16,
    u64,
    u64,
) -> usize;
pub(crate) type FnFileClose = extern "efiapi" fn(*mut EfiFileProtocol) -> usize;
pub(crate) type FnFileRead = extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> usize;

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
