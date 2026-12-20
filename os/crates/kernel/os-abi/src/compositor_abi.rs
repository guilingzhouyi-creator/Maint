//! Zero-copy compositor layer descriptors, shared-memory console portal, and initial CPL3
//! user process handoff ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, CRC32C-sealed).

use crate::codec::{crc32c_abi, is_all_zero, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_COMPOSITOR_LAYER_MAGIC, ABI_CONSOLE_PORTAL_MAGIC, ABI_INIT_USER_MAGIC, ABI_PAGE_BYTES_U64,
    ABI_VERSION, KERN_FB_MAX_BYTES, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use crate::display_abi::DirtyRectV2;
use crate::error::KernelErrorCode;

/// Compositor Z-layer hierarchy enforcing trusted approval non-occlusion.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompositorLayerKind {
    Layer0ClientFullscreen = 0,
    Layer1FloatingPopover = 1,
    Layer2TrustedApproval = 2,
}

impl CompositorLayerKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Layer0ClientFullscreen),
            1 => Some(Self::Layer1FloatingPopover),
            2 => Some(Self::Layer2TrustedApproval),
            _ => None,
        }
    }
}

/// Flags for `ConsoleShmPortalHeaderV2::boot_mode_flags`.
pub const CONSOLE_PORTAL_FLAG_INTERACTIVE: u32 = 1 << 0;
pub const CONSOLE_PORTAL_FLAG_SELFCHECK: u32 = 1 << 1;
pub const CONSOLE_PORTAL_FLAG_HAS_GOP: u32 = 1 << 2;
pub const CONSOLE_PORTAL_FLAG_ALL: u32 = 0x0007;

/// Flags for `SurfaceLayerDescV2::flags`.
pub const SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE: u16 = 1 << 0;
pub const SURFACE_LAYER_FLAG_TRUSTED_OVERLAY: u16 = 1 << 1;
pub const SURFACE_CAP_TRUSTED_OVERLAY: u16 = 1 << 2;
pub const SURFACE_LAYER_FLAG_ALL: u16 = 0x0007;

/// Flags for `InitUserProcessDescV2::flags`.
pub const INIT_USER_FLAG_SELFCHECK: u16 = 1 << 0;
pub const INIT_USER_FLAG_INTERACTIVE: u16 = 1 << 1;
pub const INIT_USER_FLAG_ALL: u16 = 0x0003;

/// 64-byte cache-line-aligned surface layer descriptor for DOD Ring 1 compositor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceLayerDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub z_layer: u8,
    pub visible: u8,
    pub surface_id: u32,
    pub owner_domain_id: u32,
    pub clip_rect: DirtyRectV2,
    pub shm_va_or_phys: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format: u16,
    pub flags: u16,
    pub generation: u64,
    pub reserved0: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<SurfaceLayerDescV2>() == 64);
    assert!(core::mem::align_of::<SurfaceLayerDescV2>() == 64);
    assert!(core::mem::offset_of!(SurfaceLayerDescV2, crc32c) == 60);
};

impl SurfaceLayerDescV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.z_layer, self.visible]);
        let _ = write_bytes(&mut out, 8, &self.surface_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.clip_rect.x.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &self.clip_rect.y.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.clip_rect.width.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.clip_rect.height.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.shm_va_or_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.width.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.height.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.stride_pixels.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.pixel_format.to_le_bytes());
        let _ = write_bytes(&mut out, 46, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_COMPOSITOR_LAYER_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_COMPOSITOR_LAYER_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if CompositorLayerKind::from_u8(self.z_layer).is_none() || self.visible > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.flags & !SURFACE_LAYER_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if !matches!(
            self.pixel_format,
            UI_PIXEL_FMT_BGRX8888 | UI_PIXEL_FMT_RGBX8888
        ) {
            return Err(KernelErrorCode::Unsupported);
        }
        if self.surface_id == 0
            || self.owner_domain_id == 0
            || self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128-byte immutable CRC32C-sealed header placed at offset 0 of the shared-memory console portal
/// mapped into Ring 2 CPL3 (`KERN_USER_CONSOLE_SHM_VA`) and Ring 0 direct map.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleShmPortalHeaderV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pixel_format: u16,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride_pixels: u32,
    pub boot_mode_flags: u32,
    pub input_ring_offset: u32,
    pub input_ring_slots: u16,
    pub theme_preset_id: u16,
    pub idl_req_offset: u32,
    pub idl_rep_offset: u32,
    pub idl_buf_bytes: u32,
    pub surface_offset: u32,
    pub surface_bytes: u32,
    pub total_shm_bytes: u32,
    pub surface_cap_slot: u32,
    pub surface_cap_gen: u32,
    pub input_cap_slot: u32,
    pub input_cap_gen: u32,
    pub idl_cap_slot: u32,
    pub idl_cap_gen: u32,
    pub portal_user_va: u64,
    pub portal_phys_base: u64,
    pub boot_tick: u64,
    /// Kernel/Ring 1-sealed session identity and delegated scope (eliminates Ring 2 demo identities).
    pub session_id: u32,
    pub session_rights_mask: u32,
    pub session_entropy_lo: u32,
    pub session_entropy_hi: u32,
    pub principal_kind: u8,
    pub session_max_tier: u8,
    pub session_realm: u8,
    pub reserved0: u8,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ConsoleShmPortalHeaderV2>() == 128);
    assert!(core::mem::align_of::<ConsoleShmPortalHeaderV2>() == 64);
    assert!(core::mem::offset_of!(ConsoleShmPortalHeaderV2, crc32c) == 124);
};

impl ConsoleShmPortalHeaderV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 124] {
        let mut out = [0u8; 124];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pixel_format.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.fb_width.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.fb_height.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.fb_stride_pixels.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.boot_mode_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.input_ring_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.input_ring_slots.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.theme_preset_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.idl_req_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.idl_rep_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.idl_buf_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.surface_offset.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.surface_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.total_shm_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.surface_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.surface_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.input_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.input_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.idl_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 76, &self.idl_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.portal_user_va.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.portal_phys_base.to_le_bytes());
        let _ = write_bytes(&mut out, 96, &self.boot_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 104, &self.session_id.to_le_bytes());
        let _ = write_bytes(&mut out, 108, &self.session_rights_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 112, &self.session_entropy_lo.to_le_bytes());
        let _ = write_bytes(&mut out, 116, &self.session_entropy_hi.to_le_bytes());
        out[120] = self.principal_kind;
        out[121] = self.session_max_tier;
        out[122] = self.session_realm;
        out[123] = self.reserved0;
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_CONSOLE_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_CONSOLE_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.boot_mode_flags & !CONSOLE_PORTAL_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if !matches!(
            self.pixel_format,
            UI_PIXEL_FMT_BGRX8888 | UI_PIXEL_FMT_RGBX8888
        ) {
            return Err(KernelErrorCode::Unsupported);
        }
        if self.portal_user_va == 0
            || self.portal_phys_base == 0
            || !self.portal_user_va.is_multiple_of(ABI_PAGE_BYTES_U64)
            || !self.portal_phys_base.is_multiple_of(ABI_PAGE_BYTES_U64)
            || self.input_ring_slots == 0
            || !self.input_ring_slots.is_power_of_two()
            || self.idl_buf_bytes < 512
            || self.total_shm_bytes < 65_536
            || u64::from(self.total_shm_bytes) > KERN_FB_MAX_BYTES + 1_048_576
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(idl_req_end) = self.idl_req_offset.checked_add(self.idl_buf_bytes) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let Some(idl_rep_end) = self.idl_rep_offset.checked_add(self.idl_buf_bytes) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let Some(surf_end) = self.surface_offset.checked_add(self.surface_bytes) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if self.input_ring_offset < 128
            || idl_req_end > self.total_shm_bytes
            || idl_rep_end > self.total_shm_bytes
            || surf_end > self.total_shm_bytes
            || self.input_ring_offset >= self.idl_req_offset
            || idl_req_end > self.idl_rep_offset
            || idl_rep_end > self.surface_offset
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if (self.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
            if self.fb_width == 0 || self.fb_height == 0 || self.fb_stride_pixels < self.fb_width {
                return Err(KernelErrorCode::InvalidField);
            }
            let min_surf = u64::from(self.fb_stride_pixels)
                .checked_mul(u64::from(self.fb_height))
                .and_then(|px| px.checked_mul(4))
                .ok_or(KernelErrorCode::InvalidLength)?;
            if u64::from(self.surface_bytes) < min_surf {
                return Err(KernelErrorCode::InvalidLength);
            }
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128-byte sealed handoff descriptor pointing `os-kernel` to the measured CPL3 init console
/// binary (`\EFI\OS\CONSOLE.ELF`) loaded and mapped by `os-boot-uefi`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitUserProcessDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub entry_vaddr: u64,
    pub stack_top_vaddr: u64,
    pub stack_guard_vaddr: u64,
    pub shm_portal_vaddr: u64,
    pub shm_portal_phys: u64,
    pub shm_total_bytes: u32,
    pub image_bytes: u32,
    pub domain_id: u32,
    pub reserved0: u32,
    pub image_sha256: [u8; 32],
    pub page_table_root_phys: u64,
    pub asid: u16,
    pub realm: u8,
    pub pid: u8,
    pub reserved1: [u32; 4],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<InitUserProcessDescV2>() == 128);
    assert!(core::mem::align_of::<InitUserProcessDescV2>() == 64);
    assert!(core::mem::offset_of!(InitUserProcessDescV2, image_sha256) == 64);
    assert!(core::mem::offset_of!(InitUserProcessDescV2, crc32c) == 124);
};

impl InitUserProcessDescV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 124] {
        let mut out = [0u8; 124];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.entry_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.stack_top_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.stack_guard_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.shm_portal_vaddr.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.shm_portal_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.shm_total_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.image_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.image_sha256);
        let _ = write_bytes(&mut out, 96, &self.page_table_root_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 104, &self.asid.to_le_bytes());
        out[106] = self.realm;
        out[107] = self.pid;
        for (i, w) in self.reserved1.iter().enumerate() {
            let _ = write_bytes(&mut out, 108 + i * 4, &w.to_le_bytes());
        }
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_INIT_USER_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut image_sha256 = [0u8; 32];
        let _ = write_bytes(&mut image_sha256, 0, &buf[64..96]);
        let mut reserved1 = [0u32; 4];
        for (i, slot) in reserved1.iter_mut().enumerate() {
            *slot = read_u32_le(buf, 108 + i * 4);
        }
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            entry_vaddr: read_u64_le(buf, 8),
            stack_top_vaddr: read_u64_le(buf, 16),
            stack_guard_vaddr: read_u64_le(buf, 24),
            shm_portal_vaddr: read_u64_le(buf, 32),
            shm_portal_phys: read_u64_le(buf, 40),
            shm_total_bytes: read_u32_le(buf, 48),
            image_bytes: read_u32_le(buf, 52),
            domain_id: read_u32_le(buf, 56),
            reserved0: read_u32_le(buf, 60),
            image_sha256,
            page_table_root_phys: read_u64_le(buf, 96),
            asid: read_u16_le(buf, 104),
            realm: buf[106],
            pid: buf[107],
            reserved1,
            crc32c: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_INIT_USER_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !INIT_USER_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1.iter().any(|w| *w != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        const LO: u64 = 0x0000_7FFF_FFFF_F000;
        let bad_addr = self.entry_vaddr == 0
            || self.entry_vaddr >= LO
            || self.stack_top_vaddr == 0
            || self.stack_top_vaddr >= LO
            || self.stack_guard_vaddr == 0
            || self.stack_guard_vaddr >= self.stack_top_vaddr
            || self.shm_portal_vaddr == 0
            || self.shm_portal_vaddr >= LO
            || self.shm_portal_phys == 0
            || !self.shm_portal_vaddr.is_multiple_of(ABI_PAGE_BYTES_U64)
            || !self.shm_portal_phys.is_multiple_of(ABI_PAGE_BYTES_U64);
        if bad_addr
            || self.shm_total_bytes < 65_536
            || self.image_bytes == 0
            || self.domain_id == 0
            || is_all_zero(&self.image_sha256)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
