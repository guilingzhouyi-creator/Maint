//! Zero-copy compositor layer descriptors, shared-memory console portal, and initial CPL3
//! user process handoff ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, CRC32C-sealed).

use crate::codec::Crc32cHasher;
use crate::constants::{
    ABI_COMPOSITOR_LAYER_MAGIC, ABI_CONSOLE_PORTAL_MAGIC, ABI_PAGE_BYTES_U64, ABI_VERSION,
    KERN_FB_MAX_BYTES, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;
pub use crate::init_proc_abi::{
    INIT_USER_FLAG_ALL, INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK, InitUserProcessDesc,
};
use crate::operation_abi::ProcessRealm;
pub use crate::surface_lease::{
    SURFACE_LEASE_FLAG_ACTIVE, SURFACE_LEASE_FLAG_FOCUSED, SURFACE_LEASE_FLAG_WINDOW_LOCAL,
    SURFACE_LEASE_MAX_OCCLUDERS, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease, SurfaceLeaseSyncSlot,
    SurfaceLeaseTable, clip_rect_against_lease,
};

/// Strict 9-level monotonic compositor Z-order tier hierarchy (`0..=8`).
/// System tiers (`3..=5`) strictly outrank all ordinary Ring 2 GUI apps (`1..=2`);
/// `TrustedApprovalModal (7)` and `TrustedLockRescue (8)` are exclusive to `GovernanceControl`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompositorZTier {
    DesktopBackdrop = 0,
    AppNormalWindow = 1,
    AppTransientPopover = 2,
    SystemBarDock = 3,
    SystemOverlayNotification = 4,
    SystemPopup = 5,
    SystemCursorPlane = 6,
    TrustedApprovalModal = 7,
    TrustedLockRescue = 8,
}

impl CompositorZTier {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::DesktopBackdrop),
            1 => Some(Self::AppNormalWindow),
            2 => Some(Self::AppTransientPopover),
            3 => Some(Self::SystemBarDock),
            4 => Some(Self::SystemOverlayNotification),
            5 => Some(Self::SystemPopup),
            6 => Some(Self::SystemCursorPlane),
            7 => Some(Self::TrustedApprovalModal),
            8 => Some(Self::TrustedLockRescue),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_app_tier(self) -> bool {
        matches!(self, Self::AppNormalWindow | Self::AppTransientPopover)
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_system_shell_tier(self) -> bool {
        matches!(
            self,
            Self::SystemBarDock | Self::SystemOverlayNotification | Self::SystemPopup
        )
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_system_or_higher(self) -> bool {
        (self as u8) >= (Self::SystemBarDock as u8)
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_trusted_tcb_tier(self) -> bool {
        matches!(self, Self::TrustedApprovalModal | Self::TrustedLockRescue)
    }

    /// Strict least-privilege realm ownership check for compositor layer admission.
    #[inline]
    #[must_use]
    pub const fn can_realm_own(self, realm: ProcessRealm, has_trusted_cap: bool) -> bool {
        let rbit = 1u8 << (realm as u8);
        const GOV: u64 = 1 << (ProcessRealm::GovernanceControl as u8);
        const DAEMON: u64 = 1 << (ProcessRealm::SystemDaemon as u8);
        const SESSION: u64 = 1 << (ProcessRealm::UserSession as u8);
        const APP: u64 = 1 << (ProcessRealm::UserApplication as u8);
        // 7-bit realm mask per tier packed into one u64 (9 * 7 = 63 bits, zero .rodata/bounds).
        const PACKED_MASKS: u64 = (GOV | DAEMON | SESSION)
            | ((GOV | DAEMON | SESSION | APP) << 7)
            | ((GOV | DAEMON | SESSION | APP) << 14)
            | ((GOV | DAEMON | SESSION) << 21)
            | ((GOV | DAEMON | SESSION) << 28)
            | ((GOV | DAEMON | SESSION) << 35)
            | ((GOV | DAEMON) << 42)
            | (GOV << 49)
            | (GOV << 56);
        let mask = ((PACKED_MASKS >> ((self as u8) * 7)) & 0x7F) as u8;
        let allowed = (mask & rbit) != 0;
        if self.is_trusted_tcb_tier() {
            allowed && has_trusted_cap
        } else {
            allowed
        }
    }
}

/// Flags for `ConsoleShmPortalHeader::boot_mode_flags`.
pub const CONSOLE_PORTAL_FLAG_INTERACTIVE: u32 = 1 << 0;
pub const CONSOLE_PORTAL_FLAG_SELFCHECK: u32 = 1 << 1;
pub const CONSOLE_PORTAL_FLAG_HAS_GOP: u32 = 1 << 2;
/// Domain E holds a compact L2-cache-hot streaming band buffer (`>= 64 px` tall) rather than a full framebuffer.
pub const CONSOLE_PORTAL_FLAG_BAND_STAGING: u32 = 1 << 3;
/// Client renders inside a windowed Layer 1 viewport rather than full-screen.
pub const CONSOLE_PORTAL_FLAG_WINDOWED: u32 = 1 << 4;
/// Portal belongs to the resident Ring 2 Desktop Shell (`DESKTOP.ELF`, `UserSession`).
pub const CONSOLE_PORTAL_FLAG_DESKTOP_SHELL: u32 = 1 << 5;
/// Boot entered Developer Mode (read-only Domain A hardware flag; `0` locks Production Mode).
pub const CONSOLE_PORTAL_FLAG_DEV_MODE: u32 = 1 << 6;
/// Ring 0 allocated & mapped the unified 96 KiB `GFA1` shared font atlas at `KERN_ASSET_FONT_RO_VA`.
pub const CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO: u32 = 1 << 7;
pub const CONSOLE_PORTAL_FLAG_ALL: u32 = 0x00FF;

/// Flags for `SurfaceLayerDesc::flags`.
pub const SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE: u16 = 1 << 0;
pub const SURFACE_LAYER_FLAG_TRUSTED_OVERLAY: u16 = 1 << 1;
pub const SURFACE_CAP_TRUSTED_OVERLAY: u16 = 1 << 2;
pub const SURFACE_LAYER_FLAG_ALL: u16 = 0x0007;

/// 64-byte cache-line-aligned surface layer descriptor for DOD Ring 1 compositor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceLayerDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub z_layer: u8,
    pub visible: u8,
    pub surface_id: u32,
    pub owner_domain_id: u32,
    pub clip_rect: DirtyRect,
    pub shm_va_or_phys: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format: u16,
    pub flags: u16,
    pub generation: u64,
    pub sub_order: u8,
    pub owner_realm: u8,
    pub reserved0: u16,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<SurfaceLayerDesc>() == 64);
    assert!(core::mem::align_of::<SurfaceLayerDesc>() == 64);
    assert!(core::mem::offset_of!(SurfaceLayerDesc, crc32c) == 60);
};

impl SurfaceLayerDesc {
    #[cfg_attr(target_os = "none", inline(never))]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w = [
            self.magic,
            (self.abi_version as u32)
                | ((self.z_layer as u32) << 16)
                | ((self.visible as u32) << 24),
            self.surface_id,
            self.owner_domain_id,
            (self.clip_rect.x as u32) | ((self.clip_rect.y as u32) << 16),
            (self.clip_rect.width as u32) | ((self.clip_rect.height as u32) << 16),
            self.shm_va_or_phys as u32,
            (self.shm_va_or_phys >> 32) as u32,
            self.width,
            self.height,
            self.stride_pixels,
            (self.pixel_format as u32) | ((self.flags as u32) << 16),
            self.generation as u32,
            (self.generation >> 32) as u32,
            (self.sub_order as u32)
                | ((self.owner_realm as u32) << 8)
                | ((self.reserved0 as u32) << 16),
        ];
        h.write_u32_words(&w);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_COMPOSITOR_LAYER_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_COMPOSITOR_LAYER_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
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
        if self.z_layer > CompositorZTier::TrustedLockRescue as u8
            || self.visible > 1
            || self.surface_id == 0
            || self.owner_domain_id == 0
            || self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128-byte immutable CRC32C-sealed header placed at offset 0 of the shared-memory console portal
/// mapped into Ring 2 CPL3 (`KERN_USER_CONSOLE_SHM_VA`) and Ring 0 direct map.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsoleShmPortalHeader {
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
    assert!(core::mem::size_of::<ConsoleShmPortalHeader>() == 128);
    assert!(core::mem::align_of::<ConsoleShmPortalHeader>() == 64);
    assert!(core::mem::offset_of!(ConsoleShmPortalHeader, crc32c) == 124);
};

impl ConsoleShmPortalHeader {
    #[cfg_attr(target_os = "none", inline(never))]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w = [
            self.magic,
            (self.abi_version as u32) | ((self.pixel_format as u32) << 16),
            self.fb_width,
            self.fb_height,
            self.fb_stride_pixels,
            self.boot_mode_flags,
            self.input_ring_offset,
            (self.input_ring_slots as u32) | ((self.theme_preset_id as u32) << 16),
            self.idl_req_offset,
            self.idl_rep_offset,
            self.idl_buf_bytes,
            self.surface_offset,
            self.surface_bytes,
            self.total_shm_bytes,
            self.surface_cap_slot,
            self.surface_cap_gen,
            self.input_cap_slot,
            self.input_cap_gen,
            self.idl_cap_slot,
            self.idl_cap_gen,
            self.portal_user_va as u32,
            (self.portal_user_va >> 32) as u32,
            self.portal_phys_base as u32,
            (self.portal_phys_base >> 32) as u32,
            self.boot_tick as u32,
            (self.boot_tick >> 32) as u32,
            self.session_id,
            self.session_rights_mask,
            self.session_entropy_lo,
            self.session_entropy_hi,
            u32::from_le_bytes([
                self.principal_kind,
                self.session_max_tier,
                self.session_realm,
                self.reserved0,
            ]),
        ];
        h.write_u32_words(&w);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_CONSOLE_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    /// Effective scanline height of the Domain E WB-RAM staging surface (`fb_height` in full mode,
    /// or `surface_bytes / (fb_stride_pixels * 4)` in band-staged mode).
    #[inline]
    #[must_use]
    pub const fn surface_band_height_px(&self) -> u16 {
        if self.fb_stride_pixels == 0 {
            return 0;
        }
        let row_bytes = (self.fb_stride_pixels as u64) * 4;
        let rows = (self.surface_bytes as u64) / row_bytes;
        let capped = if rows > self.fb_height as u64 {
            self.fb_height as u64
        } else {
            rows
        };
        if capped > u16::MAX as u64 {
            u16::MAX
        } else {
            capped as u16
        }
    }

    #[cold]
    #[inline(never)]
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
        let align_bad =
            ((self.portal_user_va | self.portal_phys_base) & (ABI_PAGE_BYTES_U64 - 1)) != 0;
        if self.portal_user_va == 0
            || self.portal_phys_base == 0
            || align_bad
            || !self.input_ring_slots.is_power_of_two()
            || self.idl_buf_bytes < 512
            || self.total_shm_bytes < 65_536
            || u64::from(self.total_shm_bytes) > KERN_FB_MAX_BYTES + 1_048_576
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let idl_req_end = u64::from(self.idl_req_offset) + u64::from(self.idl_buf_bytes);
        let idl_rep_end = u64::from(self.idl_rep_offset) + u64::from(self.idl_buf_bytes);
        let surf_end = u64::from(self.surface_offset) + u64::from(self.surface_bytes);
        if self.input_ring_offset < 128
            || self.input_ring_offset >= self.idl_req_offset
            || idl_req_end > u64::from(self.idl_rep_offset)
            || idl_rep_end > u64::from(self.surface_offset)
            || surf_end > u64::from(self.total_shm_bytes)
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if (self.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
            if self.fb_width == 0 || self.fb_height == 0 || self.fb_stride_pixels < self.fb_width {
                return Err(KernelErrorCode::InvalidField);
            }
            let row_bytes = u64::from(self.fb_stride_pixels) * 4;
            let req_rows = if (self.boot_mode_flags & CONSOLE_PORTAL_FLAG_BAND_STAGING) != 0 {
                u64::from(self.fb_height.min(64))
            } else {
                u64::from(self.fb_height)
            };
            let min_surf = row_bytes
                .checked_mul(req_rows)
                .ok_or(KernelErrorCode::InvalidLength)?;
            if u64::from(self.surface_bytes) < min_surf
                || !u64::from(self.surface_bytes).is_multiple_of(row_bytes)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
